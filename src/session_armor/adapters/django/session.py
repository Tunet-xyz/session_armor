"""Fail-closed Django session integrity and assurance middleware."""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import logging
import math
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import NamedTuple, cast

from django.conf import settings
from django.http.response import HttpResponseBase, HttpResponseNotAllowed, JsonResponse
from django.shortcuts import redirect
from django.utils.functional import Promise
from django.utils.module_loading import import_string

from ... import _connections
from ... import authentication as _authentication
from ... import binding as _binding
from ... import impersonation as _impersonation
from ..._activity import (
    STATUS_METHODS,
    Deadlines,
    TimeLeft,
    check_passive_paths,
    check_status_path,
    deadlines,
    got_events,
    is_passive,
    left_until,
    opens_events,
    page_status,
)
from ..._primitives import (
    _frame,
    _stored_timestamp,
    _subkey,
    binding_address,
    clear_site_data_value,
    closed_entry,
    connection_refused_entry,
    credential_name,
    ended_entry,
    established_entry,
    impersonation_entry,
    provider_signal_entry,
    refused_entry,
    short_identifier,
    validate_binding_prefixes,
)
from ..._provider_records import ENDED_REASON, ProviderBook, provider_keys, refusal_reason
from ..._provider_records import order as provider_order
from ..._records import IDENTIFIER_PURPOSE, SessionBook, asking_actor, refuse_reserved
from ..._served import REPLACED, REQUEST_SESSION, SIGNED_OUT, Served
from ...assurance import MAX_BINDING_FACTORS, AssuranceStatus, SessionAssurance
from ...exceptions import SessionConfigurationError
from ...identity_provider import ProviderSession
from ...registry import (
    LIMIT_EVICT_OLDEST,
    ProviderKeys,
    SessionLedger,
    SessionRecord,
    SessionRegistry,
    validate_limit,
)
from ._live import (
    LiveConnection,
    as_stored,
    end_with_session,
    goes_on,
    live_media_types,
    recheck_interval,
)
from .utils import (
    _audit_sealer,
    _secret_bytes,
    get_client_ip,
    hash_ip,
    is_authenticated,
    path_is_exempt,
    sanitize_for_log,
    subject_identifier,
)

_STATE_VERSION = 1
logger = logging.getLogger("session_armor.session")
_PREFIX = "_sa_"
_TIMEOUT_REASONS = frozenset({"absolute_timeout", "idle_timeout"})
# Violations, found after the state's integrity was verified, that end the
# session for every copy of its state: the registry record is removed too.
# An idle timeout is not among them. Client-held state can be an old copy that
# has idled out while the session is in use elsewhere, so that record is left
# to expire by its own last-seen time.
_RECORD_ENDING_REASONS = frozenset(
    {
        "session_revoked",
        "absolute_timeout",
        "fingerprint_mismatch",
        "claim_drift",
        _impersonation.EXPIRED,
    }
)
# Set on a request while impersonate() or end_impersonation() changes who the
# session belongs to: a login inside that block establishes nothing itself.
_SWITCHING = "_session_armor_switching"
# On the request: the impersonated session it is being served on (Served).
# Kept apart from the session, which a login or logout can flush before
# SessionArmor is asked.
_IMPERSONATED = "_session_armor_impersonated"
# On the request, until it is answered: what became of its sessions (_Journal).
_JOURNAL = "_session_armor_journal"
# On the request: the session key it was given when it was established. Nobody
# but this server has seen that key before the response is sent.
_FRESH_KEY = "_session_armor_fresh_key"
# Bound in place of an absent or empty User-Agent. A valid header value cannot
# contain NUL, so a session started with a User-Agent never matches one without.
_NO_USER_AGENT = "\x00absent"
_STATE_KEYS = frozenset(
    {
        "_sa_version",
        "_sa_nonce",
        "_sa_started_at",
        "_sa_seen_at",
        "_sa_binding_mac",
        "_sa_claims_mac",
        "_sa_state_mac",
    }
)


def _seconds(name: str, default: int, *, allow_zero: bool = False) -> int:
    value = getattr(settings, name, default)
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= 31_536_000:
        qualifier = "non-negative" if allow_zero else "positive"
        raise SessionConfigurationError(
            f"{name} must be a {qualifier} integer no greater than one year."
        )
    return value


def _impersonation_lifetime() -> int:
    value = _seconds("SESSION_ARMOR_IMPERSONATION_LIFETIME", 900)
    if value > _impersonation.MAX_LIFETIME:
        raise SessionConfigurationError(
            "SESSION_ARMOR_IMPERSONATION_LIFETIME must be no greater than one day."
        )
    return value


def _boolean(name: str, default: bool) -> bool:
    value = getattr(settings, name, default)
    if not isinstance(value, bool):
        raise SessionConfigurationError(f"{name} must be a boolean.")
    return value


def _user_agent_binding() -> str:
    value = getattr(settings, "SESSION_ARMOR_USER_AGENT_BINDING", _binding.USER_AGENT_EXACT)
    try:
        _binding.validate_user_agent_binding(value)
    except ValueError:
        raise SessionConfigurationError(
            'SESSION_ARMOR_USER_AGENT_BINDING must be "exact" or "stable".'
        ) from None
    return str(value)


def _clear_site_data() -> str | None:
    value = getattr(settings, "SESSION_ARMOR_CLEAR_SITE_DATA", ())
    try:
        return clear_site_data_value(value, "SESSION_ARMOR_CLEAR_SITE_DATA")
    except ValueError as error:
        raise SessionConfigurationError(str(error)) from None


def _binding_enforcement() -> str:
    value = getattr(settings, "SESSION_ARMOR_BINDING_ENFORCEMENT", _binding.ENFORCE)
    try:
        _binding.validate_binding_enforcement(value)
    except ValueError:
        raise SessionConfigurationError(
            'SESSION_ARMOR_BINDING_ENFORCEMENT must be "enforce" or "observe".'
        ) from None
    return str(value)


def _binding_prefixes() -> tuple[int, int]:
    ipv4 = getattr(settings, "SESSION_ARMOR_BIND_IPV4_PREFIX", 32)
    ipv6 = getattr(settings, "SESSION_ARMOR_BIND_IPV6_PREFIX", 128)
    try:
        validate_binding_prefixes(ipv4, ipv6)
    except ValueError as error:
        raise SessionConfigurationError(
            f"SESSION_ARMOR_BIND_IPV4_PREFIX / SESSION_ARMOR_BIND_IPV6_PREFIX: {error}"
        ) from None
    return ipv4, ipv6


_registry_lock = threading.Lock()


def _shared_registry(path: str) -> SessionRegistry:
    # One instance per dotted path for the life of the process: an in-memory
    # registry must not be rebuilt for every request, nor built twice by two
    # first requests that arrive together.
    with _registry_lock:
        return _registry_from_path(path)


@functools.lru_cache(maxsize=8)
def _registry_from_path(path: str) -> SessionRegistry:
    try:
        target = import_string(path)
    except Exception as error:
        # Also a module that fails while it loads: the database registry's
        # does when its app is not in INSTALLED_APPS.
        raise SessionConfigurationError(
            "SESSION_ARMOR_REGISTRY could not be imported. For the database registry, "
            'add "session_armor.adapters.django.registry" to INSTALLED_APPS.'
        ) from error
    try:
        registry = target() if isinstance(target, type) else target
    except Exception as error:
        raise SessionConfigurationError(
            "SESSION_ARMOR_REGISTRY names a class that could not be created without arguments."
        ) from error
    if isinstance(registry, type) or not isinstance(registry, SessionRegistry):
        raise SessionConfigurationError(
            "SESSION_ARMOR_REGISTRY must name a session registry or a class of one."
        )
    return registry


def _registry_settings() -> tuple[object, int | None, str, int]:
    """Read and validate the registry settings without importing the registry."""

    configured = getattr(settings, "SESSION_ARMOR_REGISTRY", None)
    max_sessions = getattr(settings, "SESSION_ARMOR_MAX_SESSIONS", None)
    action = getattr(settings, "SESSION_ARMOR_SESSION_LIMIT_ACTION", LIMIT_EVICT_OLDEST)
    touch_interval = getattr(settings, "SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL", 60)
    try:
        validate_limit(max_sessions, action, touch_interval)
    except SessionConfigurationError as error:
        raise SessionConfigurationError(
            "SESSION_ARMOR_MAX_SESSIONS, SESSION_ARMOR_SESSION_LIMIT_ACTION or "
            f"SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL is invalid: {error}"
        ) from None
    if configured is None and max_sessions is not None:
        raise SessionConfigurationError(
            "SESSION_ARMOR_MAX_SESSIONS requires SESSION_ARMOR_REGISTRY."
        )
    if isinstance(configured, str) and not configured:
        raise SessionConfigurationError("SESSION_ARMOR_REGISTRY must not be an empty string.")
    if configured is not None and (
        isinstance(configured, type) or not isinstance(configured, str | SessionRegistry)
    ):
        raise SessionConfigurationError(
            "SESSION_ARMOR_REGISTRY must be a dotted path or a session registry object."
        )
    if configured is not None and not _boolean("SESSION_ARMOR_REQUIRE_ESTABLISH", False):
        # A session its first request may bind could be bound again from the
        # same cookie after its record was removed.
        raise SessionConfigurationError(
            "SESSION_ARMOR_REGISTRY requires SESSION_ARMOR_REQUIRE_ESTABLISH = True: bind "
            "sessions at login with establish() or the establish_on_login receiver."
        )
    return configured, max_sessions, action, touch_interval


class _NoUser:
    """Stands in for Django's AnonymousUser where contrib.auth is not installed."""

    is_authenticated = False
    is_anonymous = True
    is_active = False
    pk = None
    id = None


def _signed_out_user() -> object:
    try:
        from django.contrib.auth.models import AnonymousUser

        return AnonymousUser()
    except Exception:
        return _NoUser()


def _session_ledger() -> SessionLedger | None:
    """The registry rules from settings, or ``None`` when no registry is configured."""

    configured, max_sessions, action, touch_interval = _registry_settings()
    if configured is None:
        return None
    registry = _shared_registry(configured) if isinstance(configured, str) else configured
    if not isinstance(registry, SessionRegistry):  # pragma: no cover - validated above
        raise SessionConfigurationError("SESSION_ARMOR_REGISTRY is not a session registry.")
    return SessionLedger(
        registry,
        absolute_timeout=_seconds("SESSION_ARMOR_ABSOLUTE_TIMEOUT", 28_800),
        idle_timeout=_seconds("SESSION_ARMOR_IDLE_TIMEOUT", 1_800),
        max_sessions=max_sessions,
        limit_action=action,
        touch_interval=touch_interval,
        clock_skew=_seconds("SESSION_ARMOR_CLOCK_SKEW", 60, allow_zero=True),
    )


def _key() -> bytes:
    value = getattr(settings, "SESSION_ARMOR_STATE_KEY", "") or getattr(
        settings, "SECRET_KEY", ""
    )
    return _secret_bytes(value, "SESSION_ARMOR_STATE_KEY (or SECRET_KEY)")


def _fallback_keys() -> tuple[bytes, ...]:
    """Retired state keys: accepted to verify existing state, never to sign."""

    configured = getattr(settings, "SESSION_ARMOR_STATE_KEY_FALLBACKS", None)
    if configured is not None:
        if isinstance(configured, str | bytes | bytearray) or not isinstance(configured, Sequence):
            raise SessionConfigurationError(
                "SESSION_ARMOR_STATE_KEY_FALLBACKS must be a sequence of keys."
            )
        return tuple(
            _secret_bytes(value, "Each SESSION_ARMOR_STATE_KEY_FALLBACKS key")
            for value in configured
        )
    state_key = getattr(settings, "SESSION_ARMOR_STATE_KEY", "")
    if state_key and state_key != getattr(settings, "SECRET_KEY", ""):
        return ()
    # A state key that follows SECRET_KEY follows Django's documented rotation
    # too. An entry unusable as a state key is skipped: state signed with it
    # fails closed, as it did before fallbacks were read.
    keys = []
    for value in getattr(settings, "SECRET_KEY_FALLBACKS", None) or ():
        try:
            keys.append(_secret_bytes(value, "SECRET_KEY_FALLBACKS"))
        except SessionConfigurationError:
            continue
    return tuple(keys)


@dataclass(slots=True)
class _Open:
    """A session that a request's session mapping has held."""

    session: Served
    #: Writes its ``session.established`` event, while that is owed.
    announce: Callable[[], None] | None = None
    #: A sign-in of this request began it, or a switch renamed it: only the
    #: answer to this request can bring it to the browser.
    fresh: bool = False
    #: What the registry was last told about it stands. In a transaction that
    #: is still open it can be taken back.
    final: bool = True

    def stands(self) -> None:
        self.final = True


@dataclass(slots=True)
class _Journal:
    """The sessions of one request, until it is answered.

    What began and what ended is audited then. One sign-in can establish its
    session twice, as with an identity provider and django-allauth. Django
    keeps no session of a request that fails. And a view that runs in a
    transaction (``ATOMIC_REQUESTS``) can take back what a registry in the
    same database was told.
    """

    open: dict[str, _Open] = field(default_factory=dict)
    #: Those that a sign-out or another sign-in of this request ended, why,
    #: and whether they still had a record.
    ended: list[tuple[_Open, str, bool | None]] = field(default_factory=list)
    #: Sessions as they were before a switch renamed or ended them.
    renamed: list[_Open] = field(default_factory=list)
    #: SessionArmor is ending the session itself, and audits that.
    terminating: bool = False


def _journal(request) -> _Journal | None:
    journal = getattr(getattr(request, "_request", request), _JOURNAL, None)
    return journal if isinstance(journal, _Journal) else None


def _signed_in(session) -> bool:
    """Whether a session holds a user: Django's login() or establish() put one there."""

    from django.contrib.auth import SESSION_KEY

    return SESSION_KEY in session or "_sa_nonce" in session


def _request_id(request) -> str | None:
    """The identifier AuditMiddleware gave the request, once it has."""

    # Not a header of the client's: those are named HTTP_*.
    value = getattr(request, "META", {}).get("X_REQUEST_ID")
    return sanitize_for_log(value, max_length=128) or None if isinstance(value, str) else None


def _mac(purpose: str, values: Sequence[str], *, key: bytes | None = None) -> str:
    # Purposes stay in the "session-armor:" namespace, which hash_ip() separates.
    derived = _subkey(_key() if key is None else key, purpose)
    return hmac.digest(derived, _frame(values), hashlib.sha256).hex()


def _session_book() -> SessionBook | None:
    """The records of the configured registry, or ``None`` without one."""

    ledger = _session_ledger()
    if ledger is None:
        return None
    return SessionBook(
        ledger, lambda purpose, values, key: _mac(purpose, values, key=key), _fallback_keys()
    )


def _verified_with(compute: Callable[[bytes | None], str], stored: str) -> bool | None:
    """True if ``stored`` verifies with the current key, False if only with a
    fallback key, None if with neither."""

    if hmac.compare_digest(compute(None), stored):
        return True
    for key in _fallback_keys():
        if hmac.compare_digest(compute(key), stored):
            return False
    return None


class _Limits(NamedTuple):
    """How long a session is good for, and how often one of an open connection
    is looked at again. In seconds."""

    absolute_timeout: int
    idle_timeout: int
    clock_skew: int
    recheck_interval: int | None

    def times_out(self, assurance: SessionAssurance) -> float:
        """When a session that was just verified times out if nobody uses it before."""

        ends = self.deadlines(assurance)
        return math.inf if ends is None else min(ends)

    def deadlines(self, assurance: SessionAssurance) -> Deadlines | None:
        return deadlines(
            assurance, idle_timeout=self.idle_timeout, absolute_timeout=self.absolute_timeout
        )


def _read_limits() -> _Limits:
    """The limits of the settings. Any setting that a verification may need and
    that is wrong is an error here, and not only when it is needed."""

    limits = _Limits(
        _seconds("SESSION_ARMOR_ABSOLUTE_TIMEOUT", 28_800),
        _seconds("SESSION_ARMOR_IDLE_TIMEOUT", 1_800),
        _seconds("SESSION_ARMOR_CLOCK_SKEW", 60, allow_zero=True),
        recheck_interval(),
    )
    # Fallbacks are otherwise read only after a MAC mismatch, where a
    # malformed value would replace the violation's termination with a
    # configuration error. Validate them with the other settings.
    _fallback_keys()
    _binding_prefixes()
    _user_agent_binding()
    _binding_enforcement()
    _clear_site_data()
    _session_ledger()
    _passive_paths()
    if limits.recheck_interval is not None:
        live_media_types()
    return limits


def _passive_paths() -> tuple[str, ...]:
    """The paths that a page asks by itself."""

    name = "SESSION_ARMOR_PASSIVE_PATHS"
    return check_passive_paths(getattr(settings, name, ()), name)


def _status_path() -> str | None:
    """Where a page asks how long its session still lasts."""

    name = "SESSION_ARMOR_STATUS_PATH"
    return check_status_path(getattr(settings, name, None), name)


def _opens_events(request) -> bool:
    """Whether an ``EventSource`` sends this, as far as the request says."""

    return opens_events(request.method, request.META.get("HTTP_ACCEPT", ""))


def _status(left: TimeLeft | None) -> HttpResponseBase:
    """What a page is told that asks how long its session still lasts."""

    return JsonResponse(page_status(left), headers={"Cache-Control": "private, no-store"})


class SessionSecurityMiddleware:
    """Continuously evaluate authenticated Django sessions and publish evidence."""

    exempt_paths: tuple[str, ...] = ()
    last_active_resolution: int | None = None
    # Where each termination is recorded; AuditMiddleware.logger_name's default.
    audit_logger_name: str = "security.audit"

    def __init__(self, get_response: Callable[..., HttpResponseBase]) -> None:
        if not callable(get_response):
            raise TypeError("get_response must be callable.")
        if not isinstance(self.audit_logger_name, str) or not self.audit_logger_name:
            raise SessionConfigurationError("audit_logger_name must be a non-empty string.")
        self.get_response = get_response

    def __call__(self, request) -> HttpResponseBase:
        if _journal(request) is not None:
            # A SessionSecurityMiddleware around this one settles the request.
            return self._serve(request)
        journal = _Journal()
        base = getattr(request, "_request", request)
        setattr(base, _JOURNAL, journal)
        store = getattr(request, "session", None)
        leaked = getattr(store, "presented_name", None)
        if store is not None and leaked is not None:
            # It opens no session: the request goes on with an empty one.
            store.presented_name = None
        unsaved = True
        try:
            response = self._serve(request)
            unsaved = getattr(response, "status_code", 500) >= 500
        finally:
            self._settle(request, journal, unsaved=unsaved)
            setattr(base, _JOURNAL, None)
            if leaked is not None:
                self._report_leak(request, store, leaked)
        return response

    def _serve(self, request) -> HttpResponseBase:
        # Before the session is loaded, so that nothing which ends it later is missed.
        since = _connections.calls()
        request.session_assurance = SessionAssurance.unverified("not_evaluated")
        status_path = _status_path()
        asks = status_path is not None and request.path_info == status_path
        if asks and request.method not in STATUS_METHODS:
            return HttpResponseNotAllowed(STATUS_METHODS)
        if not asks and self._is_exempt(request):
            request.session_assurance = SessionAssurance.unverified("exempt_path")
            # Nothing is evaluated here, and the session is not read unless
            # an audit event asks who made the request, and in which session.
            self._note_actor(request, functools.partial(self._grant_actor, request))
            self._note_session(request, functools.partial(self._unevaluated, request))
            return self.get_response(request)
        if not is_authenticated(request):
            request.session_assurance = SessionAssurance.unverified("unauthenticated")
            return _status(None) if asks else self.get_response(request)
        if not hasattr(request, "session"):
            raise SessionConfigurationError(
                "SessionSecurityMiddleware must run after Django SessionMiddleware."
            )

        violation = None
        notes: dict[str, object] = {}
        try:
            now = time.time()
            limits = _read_limits()
            resolution = (
                _seconds("SESSION_ARMOR_LAST_ACTIVE_RESOLUTION", 0, allow_zero=True)
                if self.last_active_resolution is None
                else self.last_active_resolution
            )
            if isinstance(resolution, bool) or not isinstance(resolution, int) or resolution < 0:
                raise SessionConfigurationError(
                    "last_active_resolution must be a non-negative integer."
                )
            if resolution >= limits.idle_timeout:
                raise SessionConfigurationError(
                    "last-active resolution must be smaller than the idle timeout."
                )
            # To ask at the status path is no activity, and to POST there is one.
            passive = request.method != "POST" if asks else self.is_passive(request)
            if not isinstance(passive, bool):
                raise TypeError("is_passive() must return True or False.")

            require_establish = _boolean("SESSION_ARMOR_REQUIRE_ESTABLISH", False)
            if "_sa_version" not in request.session:
                if any(str(key).startswith(_PREFIX) for key in request.session.keys()):
                    violation = "partial_security_state"
                elif require_establish:
                    # No trust on first use: only establish() binds a session,
                    # so a cookie that was never bound at login is refused
                    # instead of being bound to whichever client presents it.
                    violation = "session_not_established"
                else:
                    self._init_session(request, now, first_use=True)

            if violation is None:
                violation = self._validate_state(
                    request,
                    now=now,
                    absolute_timeout=limits.absolute_timeout,
                    idle_timeout=limits.idle_timeout,
                    clock_skew=limits.clock_skew,
                    notes=notes,
                    rebind=True,
                    passive=passive,
                )
            if violation is None:
                if not passive:
                    self._mark_used(request, now, resolution)
                evidence = self._assurance(request, now, notes)
                request.session_assurance = evidence
                enforce_no_store = _boolean("SESSION_ARMOR_NO_STORE", True)
                self._serve_on(request, evidence)
        except SessionConfigurationError:
            raise
        except Exception:
            # Fail closed, but keep the cause diagnosable. The record adds no
            # request path, header or claim value of its own.
            logger.warning("SessionArmor session evaluation failed", exc_info=True)
            violation = "session_evaluation_error"

        # Terminate once, outside the containment above: a session that cannot
        # be invalidated propagates rather than being reported a second time.
        if violation is not None:
            if violation in _TIMEOUT_REASONS:
                try:
                    self.on_timeout(request, violation.removesuffix("_timeout"))
                except Exception:
                    logger.exception("SessionArmor timeout hook failed")
            answer = self._terminate(
                request,
                violation,
                notes.get("changed") if violation == "fingerprint_mismatch" else None,
                notes.get("impersonator"),
                self._audited_name(request, notes),
            )
            if asks:
                answer = _status(None)
                self._clear_site_data(answer)
            return answer
        if notes.get("observed"):
            noted = notes.get("changed")
            changed: tuple[str, ...] = noted if isinstance(noted, tuple) else ()
            self._audit_binding_change(request, evidence.session_identifier, changed)
            try:
                self.on_binding_change(request, changed)
            except Exception:
                logger.exception("SessionArmor binding-change hook failed")
        if asks:
            return _status(left_until(limits.deadlines(evidence), now))

        # Application exceptions retain their normal Django behavior. Only the
        # security evaluation above is contained as a session violation.
        interval = limits.recheck_interval
        nonce = None if interval is None else request.session["_sa_nonce"]
        response = self.get_response(request)
        if enforce_no_store:
            response.headers.setdefault("Cache-Control", "private, no-store")
        if not is_authenticated(request):
            # The request arrived signed in and leaves signed out.
            self._clear_site_data(response)
            return response
        if interval is None or request.session.get("_sa_nonce") != nonce:
            # The answer of a sign-in is no more verified than that of one
            # that came without a session.
            return response
        if (
            passive
            and _opens_events(request)
            and not is_passive(request.path_info, _passive_paths())
            and not got_events(response.status_code, response.get("Content-Type", ""))
        ):
            self._was_used(request, limits, resolution)
        if goes_on(response):
            end_with_session(
                response,
                LiveConnection(
                    self,
                    request,
                    "stream",
                    opened_with=evidence,
                    subjects=self._rests_on(evidence),
                    interval=interval,
                    until=limits.times_out(evidence),
                    since=since,
                ),
            )
        return response

    def _mark_used(self, request, now: float, resolution: int) -> None:
        """Note the time of the last activity in a session that was just verified."""

        if now - float(request.session["_sa_seen_at"]) >= resolution:
            request.session["_sa_seen_at"] = now
            request.session["_sa_state_mac"] = self._state_mac(request)

    def _was_used(self, request, limits: _Limits, resolution: int) -> None:
        """A request that said it came from an ``EventSource`` was given
        something else: it counts as activity after all.

        It has been served, so nothing else comes of it. If the session is
        over by now, the next request is told.
        """

        now = time.time()
        try:
            violation = self._validate_state(
                request,
                now=now,
                absolute_timeout=limits.absolute_timeout,
                idle_timeout=limits.idle_timeout,
                clock_skew=limits.clock_skew,
                notes={},
            )
            if violation is None:
                self._mark_used(request, now, resolution)
        except Exception:
            logger.warning("SessionArmor could not mark a session as used", exc_info=True)

    # -- the sessions of a request ------------------------------------------

    def _serve_on(self, request, evidence: SessionAssurance) -> None:
        """Note the session that was just verified for this request."""

        grant = _impersonation.stored(request.session)
        session = Served(
            subject=str(evidence.subject_identifier),
            nonce=str(request.session["_sa_nonce"]),
            identifier=evidence.session_identifier,
            grant=grant if isinstance(grant, _impersonation.Grant) else None,
        )
        if session.grant is not None:
            self._mark_impersonated(request, session)
        self._note_session(request, (request.user, session.identifier))
        journal = _journal(request)
        if journal is not None:
            # One bound on first use is there, with its audit event still owed.
            journal.open.setdefault(session.nonce, _Open(session)).session = session

    def _settle(self, request, journal: _Journal, *, unsaved: bool) -> None:
        """Say what became of the request's sessions, now that it is answered.

        A view can drop a session without telling anyone: Django's ``login()``
        flushes it when another user signs in, and not every sign-out reaches
        :meth:`forget_on_logout`. Nothing in the session says so afterwards.
        The record would stay listed, and a copy of a client-held session
        usable.

        A record that was removed in a transaction which did not commit is
        there once more, and is removed again: the browser has lost the
        session all the same. ``unsaved`` says that Django stores no session
        for this answer and sends no cookie of one: one of 500 or above, or
        none. Nothing here raises.
        """

        if not journal.open and not journal.ended and not journal.renamed:
            # Reading a session sends "Vary: Cookie": not without a reason.
            return
        try:
            for entry in journal.renamed:
                if not entry.final:
                    self._remove(entry.session, level=logging.ERROR)
                # What was opened with it is not of the session that took its place.
                _connections.recheck((entry.session.subject,))
            for entry, reason, found in journal.ended:
                if not entry.final:
                    found = self._remove(entry.session, level=logging.ERROR) or found
                self._report_end(request, entry, reason, found)
            session = request.session
            kept = journal.open.get(str(session.get("_sa_nonce")))
            if (
                kept is not None
                and kept.session.grant is not None
                and not isinstance(_impersonation.stored(session), _impersonation.Grant)
            ):
                kept = None
            reason = REPLACED if _signed_in(session) else SIGNED_OUT
            for entry in journal.open.values():
                if entry is not kept:
                    self._close(request, entry, reason)
            if kept is None:
                return
            if kept.fresh and (unsaved or not self._is_stored(kept)):
                # No browser is given it, or the next request is refused.
                self._close(request, kept, SIGNED_OUT)
            elif not unsaved and kept.announce is not None:
                kept.announce()
        except Exception:
            logger.error("SessionArmor could not settle a request's sessions", exc_info=True)

    @staticmethod
    def _is_stored(entry: _Open) -> bool:
        """Whether a session that began in this request still has its record,
        and the view's transaction did not take it back."""

        if entry.final:
            return True
        try:
            book = _session_book()
            session = entry.session
            return book is None or (
                book.ledger.registry.get(session.owner, str(session.identifier)) is not None
            )
        except Exception:
            logger.warning("SessionArmor could not look for a session record", exc_info=True)
            return True

    def _close(self, request, entry: _Open, reason: str) -> None:
        """End a session that no browser holds any more."""

        found = self._remove(entry.session, level=logging.ERROR)
        # Without a record, one that began here was taken back with the view's
        # transaction. No other event says so.
        self._report_end(request, entry, reason, entry.fresh or found)

    def _ended(self, request, session: Served, reason: str, found: bool | None) -> None:
        """A sign-out or another sign-in of this request ended the session it held."""

        entry = _Open(session)
        journal = _journal(request)
        if journal is None:
            self._report_end(request, entry, reason, found)
        else:
            entry = journal.open.pop(session.nonce, entry)
            journal.ended.append((self._told(entry), reason, found))

    def _report_end(
        self, request, entry: _Open, reason: str, found: bool | None
    ) -> None:
        """Audit that a session ended in the browser it was used in. ``found``
        says whether it had a record: one without was ended before, and that
        was audited then."""

        if entry.announce is not None:
            if entry.fresh:
                # Only this request has known it: it never was a session.
                return
            entry.announce()
        session = entry.session
        if session.grant is not None:
            self._audit_impersonation(
                "session.impersonation_ended",
                request,
                session.subject,
                session.identifier,
                session.grant,
            )
        elif found is not False:
            self._audit_ended(
                session.subject,
                () if session.identifier is None else (session.identifier,),
                reason,
                count=1,
                request=request,
                ip_hash=lambda: self._address(request),
            )
        # A registry has seen to it when the record went. Without one, nobody else does.
        _connections.recheck((session.subject,))

    def _accounted_for(self, request, nonce: str) -> None:
        """The audit log is about to say what became of a session: nothing is
        left for :meth:`_settle` to notice."""

        journal = _journal(request)
        entry = None if journal is None else journal.open.pop(nonce, None)
        if entry is not None and entry.announce is not None:
            entry.announce()

    def _begin(
        self,
        request,
        user,
        owner: str,
        *,
        methods: Sequence[str],
        provider: ProviderSession | None,
        first_use: bool,
    ) -> None:
        """Note the session that was just established, and have that audited."""

        nonce = str(request.session["_sa_nonce"])
        identifier = _mac(IDENTIFIER_PURPOSE, (nonce, owner))
        self._note_session(request, (user, identifier))

        def announce() -> None:
            self._audit(
                lambda: established_entry(
                    owner,
                    identifier,
                    self._address(request),
                    methods=methods,
                    issuer=None if provider is None else provider.issuer,
                    first_use=first_use,
                ),
                "an established session",
                request=request,
            )

        journal = _journal(request)
        if journal is None:
            # Established outside this middleware: nobody will settle it.
            announce()
        else:
            self._open(journal, _Open(Served(owner, nonce, identifier), announce, not first_use))

    def _open(self, journal: _Journal, entry: _Open) -> None:
        """Note a session that has just been given its record."""

        journal.open[entry.session.nonce] = self._told(entry)

    def _told(self, entry: _Open) -> _Open:
        """The registry was just told something about a session."""

        entry.final = False
        self._when_final(entry.stands)
        return entry

    def _held(self, request, user) -> Served | None:
        """The session the request's mapping holds, or ``None`` unless its state
        is authentic and ``user``'s. Whether it is still good is not asked."""

        try:
            session = request.session
            nonce, mac = session.get("_sa_nonce"), session.get("_sa_state_mac")
            if not isinstance(nonce, str) or not isinstance(mac, str):
                return None
            state = _verified_with(lambda key: self._state_mac(request, user=user, key=key), mac)
            if state is None:
                return None
            subject = self.get_subject_identifier(user)
            # The state MAC covers the grant's, which covers the grant.
            grant = None
            if _impersonation.STATE_KEY in session or _impersonation.MAC_KEY in session:
                grant = self._granted(request, subject)
                if grant is None:
                    return None
        except Exception:
            return None
        held = Served(subject, nonce, None, grant)
        try:
            return replace(held, identifier=self._name(nonce, held.owner))
        except Exception:
            # The registry failed. The rest is still worth saying.
            return held

    def _unevaluated(self, request) -> tuple[object, str | None] | None:
        """For AuditMiddleware, about a request to an exempt path: whose session
        it carries and what evidence would call it, not that it is valid."""

        user = request.user
        held = self._held(request, user)
        return None if held is None else (user, held.identifier)

    @staticmethod
    def _name(nonce: str, owner: str) -> str | None:
        """What evidence called a session, or ``None`` when nobody can tell:
        its record is gone and more than one key could have named it."""

        book = _session_book()
        if book is not None:
            return book.named(nonce, owner)
        return _mac(IDENTIFIER_PURPOSE, (nonce, owner))

    def _audited_name(self, request, notes: Mapping[str, object]) -> str | None:
        """What the audit event of a termination calls the session. ``None`` for
        state that did not verify: it could name any session."""

        owner = notes.get("owner")
        if not isinstance(owner, str):
            return None
        try:
            return self._name(str(request.session["_sa_nonce"]), owner)
        except Exception:
            logger.warning("SessionArmor could not name a terminated session", exc_info=True)
            return None

    @staticmethod
    def _note_session(request, noted: object) -> None:
        setattr(getattr(request, "_request", request), REQUEST_SESSION, noted)

    @staticmethod
    def _mark_impersonated(request, mark: Served | None) -> None:
        base = getattr(request, "_request", request)
        setattr(base, _IMPERSONATED, mark)
        if mark is not None and mark.grant is not None:
            # Kept when the mark goes: a request that signed out, or was
            # refused, was still made by the actor.
            setattr(base, _impersonation.REQUEST_ACTOR, mark.grant.actor)

    @staticmethod
    def _note_actor(request, actor: object) -> None:
        setattr(getattr(request, "_request", request), _impersonation.REQUEST_ACTOR, actor)

    def _grant_actor(self, request) -> str | None:
        """The actor a session's grant names, if the grant verifies. Nothing else
        about the session is checked: this says who is using it, not that it is valid."""

        try:
            grant = self._granted(request, self.get_subject_identifier(request.user))
            return None if grant is None else grant.actor
        except Exception:
            return None

    @staticmethod
    def _granted(request, subject: str) -> _impersonation.Grant | None:
        """The session's grant, if its MAC says that it is one for this user."""

        session = request.session
        grant, nonce = _impersonation.stored(session), session.get("_sa_nonce")
        if not isinstance(grant, _impersonation.Grant) or not isinstance(nonce, str):
            return None
        found = grant
        verified = _verified_with(
            lambda key: _mac(
                _impersonation.MAC_PURPOSE,
                _impersonation.mac_values(nonce, subject, found),
                key=key,
            ),
            str(session[_impersonation.MAC_KEY]),
        )
        return grant if verified is not None else None

    @staticmethod
    def _impersonated(request) -> Served | None:
        mark = getattr(getattr(request, "_request", request), _IMPERSONATED, None)
        return mark if isinstance(mark, Served) else None

    @staticmethod
    def _clear_site_data(response) -> None:
        """Ask the browser to drop what SESSION_ARMOR_CLEAR_SITE_DATA names."""

        value = _clear_site_data()
        if value is not None and hasattr(response, "headers"):
            response.headers.setdefault("Clear-Site-Data", value)

    def get_fingerprint_factors(self, request) -> Mapping[str, str]:
        """Return named continuity signals; override to add device or mTLS signals."""

        factors: dict[str, str] = {}
        if _boolean("SESSION_ARMOR_BIND_IP", True):
            factors["ip"] = get_client_ip(request)
        if _boolean("SESSION_ARMOR_BIND_USER_AGENT", True):
            factors["user_agent"] = request.META.get("HTTP_USER_AGENT", "") or _NO_USER_AGENT
        return factors

    def binding_digests(self, request) -> dict[str, str]:
        """Per-factor keyed digests of the current fingerprint, for diagnostics only.

        Each value is ``hash_ip(value, length=12)`` (audit pepper), so the ``ip``
        digest is a prefix of the audit ``ip_hash``. Raw factor values never leave.
        """

        return {name: hash_ip(value, length=12) for name, value in self._factor_items(request)}

    def get_critical_claims(self, user) -> Sequence[str]:
        """Return identity claims that must remain stable for the session."""

        return (
            str(getattr(user, "sub", "") or ""),
            str(getattr(user, "email", "") or ""),
        )

    def get_subject_identifier(self, user) -> str:
        """Return the subject's stable identifier: ``sub``, else ``pk``, else ``id``.

        An empty value counts as absent, so a user whose ``sub`` is ``""`` is
        named by its primary key instead of being refused on every request.
        """

        return subject_identifier(user)

    def get_sessions_valid_after(self, user) -> float | None:
        """Return the time (seconds since the epoch) before which ``user``'s sessions are revoked.

        Override it to sign a user out everywhere: store a timestamp when the
        password changes, an account is recovered or a device is reported
        lost, and return it here. Every session established before it is then
        terminated with ``session_revoked`` on its next request, wherever its
        cookie is, including a signed-cookie session no server can delete.
        ``None`` (the default) revokes nothing. Call :meth:`establish` after
        storing the timestamp to keep the session that made the change.
        """

        return None

    def get_impersonator(self, actor: str):
        """Return the user who is impersonating, from the subject identifier evidence names.

        An impersonated session is asked on every request whether its actor
        still stands: the session ends with ``session_revoked`` when this
        returns ``None``, when the user it returns is not active, or when
        :meth:`get_sessions_valid_after` revokes the actor's own session.

        The default looks the actor up by primary key and returns ``None``
        unless that user's subject identifier is ``actor``. Override it when
        :meth:`get_subject_identifier` names users by anything else.
        """

        from django.contrib.auth import get_user_model

        try:
            found = get_user_model()._default_manager.filter(pk=actor).first()
        except (TypeError, ValueError):
            return None
        if found is None or self.get_subject_identifier(found) != actor:
            return None
        return found

    def _impersonator_stands(self, grant: _impersonation.Grant) -> bool:
        actor = self.get_impersonator(grant.actor)
        if actor is None:
            logger.warning(
                "SessionArmor found no user for the actor of an impersonated session; "
                "override get_impersonator() if subject identifiers are not primary keys"
            )
            return False
        if getattr(actor, "is_active", True) is not True:
            return False
        valid_after = self.get_sessions_valid_after(actor)
        if valid_after is None:
            return True
        if _stored_timestamp(valid_after) is None:
            raise TypeError("get_sessions_valid_after() must return a timestamp or None.")
        return not grant.actor_started_at < valid_after

    def get_authentication_methods(self, request, user) -> Sequence[str]:
        """How ``user`` just signed in, for a session being established.

        Override it to return method names such as ``["pwd"]`` or
        ``["pwd", "otp"]`` when your login knows them; :meth:`establish` and
        ``establish_on_login`` record what it returns with the time of the
        login. Return only what the login verified. The default records
        nothing, and a session bound on first use never records any.
        """

        return ()

    def get_provider_session(self, request, user) -> ProviderSession | None:
        """Which sign-in at an identity provider ``user`` just came from.

        Override it when your OpenID Connect library calls ``login()`` itself,
        so that ``establish_on_login`` records it: return
        ``ProviderSession.from_id_token(claims)`` for the claims the library
        verified for this request. :meth:`establish` asks it unless it is
        given ``provider``. The default records nothing.
        """

        return None

    def reload_user(self, request):
        """Return who a connection that stays open is of, as they are now.

        Only with ``SESSION_ARMOR_RECHECK_INTERVAL``. ``request`` is the one
        that opened it, with the session as it is stored now. Django is asked
        whose session that is, so a user who was deactivated or whose password
        was changed is not signed in any more. A user that something else
        signed in is returned as they were: override this to look them up. The
        connection is closed when the user is not authenticated.
        """

        from django.contrib.auth import SESSION_KEY, get_user

        return get_user(request) if SESSION_KEY in request.session else request.user

    def is_passive(self, request) -> bool:
        """Whether a page sent this request by itself, so that it is no activity
        of the user: it asks for news every minute, or reconnects.

        Such a request is verified, and refused, like any other. The session is
        not marked as used, so that it times out although the page goes on
        asking. These are the paths of ``SESSION_ARMOR_PASSIVE_PATHS`` and those
        below them, and with ``SESSION_ARMOR_RECHECK_INTERVAL`` the requests of
        an ``EventSource``, which come again whenever a stream is cut. Anybody
        can send one that looks like the latter, so if it gets a page or data
        instead of an event stream, it counts after all. Override this to tell
        others, and return a bool.
        """

        return is_passive(request.path_info, _passive_paths()) or (
            recheck_interval() is not None and _opens_events(request)
        )

    def get_login_url(self, request) -> str:
        return getattr(settings, "LOGIN_URL", "/")

    def on_violation(self, request, reason: str) -> HttpResponseBase | None:
        return None

    def on_timeout(self, request, kind: str) -> None:
        return None

    def on_binding_change(self, request, factors: Sequence[str]) -> None:
        """Called when a binding change was observed and the session was kept.

        Only with ``SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"``. ``factors``
        names what changed (``("ip",)``), or is empty when that cannot be told.
        Use it to tell the user about a new device or to count changes; the
        ``session.binding_changed`` audit event is written either way. The
        request continues whatever this returns or raises.
        """

        return None

    def on_session_init(self, request) -> None:
        return None

    def get_client_label(self, request) -> str:
        """A short description of the client for its session record.

        Shown to the user on an "active sessions" page. The default is the
        User-Agent header; it is sanitised and cut to 200 characters when it
        is stored. Used only with ``SESSION_ARMOR_REGISTRY``.
        """

        return request.META.get("HTTP_USER_AGENT", "") or ""

    # -- session records (SESSION_ARMOR_REGISTRY) ----------------------------

    def session_identifier(self, request, user=None) -> str | None:
        """The identifier of this request's session, as evidence and records name it.

        ``None`` when the session holds no usable state. The value is not
        verified here: use it to mark "this session" in a list, not to trust.
        With a registry it stays the same for as long as the session lives,
        also when the state key is rotated. An impersonated session's
        identifier is that of its record, which is the actor's:
        ``end_session(actor, identifier)`` ends it.
        """

        subject = self.get_subject_identifier(request.user if user is None else user)
        nonce = request.session.get("_sa_nonce")
        if not subject or not isinstance(nonce, str) or len(nonce) != 64:
            return None
        return self._session_id(request, subject)

    @staticmethod
    def _session_id(request, subject: str, notes: Mapping[str, object] | None = None) -> str:
        """The identifier evidence and audit events carry: the name of the
        session's record. An impersonated session's record is its actor's.
        ``notes`` are those of a verification that just found it."""

        record = None if notes is None else notes.get("record")
        if isinstance(record, str):
            return record
        grant = _impersonation.stored(request.session)
        owner = grant.actor if isinstance(grant, _impersonation.Grant) else subject
        nonce = str(request.session["_sa_nonce"])
        book = _session_book()
        if book is not None:
            return book.known_as(nonce, owner)
        return _mac(IDENTIFIER_PURPOSE, (nonce, owner))

    def list_sessions(self, user) -> tuple[SessionRecord, ...]:
        """The user's live sessions, most recently seen first."""

        return self._book().ledger.live(self._subject(user), time.time())

    def end_session(self, user, session_identifier: str) -> bool:
        """End one of ``user``'s sessions. Returns whether it existed.

        Pass the signed-in user, never one named by the request, so a user can
        only end their own sessions. The session's next request is refused
        with ``session_ended``.
        """

        subject = self._subject(user)
        ended = self._book().ledger.end(subject, session_identifier)
        if ended:
            self._when_final(
                lambda: self._audit_ended(subject, (session_identifier,), "ended_on_request")
            )
        return ended

    def end_other_sessions(self, request, user=None, *, end_impersonations: bool = True) -> int:
        """End every session of the request's user except this one.

        Impersonated sessions of the user end as well, and are not in the
        number returned; ``end_impersonations=False`` leaves them. Asked for
        in an impersonated session, the audit event names the actor.
        """

        owner = request.user if user is None else user
        keep = self.session_identifier(request, owner)
        if keep is None:
            raise ValueError("This request has no established session to keep.")
        return self._end_all(
            self._subject(owner),
            keep,
            impersonations=end_impersonations,
            actor=self._asking(request),
            request=request,
        )

    def end_all_sessions(
        self, user, *, end_impersonations: bool = True, actor: str | None = None
    ) -> int:
        """End every session of ``user``: for an administrator or a password change.

        Impersonated sessions of the user end as well, and are not in the
        number returned; ``end_impersonations=False`` leaves them. ``actor``
        names who asked, in the audit event, when that was someone using the
        user's account in an impersonated session. It is written as you pass
        it: SessionArmor does not check who asked.
        """

        return self._end_all(
            self._subject(user), None, impersonations=end_impersonations, actor=actor
        )

    def _asking(self, request) -> str | None:
        """The actor of the impersonated session a request is served on."""

        mark = self._impersonated(request)
        if mark is not None:
            return mark.owner
        # Nothing marks a request to an exempt path: ask its session instead.
        return self._grant_actor(request)

    def credential_changed(
        self,
        request,
        user=None,
        *,
        credential: str = "password",
        keep_current: bool = True,
        end_impersonations: bool = True,
    ) -> int:
        """End ``user``'s other sessions because a credential changed. Returns how many.

        Call it when a password was changed, set or reset, or a second factor
        was added or removed. The session of this request is kept when it is
        an established session of that user, and its key is cycled; from a
        signed-out browser (a password reset) or for another user (an
        administrator's change) there is none to keep and every session ends.
        ``keep_current=False`` ends this one as well. ``credential`` names
        what changed in the ``session.ended`` audit event, whose reason is
        ``credential_changed``. Whoever is impersonating the user is signed
        out too, unless ``end_impersonations`` is false; an impersonated
        session that makes the change itself is kept like any other.
        """

        owner = request.user if user is None else user
        credential = credential_name(credential)
        subject = self._subject(owner)
        keep = self.session_identifier(request, owner) if keep_current else None
        count = self._end_all(
            subject,
            keep,
            reason="credential_changed",
            credential=credential,
            impersonations=end_impersonations,
            actor=self._asking(request),
            request=request,
        )
        if keep is not None:
            request.session.cycle_key()
        return count

    def end_provider_sessions(
        self,
        issuer: str | Sequence[str],
        *,
        subject: str | None = None,
        session_id: str | None = None,
        users: Iterable[object] = (),
        issued_at: float | None = None,
        signal_id: str | None = None,
        signal_type: str = "logout",
        now: float | None = None,
    ) -> int:
        """End the sessions that an identity provider says are over. Returns how many.

        The receivers in ``session_armor.identity_provider`` call it for a
        signal they verified. ``users`` are your own users, or their subject
        identifiers. See :meth:`session_armor.SessionGuard.end_provider_sessions`.
        """

        current = time.time() if now is None else now
        order = provider_order(
            issuer,
            subject=subject,
            session_id=session_id,
            users=[user if isinstance(user, str) else self._subject(user) for user in users],
            issued_at=issued_at,
            now=current,
        )

        def end_user(owner: str, only: Callable[[SessionRecord], bool]) -> int:
            return self._end_all(
                owner, None, reason=ENDED_REASON, only=only, signal=signal_id
            )

        def report(owner: str, identifiers: list[str]) -> None:
            self._when_final(
                lambda: self._audit_ended(owner, identifiers, ENDED_REASON, signal=signal_id)
            )

        count = self._provider_book().end(order, current, end_user=end_user, report=report)
        self._when_final(
            lambda: self._audit(
                lambda: provider_signal_entry(
                    signal_type, order.issuers[0], signal_id, order.issued_at, count
                ),
                "an identity provider's signal",
            )
        )
        return count

    def require_provider_registry(self) -> None:
        """Raise ``SessionConfigurationError`` unless :meth:`end_provider_sessions`
        can work: it needs a registry that can find sessions by provider."""

        self._provider_book()

    def provider_signal_seen(
        self,
        issuer: str,
        signal_id: str,
        *,
        remember_until: float | None = None,
        now: float | None = None,
    ) -> bool:
        """Whether a signal was remembered before, for a token that may be used
        once. With ``remember_until`` it is remembered from now on, at least
        until then."""

        book = self._provider_book()
        seen = book.seen(issuer, signal_id)
        if remember_until is not None and not seen:
            book.remember(
                issuer, signal_id, remember_until, time.time() if now is None else now
            )
        return seen

    @classmethod
    def end_sessions_on_credential_change(
        cls, sender=None, *, request=None, user=None, credential: str = "password", **kwargs
    ) -> None:
        """Signal receiver that calls :meth:`credential_changed`.

        For signals that send ``request`` and ``user`` when a credential has
        changed, such as django-allauth's ``password_changed``. It never fails
        the change that was just saved: a problem is logged as an error.
        Without a registry there is nothing to end, and it does nothing.
        """

        del sender, kwargs
        if request is None or user is None or not hasattr(request, "session"):
            return
        try:
            if _session_ledger() is None:
                return
            cls(lambda _request: HttpResponseBase()).credential_changed(
                request, user, credential=credential
            )
        except Exception:
            logger.error(
                "SessionArmor could not end the other sessions after a credential changed",
                exc_info=True,
            )

    @classmethod
    def forget_on_logout(cls, sender=None, *, request=None, user=None, **kwargs) -> None:
        """Signal receiver that ends the session at logout: its record is removed
        and the audit log says that the user signed out.

        Connect it once, next to :meth:`establish_on_login`::

            user_logged_out.connect(MySessionSecurity.forget_on_logout)

        The middleware also notices, once the view has answered, that a
        session it verified is gone. It does not on an exempt path. Without
        this receiver, a session that is signed out there stays listed until
        it idles out, and a copy of a client-held session (signed cookies)
        stays valid until then. It never fails a logout: a problem is logged
        as an error, and the same holds when the registry cannot be reached.
        """

        del sender, kwargs
        if request is None or user is None or not hasattr(request, "session"):
            return
        if getattr(request, _SWITCHING, False):
            # A logout inside impersonate() or end_impersonation(): the record
            # moves with the session when the block ends, or goes if it fails.
            return
        try:
            self = cls(lambda _request: HttpResponseBase())
            held = self._held(request, user)
            found = self._forget(request, user, level=logging.ERROR)
            journal = _journal(request)
            if held is None or (journal is not None and journal.terminating):
                # Not a session that verifies, or one that SessionArmor is
                # ending itself: the audit log says that, and why.
                return
            self._note_session(request, (user, held.identifier))
            self._ended(request, held, SIGNED_OUT, found)
        except Exception:
            logger.error("SessionArmor could not remove a session record", exc_info=True)

    def _book(self) -> SessionBook:
        book = _session_book()
        if book is None:
            raise SessionConfigurationError("SESSION_ARMOR_REGISTRY is not configured.")
        return book

    def _provider_book(self) -> ProviderBook:
        return ProviderBook(self._book().ledger)

    def _subject(self, user) -> str:
        """The subject a session may be of, or be asked about."""

        subject = self.get_subject_identifier(user)
        if not subject:
            raise ValueError("The user has no subject identifier.")
        return refuse_reserved(subject)

    def _end_all(
        self,
        subject: str,
        keep: str | None,
        *,
        reason: str = "ended_on_request",
        credential: str | None = None,
        impersonations: bool = True,
        actor: str | None = None,
        only: Callable[[SessionRecord], bool] | None = None,
        signal: str | None = None,
        request=None,
    ) -> int:
        asked_by = asking_actor(actor)

        def report(ended: list[str], running: int) -> None:
            self._when_final(
                lambda: self._audit_ended(
                    subject,
                    ended,
                    reason,
                    credential=credential,
                    impersonations=running,
                    actor=asked_by,
                    signal=signal,
                    request=request,
                )
            )

        return self._book().end_all(
            subject,
            keep,
            impersonations=impersonations,
            now=time.time(),
            report=report,
            only=only,
        )

    def _forget(self, request, user, *, level: int = logging.WARNING) -> bool | None:
        """Remove the record of the session a request holds, which is ending. A
        registry failure is logged, not raised: the record then lingers until
        it expires. Returns what :meth:`_remove` does."""

        found = True
        try:
            book = _session_book()
            subject = self.get_subject_identifier(user)
            nonce = request.session.get("_sa_nonce")
            if book is not None and isinstance(nonce, str) and len(nonce) == 64:
                # An impersonated session's record is its actor's. Unverified
                # state can name any actor, but a record is found only under
                # the name the state key gives this session's own nonce.
                grant = _impersonation.stored(request.session)
                if isinstance(grant, _impersonation.Grant):
                    found = book.forget(nonce, grant.actor, subject or None)
                elif subject:
                    found = book.forget(nonce, subject)
        except SessionConfigurationError:
            raise
        except Exception:
            logger.log(level, "SessionArmor could not remove a session record", exc_info=True)
            return None
        return found

    @staticmethod
    def _remove(session: Served, *, level: int = logging.WARNING) -> bool | None:
        """Remove the record of a session. Returns whether there was one, and
        ``None`` when the registry failed. Without a registry the answer is
        yes: nothing says that the session was over."""

        try:
            book = _session_book()
            if book is None:
                return True
            return book.forget(
                session.nonce,
                session.owner,
                None if session.grant is None else session.subject,
            )
        except Exception:
            logger.log(level, "SessionArmor could not remove a session record", exc_info=True)
            return None

    def _register(
        self, request, user, now: float, provider: ProviderKeys | None, *, new: bool
    ) -> None:
        """Store the session's record. ``provider`` is the sign-in at an
        identity provider it comes from, and ``new`` whether that is one the
        user has just completed."""

        book = _session_book()
        if book is None:
            return
        subject = self.get_subject_identifier(user)
        audit_limit = functools.partial(self._audit_limit, request)
        try:
            ip = get_client_ip(request)
            label = self.get_client_label(request)
            record = SessionRecord(
                subject=subject,
                session_identifier=book.name(request.session["_sa_nonce"], subject),
                established_at=now,
                last_seen_at=now,
                ip_hash=hash_ip(ip, length=32) if ip else None,
                client_label=label if isinstance(label, str) else "",
                provider=provider,
            )
            if provider is not None and new:
                ProviderBook(book.ledger).admit(provider, now)
            audit_limit(book.ledger.register(record, now, on_settled=audit_limit))
            if provider is not None:
                ProviderBook(book.ledger).confirm(record, self._audit_provider_ended)
        except BaseException as error:
            # A session that is not registered must not stay bound.
            self.discard_state(request.session)
            refused = refusal_reason(error)
            if refused is not None:
                self._audit(
                    lambda: refused_entry(subject, refused, self._address(request)),
                    "a refused sign-in",
                    request=request,
                    level=logging.WARNING,
                    denied=True,
                )
            raise

    def _audit_limit(self, request, ended: Sequence[SessionRecord]) -> None:
        for old in ended:
            self._when_final(
                functools.partial(
                    self._audit_ended,
                    old.subject,
                    (old.session_identifier,),
                    "session_limit",
                    request=request,
                )
            )

    def _audit_provider_ended(self, record: SessionRecord) -> None:
        self._audit_ended(record.subject, (record.session_identifier,), ENDED_REASON)

    @staticmethod
    def has_state(session) -> bool:
        """Whether ``session`` holds this release's state (what rebaseline_claims() needs)."""

        return bool(session.get("_sa_version") == _STATE_VERSION)

    @staticmethod
    def discard_state(session) -> None:
        """Forget SessionArmor state, current and legacy, at an authentication boundary."""

        for key in tuple(session.keys()):
            if str(key).startswith("_ss_") or str(key).startswith(_PREFIX):
                session.pop(key, None)

    def rebaseline_claims(self, request, user=None, *, refresh_assurance: bool = False) -> None:
        """Public API for a reviewed, legitimate server-side identity update.

        ``user`` defaults to ``request.user``. With ``refresh_assurance=True`` the
        request's trusted evidence is also re-verified and re-issued (reason
        ``claims_rebaselined``), as :meth:`refresh_assurance` does.
        """

        if request.session.get("_sa_version") != _STATE_VERSION:
            raise ValueError("SessionArmor state is not initialized.")
        subject = request.user if user is None else user
        request.session["_sa_claims_mac"] = self._claims_mac(subject)
        request.session["_sa_state_mac"] = self._state_mac(request, user=subject)
        self._keep_authentication_for(request, subject)
        if refresh_assurance:
            self._reissue_assurance(request, subject, "claims_rebaselined")

    def refresh_assurance(self, request, user=None) -> SessionAssurance | None:
        """Re-verify this request's session now and re-issue its evidence.

        Call it right before an authorization decision that runs long after the
        middleware. Only evidence this middleware already trusts is refreshed, so a
        refresh keeps or withdraws trust but never grants it; otherwise the request
        is left unchanged and None is returned. It never writes, flushes or
        redirects: on a violation the evidence becomes UNVERIFIED and the next
        request terminates the session normally.
        """

        return self._reissue_assurance(request, user, "reverified")

    def _reissue_assurance(self, request, user, reason: str) -> SessionAssurance | None:
        current = getattr(request, "session_assurance", None)
        if not isinstance(current, SessionAssurance) or not current.trusted:
            return None
        subject = request.user if user is None else user
        notes: dict[str, object] = {}
        try:
            now = time.time()
            violation = self._validate_state(
                request,
                now=now,
                absolute_timeout=_seconds("SESSION_ARMOR_ABSOLUTE_TIMEOUT", 28_800),
                idle_timeout=_seconds("SESSION_ARMOR_IDLE_TIMEOUT", 1_800),
                clock_skew=_seconds("SESSION_ARMOR_CLOCK_SKEW", 60, allow_zero=True),
                user=subject,
                notes=notes,
            )
            if violation is None and (
                self.get_subject_identifier(subject) != current.subject_identifier
            ):
                violation = "subject_changed"
            evidence = (
                SessionAssurance.unverified(violation)
                if violation is not None
                else self._assurance(request, now, notes, reason=reason, user=subject)
            )
        except SessionConfigurationError:
            raise
        except Exception:
            # As in __call__: withdraw trust, but keep the cause diagnosable.
            logger.warning("SessionArmor session re-verification failed", exc_info=True)
            evidence = SessionAssurance.unverified("session_evaluation_error")
        request.session_assurance = evidence
        return evidence

    def record_authentication(self, request, methods, user=None) -> SessionAssurance:
        """Record that the user has just proven ``methods`` in this session.

        Call it in the view that verified them, for example after checking a
        one-time code before a sensitive action. Each method gets the time of
        this call; one recorded earlier is renewed. The session is verified
        again first, its key is cycled (a session gains privileges here), and
        the request's evidence is re-issued with the record, so an
        authorization check later in the same request already sees it.

        SessionArmor verifies nothing about the method itself: pass only what
        your code verified. ``user`` defaults to ``request.user``.

        Raises ``PermissionError`` when this request's session is not one the
        middleware trusts, or no longer verifies. Nothing is recorded then: if
        the session stops verifying while the record is being written, the
        record is put back as it was.
        """

        names = _authentication.method_names(methods, allow_empty=False)
        current = getattr(request, "session_assurance", None)
        if not isinstance(current, SessionAssurance) or not current.trusted:
            raise PermissionError("record_authentication() requires a verified session.")
        subject = request.user if user is None else user
        # Re-verifies the state and the existing record before adding to them.
        if self._reissue_assurance(request, subject, "reverified") is None or not (
            request.session_assurance.trusted
        ):
            raise PermissionError("record_authentication() requires a verified session.")
        if _impersonation.stored(request.session) is not None:
            # Whatever the actor proves, the user did not prove it.
            raise PermissionError("An impersonated session records no authentication.")
        now = time.time()
        nonce = request.session["_sa_nonce"]
        found = _authentication.stored(request.session)
        events = () if isinstance(found, str) else found[0]
        before = {
            key: request.session[key]
            for key in (_authentication.EVENTS_KEY, _authentication.MAC_KEY)
            if key in request.session
        }
        self._store_authentication(
            request, subject, nonce, _authentication.recorded(events, names, now)
        )
        evidence = self._reissue_assurance(request, subject, "authentication_recorded")
        if evidence is None or not evidence.trusted:
            # The session stopped verifying in between (revoked, ended): leave
            # the record as it was. The next request terminates the session.
            for key in (_authentication.EVENTS_KEY, _authentication.MAC_KEY):
                request.session.pop(key, None)
            request.session.update(before)
            raise PermissionError("record_authentication() requires a verified session.")
        request.session.cycle_key()
        self._audit_authentication(request, subject, evidence.session_identifier, names)
        return evidence

    def _authentication_events(
        self, request, subject_user, nonce: str, *, started: float, now: float, clock_skew: int
    ) -> tuple[_authentication.AuthenticationEvents, str | None]:
        """The session's verified authentication record, or a violation.

        Call it only after the state MAC verified. A record that verifies with
        a retired key is re-signed with the current one.
        """

        found = _authentication.stored(request.session)
        if isinstance(found, str):
            return (), found
        events, mac = found
        if mac is None:
            return (), None
        subject = self.get_subject_identifier(subject_user)
        verified = _verified_with(
            lambda key: _mac(
                _authentication.MAC_PURPOSE,
                _authentication.mac_values(nonce, subject, events),
                key=key,
            ),
            mac,
        )
        if verified is None:
            return (), "state_integrity_failure"
        violation = _authentication.timeline_violation(
            events, started=started, now=now, clock_skew=clock_skew
        )
        if violation is not None:
            return (), violation
        if not verified:
            self._store_authentication(request, subject_user, nonce, events)
        return events, None

    def _keep_authentication_for(self, request, subject_user) -> None:
        """After a rebaseline: keep the record only if it is this subject's.

        The record names the subject it was made for. When the rebaseline
        changed the subject identifier, the record cannot be verified for the
        new one, so it is dropped and the user proves the methods again;
        signing an unverified record for the new subject would forge it.
        """

        found = _authentication.stored(request.session)
        keep = False
        if not isinstance(found, str) and isinstance(found[1], str):
            events, mac = found[0], found[1]
            subject = self.get_subject_identifier(subject_user)
            nonce = request.session.get("_sa_nonce")
            keep = isinstance(nonce, str) and bool(
                _verified_with(
                    lambda key: _mac(
                        _authentication.MAC_PURPOSE,
                        _authentication.mac_values(nonce, subject, events),
                        key=key,
                    ),
                    mac,
                )
                is not None
            )
        if not keep:
            request.session.pop(_authentication.EVENTS_KEY, None)
            request.session.pop(_authentication.MAC_KEY, None)

    def _store_authentication(
        self, request, subject_user, nonce: str, events: _authentication.AuthenticationEvents
    ) -> None:
        request.session[_authentication.EVENTS_KEY] = _authentication.to_state(events)
        request.session[_authentication.MAC_KEY] = _mac(
            _authentication.MAC_PURPOSE,
            _authentication.mac_values(
                nonce, self.get_subject_identifier(subject_user), events
            ),
        )

    @contextmanager
    def impersonate(
        self, request, user, *, reason: str, lifetime: int | None = None
    ) -> Iterator[None]:
        """Turn the signed-in actor's session into a session of ``user`` that names the actor.

        For support staff who need to see what a user sees. Decide first, in
        your own authorization, whether ``request.user`` may impersonate
        ``user``: SessionArmor does not. Use it around the code that makes the
        session the user's, as your login view would::

            with sessions.impersonate(request, customer, reason="ticket 4711"):
                login(request, customer, backend="django.contrib.auth.backends.ModelBackend")

        The request must hold the actor's own verified session; an
        impersonated session cannot impersonate. A login inside the block
        establishes nothing by itself. When the block ends, ``request.user``
        must be ``user``, and the session is then the user's with three
        differences. Evidence names the actor (``session_assurance.impersonator``)
        and carries no authentication methods, so whatever a step-up guards
        stays closed. It ends after ``SESSION_ARMOR_IMPERSONATION_LIFETIME``
        seconds, or the shorter ``lifetime``, and never later than the actor's
        own session would have; the request after that is refused with
        ``impersonation_expired``. And with a registry it takes no place among
        the user's sessions: it lives on the actor's record, so ending the
        actor's sessions ends it.

        ``reason`` is what the actor gave, such as a ticket number, and is
        audited. Raises ``PermissionError``, changing nothing, when the
        actor's session does not verify. If the block fails, or does not sign
        the session in as ``user``, the session is ended.
        """

        if not hasattr(request, "session"):
            raise SessionConfigurationError("impersonate() requires Django SessionMiddleware.")
        if not _boolean("SESSION_ARMOR_REQUIRE_ESTABLISH", False):
            # Otherwise a session that lost its state would be bound again on
            # first use, as an ordinary session of the user.
            raise SessionConfigurationError(
                "impersonate() requires SESSION_ARMOR_REQUIRE_ESTABLISH = True, so that a "
                "session without state is refused and never bound on first use."
            )
        actor = request.user
        actor_subject = self.get_subject_identifier(actor)
        target_subject = self.get_subject_identifier(user)
        if not target_subject:
            raise ValueError("impersonate() requires a subject identifier.")
        refuse_reserved(target_subject)
        if actor_subject == target_subject:
            raise ValueError("A user does not impersonate themselves.")
        text = _impersonation.reason_text(reason)
        seconds = _impersonation.lifetime_seconds(
            lifetime,
            _impersonation_lifetime(),
        )
        refusal = "impersonate() requires the actor's own session, and it must verify."
        evidence = self._reissue_assurance(request, actor, "reverified")
        if evidence is None or not evidence.trusted or evidence.impersonated:
            # The last: no impersonating from an impersonated session.
            raise PermissionError(refusal)
        now = time.time()
        started = float(request.session["_sa_started_at"])
        found = _authentication.stored(request.session)
        grant = _impersonation.Grant(
            actor=actor_subject,
            expires_at=min(
                now + seconds, started + _seconds("SESSION_ARMOR_ABSOLUTE_TIMEOUT", 28_800)
            ),
            reason=text,
            actor_started_at=started,
            actor_claims_mac=str(request.session["_sa_claims_mac"]),
            actor_events=() if isinstance(found, str) else found[0],
        )
        old_nonce = str(request.session["_sa_nonce"])
        record = str(evidence.session_identifier)
        # Before the block: a failure here changes nothing.
        claims_mac = self._claims_mac(user)
        failed = functools.partial(
            self._abandon,
            request,
            owner=actor_subject,
            subject=target_subject,
            grant=grant,
            record=record,
        )
        yield from self._switching(request, user, old_nonce, "impersonate()", failed)
        identifier = self._switch(
            request,
            user,
            old=Served(actor_subject, old_nonce, record),
            started=now,
            now=now,
            claims_mac=claims_mac,
            grant=grant,
            refusal=refusal,
            failed=failed,
        )
        try:
            request.session_assurance = self._assurance(
                request,
                now,
                {"record": identifier},
                reason="impersonation_started",
                user=user,
            )
        except BaseException:
            failed(nonces=(old_nonce, str(request.session.get("_sa_nonce", ""))))
            raise
        self._audit_impersonation(
            "session.impersonation_started",
            request,
            target_subject,
            identifier,
            grant,
            actor_session=record,
        )

    @contextmanager
    def end_impersonation(self, request, actor) -> Iterator[None]:
        """Return an impersonated session to the actor it names.

        Use it around the code that makes the session the actor's again::

            actor = User.objects.get(pk=request.session_assurance.impersonator)
            with sessions.end_impersonation(request, actor):
                login(request, actor, backend="django.contrib.auth.backends.ModelBackend")

        ``actor`` must be the user the session records
        (``session_assurance.impersonator`` is their subject identifier). The
        actor's session comes back as it was: the time it started, its claims
        and what it had proven, so impersonating neither extends a session nor
        adds to its evidence.

        Raises ``PermissionError``, changing nothing, when this is not a
        verified impersonated session of that actor. Also raises it, with the
        session ended, when the actor's own session is over in the meantime
        (its absolute timeout, a revocation, a changed claim): the actor then
        signs in again.
        """

        if not hasattr(request, "session"):
            raise SessionConfigurationError(
                "end_impersonation() requires Django SessionMiddleware."
            )
        target = request.user
        target_subject = self.get_subject_identifier(target)
        actor_subject = self.get_subject_identifier(actor)
        refusal = "end_impersonation() requires a verified impersonated session of this actor."
        evidence = self._reissue_assurance(request, target, "reverified")
        grant = _impersonation.stored(request.session)
        if (
            evidence is None
            or not evidence.trusted
            or not isinstance(grant, _impersonation.Grant)
            or not hmac.compare_digest(grant.actor.encode(), actor_subject.encode())
        ):
            raise PermissionError(refusal)
        old_nonce = str(request.session["_sa_nonce"])
        record = str(evidence.session_identifier)
        failed = functools.partial(
            self._abandon,
            request,
            owner=actor_subject,
            subject=target_subject,
            grant=grant,
            record=record,
        )
        yield from self._switching(request, actor, old_nonce, "end_impersonation()", failed)
        now = time.time()
        own = self._switch(
            request,
            actor,
            old=Served(target_subject, old_nonce, record, grant),
            started=grant.actor_started_at,
            now=now,
            claims_mac=grant.actor_claims_mac,
            events=grant.actor_events,
            refusal=refusal,
            failed=failed,
        )
        try:
            book = _session_book()
            if book is not None:
                book.unlink(old_nonce, actor_subject, target_subject)
        except Exception:
            # It names a session that no longer exists, and expires by itself.
            logger.warning("SessionArmor could not remove a session record", exc_info=True)
        self._audit_impersonation(
            "session.impersonation_ended",
            request,
            target_subject,
            record,
            grant,
            actor_session=own,
        )
        # The actor's session is back as it was; is it still a session?
        notes: dict[str, object] = {}
        try:
            violation = self._validate_state(
                request,
                now=now,
                absolute_timeout=_seconds("SESSION_ARMOR_ABSOLUTE_TIMEOUT", 28_800),
                idle_timeout=_seconds("SESSION_ARMOR_IDLE_TIMEOUT", 1_800),
                clock_skew=_seconds("SESSION_ARMOR_CLOCK_SKEW", 60, allow_zero=True),
                user=actor,
                notes=notes,
            )
        except SessionConfigurationError:
            raise
        except Exception:
            logger.warning("SessionArmor session evaluation failed", exc_info=True)
            violation = "session_evaluation_error"
        if violation is None:
            request.session_assurance = self._assurance(
                request, now, notes, reason="impersonation_ended", user=actor
            )
            return
        nonce, identifier = str(request.session["_sa_nonce"]), self._audited_name(request, notes)
        if violation in _RECORD_ENDING_REASONS or violation == "session_ended":
            self._forget(request, actor)
        request.session.flush()
        request.session_assurance = SessionAssurance.unverified(violation)
        self._accounted_for(request, nonce)
        self._audit_termination(request, actor, violation, session_identifier=identifier)
        base = getattr(request, "_request", request)
        base.user = _signed_out_user()
        raise PermissionError("The actor's own session is over: sign in again.")

    def _abandon(
        self,
        request,
        *,
        owner: str,
        subject: str,
        grant: _impersonation.Grant,
        record: str,
        nonces: Sequence[str],
        reason: str = "impersonation_failed",
    ) -> None:
        """End a session whose switch between an actor and a user did not complete.

        A half-switched session belongs to nobody: the session is flushed,
        the request is signed out, the record it had is removed and the
        failure is audited with the actor and the user. ``record`` is the
        session's identifier before the switch, and ``nonces`` are the ones a
        record may be named after. Nothing here raises.
        """

        try:
            request.session.flush()
        except Exception:
            logger.error("SessionArmor could not flush a half-switched session", exc_info=True)
            for key in list(request.session.keys()):
                request.session.pop(key, None)
        self._mark_impersonated(request, None)
        base = getattr(request, "_request", request)
        base.user = _signed_out_user()
        if base is not request and hasattr(request, "user"):
            request.user = base.user
        request.session_assurance = SessionAssurance.unverified(reason)
        journal = _journal(request)
        for nonce in nonces:
            if len(nonce) != 64:
                continue
            half = Served(subject, nonce, None, grant)
            self._remove(half)
            self._accounted_for(request, nonce)
            if journal is not None:
                journal.renamed.append(self._told(_Open(half)))
        self._audit_impersonation(
            "session.impersonation_failed", request, subject, record, grant
        )

    def _switching(
        self,
        request,
        expected,
        old_nonce: str,
        what: str,
        failed: Callable[..., None],
    ) -> Iterator[None]:
        """Run the caller's block, which makes the session ``expected``'s.

        If it fails, or leaves another user in the session, the session is
        ended with the record it had: a half-switched session belongs to
        nobody.
        """

        # login() may be given the request a framework wraps (DRF) or the one
        # it wraps: the flag is read from either.
        flagged = {id(item): item for item in (request, getattr(request, "_request", request))}
        for item in flagged.values():
            setattr(item, _SWITCHING, True)
        try:
            yield
        except BaseException:
            failed(nonces=(old_nonce,))
            raise
        finally:
            for item in flagged.values():
                setattr(item, _SWITCHING, False)
        if not is_authenticated(request) or (
            self.get_subject_identifier(request.user) != self.get_subject_identifier(expected)
        ):
            failed(nonces=(old_nonce,))
            raise SessionConfigurationError(
                f"The block under {what} must sign the session in as the user it names."
            )

    def _switch(
        self,
        request,
        user,
        *,
        old: Served,
        started: float,
        now: float,
        claims_mac: str,
        refusal: str,
        failed: Callable[..., None],
        grant: _impersonation.Grant | None = None,
        events: _authentication.AuthenticationEvents = (),
    ) -> str:
        """Write new state of ``user`` under a new nonce, in place of ``old``.

        The registry record, whose owner is the same before and after, moves
        to the new nonce: a copy of the state that is replaced stops working,
        and the session limit is not applied to a session that already
        counted. Returns the session's new identifier. The caller's block has
        already made the session ``user``'s, so any failure here ends the
        session (``failed``): it is never left signed in without its state.
        """

        owner = old.owner
        nonce = secrets.token_hex(32)
        ended = False
        try:
            subject = self.get_subject_identifier(user)
            binding = self._binding_mac(request)
            identifier = _mac(IDENTIFIER_PURPOSE, (nonce, owner))
            book = _session_book()
            if book is not None and not book.move(str(old.identifier), nonce, owner):
                # Ended between the verification and here.
                ended = True
                raise PermissionError(refusal)
            if book is not None and grant is not None:
                book.link(nonce, owner, subject, now, grant.expires_at)
            request.session.cycle_key()
            self.discard_state(request.session)
            request.session.update(
                {
                    "_sa_version": _STATE_VERSION,
                    "_sa_nonce": nonce,
                    "_sa_started_at": started,
                    "_sa_seen_at": now,
                    "_sa_binding_mac": binding,
                    "_sa_claims_mac": claims_mac,
                }
            )
            if grant is not None:
                request.session[_impersonation.STATE_KEY] = _impersonation.to_state(grant)
                request.session[_impersonation.MAC_KEY] = _mac(
                    _impersonation.MAC_PURPOSE,
                    _impersonation.mac_values(nonce, subject, grant),
                )
            request.session["_sa_state_mac"] = self._state_mac(request, user=user)
            request.session[_binding.FACTORS_KEY] = self._factor_digests(request)
            if events:
                self._store_authentication(request, user, nonce, events)
        except BaseException:
            failed(
                nonces=(old.nonce, nonce),
                reason="session_ended" if ended else "impersonation_failed",
            )
            raise
        session = Served(subject, nonce, identifier, grant)
        self._mark_impersonated(request, None if grant is None else session)
        if grant is None:
            # The session is the actor's own again.
            self._note_actor(request, None)
        self._note_session(request, (user, identifier))
        self._accounted_for(request, old.nonce)
        journal = _journal(request)
        if journal is None:
            _connections.recheck((old.subject,))
        else:
            journal.renamed.append(self._told(_Open(old)))
            self._open(journal, _Open(session, fresh=True))
        return identifier

    def establish(
        self,
        request,
        user=None,
        *,
        authentication_methods=None,
        provider: ProviderSession | None = None,
    ) -> None:
        """Bind the session while the login request is still being answered.

        Call it from the login view once the session holds the new identity
        (after ``login()`` or its equivalent), passing the user the next
        request will see. The cookie the login response sets is then already
        bound to this client. Otherwise the first later request presenting
        that cookie, from any client, sets the baseline, and with a stateless
        backend such as signed cookies the unbound cookie stays usable until
        it expires. Assurance evidence is published from the next request.

        ``authentication_methods`` names how the user just signed in
        (``["pwd"]``, ``["pwd", "otp"]``); without it,
        :meth:`get_authentication_methods` is asked. The methods reach
        evidence with the time of this call.

        ``provider`` says which sign-in at an identity provider the session
        comes from, so that the provider can end it
        (``session_armor.identity_provider``); without it,
        :meth:`get_provider_session` is asked. It needs a registry. Raises
        :class:`~session_armor.identity_provider.ProviderSessionEnded` when
        the provider ended the sign-in after it issued the ID token, or issued
        it longer ago than ``SESSION_ARMOR_ABSOLUTE_TIMEOUT`` or a day, when
        nobody can tell any more; the session is then left unestablished. A
        session that is established again without it still counts as one from
        the sign-in it came from.

        Raises ``PermissionError``, changing nothing, for an impersonated
        session: :meth:`end_impersonation` returns it to its actor first. The
        ``establish_on_login`` receiver logs that and leaves the session
        impersonated.
        """

        if not hasattr(request, "session"):
            raise SessionConfigurationError("establish() requires Django SessionMiddleware.")
        if getattr(request, _SWITCHING, False):
            # A login inside impersonate() or end_impersonation(): the session
            # is bound when that block ends, and not as an ordinary sign-in.
            return
        if (
            self._impersonated(request) is not None
            or _impersonation.STATE_KEY in request.session
            or _impersonation.MAC_KEY in request.session
        ):
            # Establishing it would make it an ordinary session of the user,
            # without the actor's name or the deadline. The request is asked
            # as well as the session: Django's login() flushes the session,
            # markers included, when the password hash or the user changed.
            raise PermissionError(
                "An impersonated session cannot be established: end the impersonation "
                "with end_impersonation(), or sign out, before a sign-in."
            )
        subject = request.user if user is None else user
        if not self.get_subject_identifier(subject):
            raise ValueError("establish() requires a subject identifier.")
        refuse_reserved(self.get_subject_identifier(subject))
        methods = _authentication.method_names(
            self.get_authentication_methods(request, subject)
            if authentication_methods is None
            else authentication_methods
        )
        if provider is None:
            provider = self.get_provider_session(request, subject)
        if provider is not None:
            provider_keys(provider)
            self._provider_book()
        self._init_session(
            request, time.time(), user=subject, methods=methods, provider=provider
        )

    @classmethod
    def establish_on_login(cls, sender=None, *, request=None, user=None, **kwargs) -> None:
        """Signal receiver that calls :meth:`establish` for every Django login.

        Connect it once, for example in ``AppConfig.ready()``::

            user_logged_in.connect(MySessionSecurity.establish_on_login)

        ``django.contrib.auth.login()`` then binds each new session to the
        client that logged in, which ``SESSION_ARMOR_REQUIRE_ESTABLISH = True``
        requires. A login that cannot be bound (no request, no session, no
        client address behind the configured proxies) is logged and left
        unestablished rather than failing the login: with the setting on, its
        first request is refused; with it off, that request binds the session.
        Configuration errors still propagate.
        """

        del sender, kwargs
        if request is None or user is None:
            logger.warning("SessionArmor could not establish a login without a request and user")
            return
        try:
            cls(lambda _request: HttpResponseBase()).establish(request, user)
        except SessionConfigurationError:
            raise
        except Exception:
            # The record adds no request path, header or claim value of its own.
            logger.warning("SessionArmor could not establish the session at login", exc_info=True)

    def _factor_items(
        self, request, *, exact_ip: bool = False, exact_user_agent: bool = False
    ) -> tuple[tuple[str, str], ...]:
        factors = self.get_fingerprint_factors(request)
        if not isinstance(factors, Mapping):
            raise TypeError("get_fingerprint_factors() must return a mapping.")
        ipv4, ipv6 = _binding_prefixes()
        if not exact_ip and (ipv4, ipv6) != (32, 128) and isinstance(factors.get("ip"), str):
            # Bind to the client's network instead of its exact address.
            factors = {**factors, "ip": binding_address(factors["ip"], ipv4, ipv6)}
        if (
            not exact_user_agent
            and _user_agent_binding() == _binding.USER_AGENT_STABLE
            and isinstance(factors.get("user_agent"), str)
        ):
            # Bind to the browser and platform, not to their version numbers.
            factors = {
                **factors,
                "user_agent": _binding.stable_user_agent(factors["user_agent"]),
            }
        if len(factors) > MAX_BINDING_FACTORS:
            raise ValueError("too many fingerprint factors.")
        items: list[tuple[str, str]] = []
        for name, value in sorted(factors.items()):
            if (
                not isinstance(name, str)
                or not name
                or len(name) > 64
                or not isinstance(value, str)
                or not value
            ):
                raise ValueError("fingerprint factors require bounded names and non-empty values.")
            items.append((name, value))
        if not items and _boolean("SESSION_ARMOR_REQUIRE_BINDING", True):
            raise SessionConfigurationError(
                "At least one fingerprint factor is required by SESSION_ARMOR_REQUIRE_BINDING."
            )
        return tuple(items)

    def _binding_mac(
        self,
        request,
        *,
        key: bytes | None = None,
        exact_ip: bool = False,
        exact_user_agent: bool = False,
    ) -> str:
        items = self._factor_items(request, exact_ip=exact_ip, exact_user_agent=exact_user_agent)
        flattened = tuple(part for pair in items for part in pair)
        return _mac("session-armor:binding:v1", flattened, key=key)

    @staticmethod
    def _stricter_bindings() -> tuple[tuple[bool, bool], ...]:
        """``(exact_ip, exact_user_agent)`` for each stricter form a session may
        still be bound in, from before a binding setting was relaxed."""

        network = _binding_prefixes() != (32, 128)
        stable = _user_agent_binding() == _binding.USER_AGENT_STABLE
        forms: list[tuple[bool, bool]] = []
        if network:
            forms.append((True, False))
        if stable:
            forms.append((False, True))
        if network and stable:
            forms.append((True, True))
        return tuple(forms)

    def _factor_digests(self, request) -> dict[str, str]:
        return _binding.factor_digests(
            request.session["_sa_nonce"],
            self._factor_items(request),
            lambda purpose, values: _mac(purpose, values),
        )

    def _changed_factors(self, request, nonce: str) -> tuple[str, ...] | None:
        """Which factors differ from the session's binding, for the audit event."""

        try:
            macs = [
                (lambda purpose, values, key=key: _mac(purpose, values, key=key))
                for key in (None, *_fallback_keys())
            ]
            # A factor that matches in the form the session was bound in,
            # before a setting was relaxed, did not change.
            forms = [self._factor_items(request)] + [
                self._factor_items(request, exact_ip=exact_ip, exact_user_agent=exact_user_agent)
                for exact_ip, exact_user_agent in self._stricter_bindings()
            ]
            return _binding.changed_factors(
                request.session.get(_binding.FACTORS_KEY), nonce, forms, macs
            )
        except Exception:
            # A diagnosis for the audit log: it never ends or keeps a session.
            return None

    def _claims_mac(self, user, *, key: bytes | None = None) -> str:
        claims = self.get_critical_claims(user)
        if isinstance(claims, str) or not isinstance(claims, Sequence):
            raise TypeError("get_critical_claims() must return a sequence of strings.")
        return _mac("session-armor:claims:v1", tuple(claims), key=key)

    def _state_mac(self, request, *, user=None, key: bytes | None = None) -> str:
        subject = request.user if user is None else user
        values = (
            str(request.session.get("_sa_version", "")),
            str(request.session.get("_sa_nonce", "")),
            format(float(request.session.get("_sa_started_at", 0)), ".17g"),
            format(float(request.session.get("_sa_seen_at", 0)), ".17g"),
            str(request.session.get("_sa_binding_mac", "")),
            str(request.session.get("_sa_claims_mac", "")),
            self.get_subject_identifier(subject),
            *_impersonation.state_mac_values(request.session),
        )
        return _mac("session-armor:state:v1", values, key=key)

    def _init_session(
        self,
        request,
        now: float,
        *,
        user=None,
        methods: Sequence[str] = (),
        provider: ProviderSession | None = None,
        first_use: bool = False,
    ) -> None:
        subject = request.user if user is None else user
        owner = refuse_reserved(self.get_subject_identifier(subject))
        came_from = None if provider is None else provider_keys(provider)
        replaced = self._held(request, subject)
        found: bool | None = True
        book = _session_book()
        if book is not None:
            if came_from is None:
                # Nobody said otherwise: it is still a session from the sign-in
                # it came from, which the provider can end.
                came_from = book.came_from(request.session.get("_sa_nonce"), owner)
            # Establishing again replaces the session: its old record goes too,
            # so the same session is never counted twice against the limit.
            found = self._forget(request, subject)
        fresh = getattr(request, _FRESH_KEY, None)
        if fresh is None or fresh != getattr(request.session, "session_key", None):
            # Not when this request established the session already: whatever
            # noted the new key since then would be left with one that is gone.
            request.session.cycle_key()
            setattr(request, _FRESH_KEY, getattr(request.session, "session_key", None))
        self.discard_state(request.session)
        if replaced is not None:
            self._ended(request, replaced, REPLACED, found)
        request.session.update(
            {
                "_sa_version": _STATE_VERSION,
                "_sa_nonce": secrets.token_hex(32),
                "_sa_started_at": now,
                "_sa_seen_at": now,
                "_sa_binding_mac": self._binding_mac(request),
                "_sa_claims_mac": self._claims_mac(subject),
            }
        )
        request.session["_sa_state_mac"] = self._state_mac(request, user=subject)
        request.session[_binding.FACTORS_KEY] = self._factor_digests(request)
        if methods:
            self._store_authentication(
                request,
                subject,
                request.session["_sa_nonce"],
                _authentication.recorded((), methods, now),
            )
        self._register(request, subject, now, came_from, new=provider is not None)
        self._begin(
            request, subject, owner, methods=methods, provider=provider, first_use=first_use
        )
        self.on_session_init(request)

    def _validate_state(
        self,
        request,
        *,
        now: float,
        absolute_timeout: int,
        idle_timeout: int,
        clock_skew: int,
        notes: dict[str, object],
        user=None,
        rebind: bool = False,
        passive: bool = False,
        again: bool = False,
    ) -> str | None:
        """Why the session is not usable, or ``None``.

        ``notes`` receives what the caller may need to know: ``owner``, whose
        the session's record is, once the state is verified; ``record``, the
        name of that record; ``impersonator``, once the grant is verified;
        ``changed``, the binding factors that differ; and ``observed``, when a
        binding change was seen and not enforced. Only with ``rebind`` is such
        a session bound to this client, and reported by the caller, so that
        one change is reported once.

        A ``passive`` request does not mark the session's record as seen.
        ``again`` is a look at a session that is not being used, by a request
        that :func:`~._live.as_stored` made. It does not either, and ``notes``
        receives ``until``, when the session times out if nobody uses it.
        """

        claims_user = request.user if user is None else user
        subject = self.get_subject_identifier(claims_user)
        refuse_reserved(subject)
        if request.session.get("_sa_version") != _STATE_VERSION:
            return "unsupported_security_state"
        if not _STATE_KEYS <= set(request.session.keys()):
            return "partial_security_state"
        nonce = request.session.get("_sa_nonce")
        if not isinstance(nonce, str) or len(nonce) != 64:
            return "invalid_security_state"
        started = _stored_timestamp(request.session.get("_sa_started_at"))
        seen = _stored_timestamp(request.session.get("_sa_seen_at"))
        if started is None or seen is None or seen < started:
            return "invalid_security_state"

        stored_binding = request.session.get("_sa_binding_mac")
        stored_claims = request.session.get("_sa_claims_mac")
        stored_state = request.session.get("_sa_state_mac")
        if (
            not isinstance(stored_binding, str)
            or not isinstance(stored_claims, str)
            or not isinstance(stored_state, str)
        ):
            return "invalid_security_state"
        # Integrity first: the timestamps are acted on only once the state MAC
        # covers them. Otherwise altered state with old timestamps would be
        # reported, and audited, as a routine timeout.
        state = _verified_with(
            lambda key: self._state_mac(request, user=user, key=key), stored_state
        )
        if state is None:
            return "state_integrity_failure"
        grant = _impersonation.stored(request.session)
        if grant is None:
            notes["owner"] = subject
        if started > now + clock_skew or seen > now + clock_skew:
            return "future_security_state"
        _events, violation = self._authentication_events(
            request,
            claims_user,
            nonce,
            started=started,
            now=now,
            clock_skew=clock_skew,
        )
        if violation is not None:
            return violation
        if isinstance(grant, str):
            return grant
        granted: bool | None = True
        if grant is not None:
            found = grant
            granted = _verified_with(
                lambda key: _mac(
                    _impersonation.MAC_PURPOSE,
                    _impersonation.mac_values(nonce, subject, found),
                    key=key,
                ),
                str(request.session[_impersonation.MAC_KEY]),
            )
            if granted is None:
                return "state_integrity_failure"
            # Verified: a termination may name who was using the session.
            notes["impersonator"] = notes["owner"] = grant.actor
            violation = _impersonation.violation(
                grant, started=started, now=now, clock_skew=clock_skew
            )
            if violation is not None:
                return violation
            if user is None and not self._impersonator_stands(grant):
                # The actor was revoked, deactivated or removed: so is this session.
                return "session_revoked"
        valid_after = self.get_sessions_valid_after(claims_user)
        if valid_after is not None:
            if _stored_timestamp(valid_after) is None:
                # Contained by the caller: an unusable answer never keeps a session.
                raise TypeError("get_sessions_valid_after() must return a timestamp or None.")
            if started < valid_after:
                return "session_revoked"
        if now - started > absolute_timeout:
            return "absolute_timeout"
        # An impersonated session lives on its actor's record: ending the
        # actor's sessions ends it, and it takes no place among the user's.
        owner = subject if grant is None else grant.actor
        known: SessionRecord | None = None
        idle_since = seen
        if again:
            book = _session_book()
            if book is not None:
                known = book.look(nonce, owner)
                if known is None:
                    return "session_ended"
                if request.session.held_by_client:
                    # What the browser held then says nothing of the requests
                    # since. The record trails them by up to this much. A
                    # session that may still be in use is not given up.
                    trails = _registry_settings()[3]
                    idle_since = max(seen, known.last_seen_at + trails)
                    request.session["_sa_seen_at"] = max(seen, known.last_seen_at)
            ends = [started + absolute_timeout, idle_since + idle_timeout]
            notes["until"] = min(ends if grant is None else [*ends, grant.expires_at])
        if now - idle_since > idle_timeout:
            return "idle_timeout"
        binding = _verified_with(lambda key: self._binding_mac(request, key=key), stored_binding)
        if binding is None:
            # State bound before a binding setting was relaxed (a network in
            # place of the address, the User-Agent without its versions) names
            # the exact value. That is the stricter match, so accept it and
            # re-sign below in the configured form.
            for exact_ip, exact_user_agent in self._stricter_bindings():

                def stricter(
                    key: bytes | None, ip: bool = exact_ip, agent: bool = exact_user_agent
                ) -> str:
                    return self._binding_mac(
                        request, key=key, exact_ip=ip, exact_user_agent=agent
                    )

                if _verified_with(stricter, stored_binding) is not None:
                    binding = False
                    break
        observed = False
        if binding is None:
            notes["changed"] = self._changed_factors(request, nonce)
            if _binding_enforcement() != _binding.OBSERVE:
                return "fingerprint_mismatch"
            # Not enforced: the session is kept. It is bound to this client,
            # and the change reported, only if nothing else ends the session;
            # without ``rebind`` that is left to the next request.
            observed, binding = rebind, not rebind
        claims: bool | None = True
        if _boolean("SESSION_ARMOR_DETECT_CLAIM_DRIFT", True):
            claims = _verified_with(
                lambda key: self._claims_mac(claims_user, key=key), stored_claims
            )
            if claims is None:
                return "claim_drift"
        if not (state and binding and claims and granted):
            # Verified with a retired key: re-sign what was verified with the
            # current key, so the fallback is needed for one request only.
            if not binding:
                request.session["_sa_binding_mac"] = self._binding_mac(request)
                request.session[_binding.FACTORS_KEY] = self._factor_digests(request)
            if not claims:
                request.session["_sa_claims_mac"] = self._claims_mac(claims_user)
            if grant is not None and not granted:
                request.session[_impersonation.MAC_KEY] = _mac(
                    _impersonation.MAC_PURPOSE,
                    _impersonation.mac_values(nonce, subject, grant),
                )
            request.session["_sa_state_mac"] = self._state_mac(request, user=user)
        book = _session_book()
        if book is not None:
            record = (
                book.find(nonce, owner, None if passive else now)
                if known is None
                else known.session_identifier
            )
            if record is None:
                # Ended from another session, by an administrator, or by the limit.
                return "session_ended"
            if grant is not None and not book.linked(nonce, grant.actor, subject):
                # The user's sessions were ended, as after a changed password. The
                # actor's record of this session is removed when it is terminated.
                return "session_ended"
            notes["record"] = record
        if observed:
            notes["observed"] = True
        return None

    def _look_again(
        self, request, opened_with: SessionAssurance
    ) -> tuple[_connections.Found, SessionAssurance | None]:
        """Verify the session of a request that was answered before, as it is
        stored now. It changes nothing, and is no activity of the user."""

        from django.contrib.auth import SESSION_KEY

        asked = as_stored(request)
        if not asked.session.keys():
            # Signed out, ended from elsewhere, expired, or given another key.
            return _connections.Found("session_ended"), None
        if SESSION_KEY in request.session and SESSION_KEY not in asked.session:
            return _connections.Found("unauthenticated"), None
        asked.user = self.reload_user(asked)
        if not is_authenticated(asked):
            return _connections.Found("unauthenticated"), None
        if self.get_subject_identifier(asked.user) != opened_with.subject_identifier:
            # The application still has the user that the connection was opened by.
            return _connections.Found("subject_changed"), None
        return self._look_at(asked, _read_limits(), {})

    def _look_at(
        self, asked, limits: _Limits, notes: dict[str, object]
    ) -> tuple[_connections.Found, SessionAssurance | None]:
        """Verify the session of a request that :func:`~._live.as_stored` made
        for a user who is signed in, and change nothing."""

        if "_sa_version" not in asked.session:
            partial = any(str(key).startswith(_PREFIX) for key in asked.session.keys())
            return _connections.Found(
                "partial_security_state" if partial else "session_not_established"
            ), None
        now = time.time()
        violation = self._validate_state(
            asked,
            now=now,
            absolute_timeout=limits.absolute_timeout,
            idle_timeout=limits.idle_timeout,
            clock_skew=limits.clock_skew,
            notes=notes,
            again=True,
        )
        if violation is not None:
            return _connections.Found(violation), None
        assurance = self._assurance(asked, now, notes)
        return _connections.Found(None, cast(float, notes["until"])), assurance

    def _rests_on(self, assurance: SessionAssurance) -> set[str]:
        """The subjects whose sessions a connection depends on."""

        target, actor = str(assurance.subject_identifier), assurance.impersonator
        if actor is None:
            return {target}
        book = _session_book()
        return {actor, target} if book is None else book.impersonation_rests_on(actor, target)

    def recheck_connections(self, user) -> int:
        """Look at the event streams and WebSockets of ``user`` now, not when
        ``SESSION_ARMOR_RECHECK_INTERVAL`` has passed.

        That happens by itself when this process ends a session of theirs.
        Call it in every process when something else did: you deactivated the
        user, stored a time that :meth:`get_sessions_valid_after` returns, or
        another server says in a message that it ended a session. It returns
        how many of them this process has, without waiting: each is closed if
        its session is over. From any thread.
        """

        return _connections.recheck((self._subject(user),))

    def _assurance(
        self,
        request,
        now: float,
        notes: Mapping[str, object],
        *,
        reason: str = "validated",
        user=None,
    ) -> SessionAssurance:
        """Evidence of a session that just verified, with the ``notes`` of that."""

        subject = self.get_subject_identifier(request.user if user is None else user)
        if not subject:
            raise ValueError("an authenticated session requires a stable subject identifier.")
        # A binding that is only observed vouches for nothing.
        factors = (
            ()
            if _binding_enforcement() == _binding.OBSERVE
            else tuple(name for name, _value in self._factor_items(request))
        )
        session_identifier = self._session_id(request, subject, notes)
        # Stored times may lead this clock by up to SESSION_ARMOR_CLOCK_SKEW (another
        # instance wrote them); evidence never reports activity after its verification.
        established = min(float(request.session["_sa_started_at"]), now)
        # _validate_state verified this record before this evidence is built.
        found = _authentication.stored(request.session)
        events = () if isinstance(found, str) else found[0]
        # _validate_state verified the grant as well.
        grant = _impersonation.stored(request.session)
        impersonated = isinstance(grant, _impersonation.Grant)
        return SessionAssurance(
            status=AssuranceStatus.TRUSTED,
            reason=reason,
            impersonator=grant.actor if isinstance(grant, _impersonation.Grant) else None,
            impersonation_expires_at=(
                max(grant.expires_at, now) if isinstance(grant, _impersonation.Grant) else None
            ),
            subject_identifier=subject,
            session_identifier=session_identifier,
            established_at=established,
            verified_at=now,
            last_activity_at=min(float(request.session["_sa_seen_at"]), now),
            binding_factors=factors,
            claims_bound=_boolean("SESSION_ARMOR_DETECT_CLAIM_DRIFT", True),
            authentication=(
                ()
                if impersonated
                else _authentication.as_evidence(events, established=established, now=now)
            ),
        )

    def _terminate(
        self,
        request,
        reason: str,
        factors: object = None,
        impersonator: object = None,
        session_identifier: str | None = None,
    ) -> HttpResponseBase:
        request.session_assurance = SessionAssurance(
            status=AssuranceStatus.UNVERIFIED,
            reason=reason,
        )
        if isinstance(impersonator, str) and impersonator:
            self._note_actor(request, impersonator)
        # A hook may sign the user out; the event names whose session this was.
        user = getattr(request, "user", None)
        self._note_session(request, (user, session_identifier))
        journal = _journal(request)
        if journal is not None:
            journal.terminating = True
            for nonce in tuple(journal.open):
                # Bound on first use a moment ago.
                self._accounted_for(request, nonce)
        custom = None
        login_url = "/"
        try:
            custom = self.on_violation(request, reason)
        except Exception:
            logger.exception("SessionArmor violation hook failed")
        try:
            candidate = self.get_login_url(request)
            if isinstance(candidate, Promise):
                # LOGIN_URL may be lazy, e.g. reverse_lazy("login").
                candidate = str(candidate)
            if isinstance(candidate, str) and candidate:
                login_url = candidate
        except Exception:
            logger.exception("SessionArmor login URL hook failed")
        # A session that was ended has no record of its own left, and an
        # impersonated one may still have the other half: its link when the
        # actor's sessions were ended, its record when the user's were.
        if (reason in _RECORD_ENDING_REASONS or reason == "session_ended") and user is not None:
            try:
                self._forget(request, user)
            except SessionConfigurationError:
                # Reported by the next request; this one still ends the session.
                logger.warning("SessionArmor could not remove a session record", exc_info=True)
        try:
            request.session.flush()
        except Exception as error:
            raise RuntimeError("SessionArmor could not invalidate the session.") from error
        try:
            # Only now is it gone for whoever looks. Its record was before.
            _connections.recheck((self.get_subject_identifier(user),))
        except Exception:
            logger.warning("SessionArmor could not check a user's connections", exc_info=True)
        self._audit_termination(
            request, user, reason, factors, impersonator, session_identifier
        )
        if custom is not None:
            if isinstance(custom, HttpResponseBase):
                self._clear_site_data(custom)
                return custom
            logger.error("SessionArmor ignored an invalid violation-hook response")
        response = redirect(login_url)
        self._clear_site_data(response)
        return response

    # -- the audit log ------------------------------------------------------

    @staticmethod
    def _address(request) -> str | None:
        """The pseudonym of the client's address, as audit events carry it."""

        ip = get_client_ip(request)
        return hash_ip(ip, length=32) if ip else None

    def _audit_termination(
        self,
        request,
        user,
        reason: str,
        factors: object = None,
        impersonator: object = None,
        session_identifier: str | None = None,
    ) -> None:
        """Record an invalidated session.

        The event names the reason, the subject, the session once its state
        verified, and the keyed IP hash that AuditMiddleware records, never a
        path, User-Agent or raw address. A timeout is routine (INFO); any
        other reason is a refused request (WARNING, ``AUDIT_DENIED``).
        """

        timeout = reason in _TIMEOUT_REASONS

        def entry() -> Mapping[str, object]:
            subject = sanitize_for_log(self.get_subject_identifier(user), max_length=500)
            event: dict[str, object] = {
                "event": "session.terminated",
                "reason": reason,
                "uid": subject or None,
                "ip_hash": self._address(request),
            }
            if session_identifier is not None:
                event["sid"] = short_identifier(session_identifier)
            if isinstance(factors, tuple) and factors:
                # Which binding factors changed: names only, never a value.
                event["factors"] = [sanitize_for_log(name, max_length=64) for name in factors]
            if isinstance(impersonator, str):
                event["actor"] = sanitize_for_log(impersonator, max_length=500) or None
            return event

        self._audit(
            entry,
            "a session termination",
            request=request,
            level=logging.INFO if timeout else logging.WARNING,
            denied=not timeout,
        )

    def _report_leak(self, request, store, name: str) -> None:
        """Say so when the browser sent what a session is stored under.

        The engines in ``backends`` store a session under a hash of its key.
        The hash lets nobody in. Whoever has one that is in the store has read
        it: in the store, in a backup of it or in a log of its queries. (Or it
        is of their own key, and they know how it is made.)
        """

        try:
            data = store.stored_under(name)
        except Exception:
            logger.warning("SessionArmor could not look up a stored session name", exc_info=True)
            return
        if data is None:
            return

        def entry() -> Mapping[str, object]:
            from django.contrib.auth import SESSION_KEY, get_user_model

            event: dict[str, object] = {"event": "session.store_leaked", "uid": None, "sid": None}
            event["ip_hash"] = self._address(request)
            user = get_user_model()._default_manager.filter(pk=data.get(SESSION_KEY)).first()
            if user is None:
                return event
            subject, nonce = self.get_subject_identifier(user), data.get("_sa_nonce")
            event["uid"] = sanitize_for_log(subject, max_length=500) or None
            if isinstance(nonce, str):
                # An impersonated session is named as one of its actor's.
                grant = _impersonation.stored(data)
                owner = grant.actor if isinstance(grant, _impersonation.Grant) else subject
                event["sid"] = short_identifier(self._name(nonce, owner))
            return event

        self._audit(
            entry,
            "a leaked session store",
            request=request,
            level=logging.CRITICAL,
            denied=True,
        )

    def _audit_closed(
        self, request, opened_with: SessionAssurance, reason: str, connection: str
    ) -> None:
        """Record that a connection was closed because its session is over."""

        failed = reason == _connections.FAILED
        self._audit(
            lambda: closed_entry(
                opened_with.subject_identifier,
                opened_with.session_identifier,
                reason,
                connection,
                self._address(request),
                opened_with.impersonator,
            ),
            "a closed connection",
            request=request,
            level=logging.WARNING if failed else logging.INFO,
            denied=failed,
        )

    def _audit_connection_refused(
        self,
        asked,
        reason: str,
        connection: str,
        notes: Mapping[str, object],
        origin: str | None = None,
    ) -> None:
        """Record that a user who is signed in did not get the connection that
        was asked for with their session, which is as it was."""

        timeout = reason in _TIMEOUT_REASONS
        self._audit(
            lambda: connection_refused_entry(
                self.get_subject_identifier(asked.user),
                self._audited_name(asked, notes),
                reason,
                connection,
                self._address(asked),
                factors=notes.get("changed") if reason == "fingerprint_mismatch" else None,
                origin=origin,
                actor=notes.get("impersonator"),
            ),
            "a refused connection",
            request=asked,
            level=logging.INFO if timeout else logging.WARNING,
            denied=not timeout,
        )

    def _audit_binding_change(
        self, request, session_identifier: str | None, factors: Sequence[str]
    ) -> None:
        """Record a binding change that was observed and not enforced."""

        def entry() -> Mapping[str, object]:
            subject = self.get_subject_identifier(request.user)
            event: dict[str, object] = {
                "event": "session.binding_changed",
                "uid": sanitize_for_log(subject, max_length=500) or None,
                "sid": short_identifier(session_identifier),
                "ip_hash": self._address(request),
            }
            if factors:
                event["factors"] = [sanitize_for_log(name, max_length=64) for name in factors]
            return event

        self._audit(entry, "a binding change", request=request, level=logging.WARNING)

    def _audit_impersonation(
        self,
        event: str,
        request,
        subject: str,
        session_identifier: str | None,
        grant: _impersonation.Grant,
        *,
        actor_session: str | None = None,
    ) -> None:
        """Record that an impersonation started, ended or failed: who acted as
        whom, the reason the actor gave and when the session ends."""

        failed = event == "session.impersonation_failed"
        self._audit(
            lambda: impersonation_entry(
                event,
                subject,
                session_identifier,
                grant.actor,
                grant.reason,
                grant.expires_at,
                self._address(request),
                actor_session,
            ),
            "an impersonation",
            request=request,
            level=logging.WARNING if failed else logging.INFO,
            denied=failed,
        )

    def _audit_authentication(
        self, request, user, session_identifier: str | None, methods: Sequence[str]
    ) -> None:
        """Record that methods were proven: who, which session, which methods."""

        self._audit(
            lambda: {
                "event": "session.authentication_recorded",
                "uid": sanitize_for_log(self.get_subject_identifier(user), max_length=500)
                or None,
                "sid": short_identifier(session_identifier),
                "methods": list(methods),
            },
            "an authentication",
            request=request,
        )

    @staticmethod
    def _when_final(act: Callable[[], object]) -> None:
        """Call ``act`` once the registry's records are as they will stay.

        Audit events about sessions that were ended through the registry are
        written this way. In a view that runs in a transaction that is when it
        has committed, because a rollback brings the sessions back.
        """

        ledger = _session_ledger()
        if ledger is None:
            act()
        else:
            ledger.when_final(act)

    def _audit_ended(
        self,
        subject: str,
        identifiers: list[str] | tuple[str, ...],
        reason: str,
        *,
        count: int | None = None,
        credential: str | None = None,
        impersonations: int = 0,
        actor: str | None = None,
        signal: str | None = None,
        request=None,
        ip_hash: Callable[[], str | None] = lambda: None,
    ) -> None:
        """Record sessions that ended: by the user, an administrator, the
        session limit, a changed credential or an identity provider. ``count``
        is for sessions whose identifier is not known."""

        self._audit(
            lambda: ended_entry(
                subject,
                identifiers,
                reason,
                len(identifiers) if count is None else count,
                credential,
                impersonations,
                actor,
                signal,
                ip_hash(),
            ),
            "an ended session",
            request=request,
        )

    def _audit(
        self,
        build: Callable[[], Mapping[str, object]],
        what: str,
        *,
        request=None,
        level: int = logging.INFO,
        denied: bool = False,
    ) -> None:
        """Write an audit event, whatever the order of the middleware. A failure
        to do so is logged at CRITICAL and never undoes what the event records."""

        audit = logging.getLogger(self.audit_logger_name)
        try:
            entry = build()
            request_id = _request_id(request)
            if request_id is not None:
                # The same as in the event of the request that did this.
                entry = {**entry, "rid": request_id}
            sealer = _audit_sealer()
            if sealer is not None:
                if not audit.isEnabledFor(level):
                    # A dropped line must not use an event number.
                    return
                entry = sealer.seal(entry)
            message = json.dumps(entry, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
            audit.log(level, "%s %s", "AUDIT_DENIED" if denied else "AUDIT", message)
        except Exception:
            audit.critical("Security audit failed while recording %s", what, exc_info=True)

    def _is_exempt(self, request) -> bool:
        # Match the path Django routes on. request.path also carries SCRIPT_NAME,
        # which a server may take from a forwarded request header.
        return path_is_exempt(request.path_info, self.exempt_paths)
