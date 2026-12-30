"""The framework-neutral session engine.

``SessionGuard`` evaluates one request's session: it binds a new session to the
client and the user's critical claims, and on every later request verifies that
binding, the timeouts, and server-side revocation. It reads nothing from a
framework. An adapter hands it the session mapping, who the user is, and where
the request came from, and acts on the verdict.

The Django adapter (``session_armor.adapters.django``) predates this module and
keeps its own middleware; both use the same state layout, MAC construction and
termination reasons.
"""

from __future__ import annotations

import functools
import hmac
import json
import logging
import secrets
import time
from collections.abc import Callable, Iterable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field, replace
from typing import NoReturn

from . import _connections
from . import authentication as _authentication
from . import binding as _binding
from . import impersonation as _impersonation
from ._activity import Deadlines, TimeLeft, deadlines, left_until
from ._handshakes import FOREIGN_ORIGIN, Lately
from ._primitives import (
    _frame,
    _ip,
    _proxy_network,
    _secret_bytes,
    _stored_timestamp,
    _subkey,
    binding_address,
    closed_entry,
    connection_refused_entry,
    credential_name,
    ended_entry,
    established_entry,
    forwarded_client_ip,
    header_client_ip,
    impersonation_entry,
    keyed_hash,
    provider_signal_entry,
    proxy_is_proved,
    proxy_network_is_too_broad,
    refused_entry,
    sanitize_for_log,
    short_identifier,
    validate_binding_prefixes,
    validate_client_ip_header,
    validate_proxy_secret,
)
from ._provider_records import ENDED_REASON, ProviderBook, provider_keys, refusal_reason
from ._provider_records import order as provider_order
from ._records import IDENTIFIER_PURPOSE, SessionBook, asking_actor, refuse_reserved
from ._served import (
    REPLACED,
    SIGNED_OUT,
    Served,
    Watch,
    accounted_for,
    is_watched,
    note,
)
from .assurance import MAX_BINDING_FACTORS, AssuranceStatus, SessionAssurance
from .audit_integrity import AuditSealer
from .exceptions import SessionConfigurationError
from .identity_provider import ProviderSession
from .registry import (
    LIMIT_EVICT_OLDEST,
    ProviderKeys,
    SessionLedger,
    SessionRecord,
    SessionRegistry,
    record_expires_at,
    validate_limit,
)

logger = logging.getLogger("session_armor.session")

_STATE_VERSION = 1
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
_ONE_YEAR = 31_536_000


def _seconds(value: object, name: str, *, allow_zero: bool = False) -> int:
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= _ONE_YEAR:
        qualifier = "non-negative" if allow_zero else "positive"
        raise SessionConfigurationError(
            f"{name} must be a {qualifier} integer no greater than one year."
        )
    return value


@dataclass(frozen=True, slots=True)
class SessionArmorConfig:
    """Settings for a :class:`SessionGuard`. Validated when it is created.

    ``state_key`` signs the session state: at least 16 bytes, 32 recommended,
    and never shared with a client. ``state_key_fallbacks`` are retired keys,
    accepted to verify existing state and never used to sign. The other
    options have the meaning and defaults of the ``SESSION_ARMOR_*`` Django
    settings of the same name.

    ``bind_ipv4_prefix`` and ``bind_ipv6_prefix`` bind a session to the
    client's network instead of its exact address; ``64`` for IPv6 keeps a
    session when a device changes its address inside its network. The
    defaults bind to the exact address.

    ``user_agent_binding`` is ``"exact"`` (the default) or ``"stable"``, which
    binds to the User-Agent without its version numbers, so a browser update
    does not end the session. ``binding_enforcement`` is ``"enforce"`` (the
    default) or ``"observe"``: a session whose client no longer matches is
    then not ended; the change is audited as ``session.binding_changed``, the
    session is bound to the new client, and evidence names no binding factors,
    because none is enforced. Observe before you enforce, not instead of it.

    ``max_sessions``, ``session_limit_action`` (``"evict_oldest"`` or
    ``"refuse"``) and ``registry_touch_interval`` apply when the guard has a
    session registry.

    ``impersonation_lifetime`` is the longest an impersonated session lasts
    (:meth:`SessionGuard.impersonate`), 900 seconds by default.
    """

    state_key: bytes | str = field(repr=False)
    state_key_fallbacks: Sequence[bytes | str] = field(default=(), repr=False)
    absolute_timeout: int = 28_800
    idle_timeout: int = 1_800
    clock_skew: int = 60
    last_active_resolution: int = 0
    require_establish: bool = False
    bind_ip: bool = True
    bind_user_agent: bool = True
    bind_ipv4_prefix: int = 32
    bind_ipv6_prefix: int = 128
    user_agent_binding: str = _binding.USER_AGENT_EXACT
    binding_enforcement: str = _binding.ENFORCE
    require_binding: bool = True
    detect_claim_drift: bool = True
    trusted_proxy_depth: int = 0
    trusted_proxy_cidrs: Sequence[str] = ()
    client_ip_header: str | None = None
    proxy_secret_header: str | None = None
    proxy_secrets: Sequence[str] = field(default=(), repr=False)
    audit_pepper: bytes | str | None = field(default=None, repr=False)
    audit_signing_key: bytes | str | None = field(default=None, repr=False)
    audit_logger_name: str = "security.audit"
    max_sessions: int | None = None
    session_limit_action: str = LIMIT_EVICT_OLDEST
    registry_touch_interval: int = 60
    impersonation_lifetime: int = _impersonation.DEFAULT_LIFETIME

    def __post_init__(self) -> None:
        _secret_bytes(self.state_key, "state_key")
        fallbacks = self.state_key_fallbacks
        if isinstance(fallbacks, str | bytes | bytearray) or not isinstance(fallbacks, Sequence):
            raise SessionConfigurationError("state_key_fallbacks must be a sequence of keys.")
        for value in fallbacks:
            _secret_bytes(value, "Each state_key_fallbacks key")
        object.__setattr__(self, "state_key_fallbacks", tuple(fallbacks))
        _seconds(self.absolute_timeout, "absolute_timeout")
        _seconds(self.idle_timeout, "idle_timeout")
        _seconds(self.clock_skew, "clock_skew", allow_zero=True)
        _seconds(self.last_active_resolution, "last_active_resolution", allow_zero=True)
        if self.last_active_resolution >= self.idle_timeout:
            raise SessionConfigurationError(
                "last_active_resolution must be smaller than the idle timeout."
            )
        for name in (
            "require_establish",
            "bind_ip",
            "bind_user_agent",
            "require_binding",
            "detect_claim_drift",
        ):
            if not isinstance(getattr(self, name), bool):
                raise SessionConfigurationError(f"{name} must be a boolean.")
        depth = self.trusted_proxy_depth
        if isinstance(depth, bool) or not isinstance(depth, int) or not 0 <= depth <= 16:
            raise SessionConfigurationError(
                "trusted_proxy_depth must be an integer between 0 and 16."
            )
        cidrs = self.trusted_proxy_cidrs
        if isinstance(cidrs, str | bytes) or not isinstance(cidrs, Sequence):
            raise SessionConfigurationError("trusted_proxy_cidrs must be a sequence of networks.")
        try:
            networks = tuple(_proxy_network(value) for value in cidrs)
        except (TypeError, ValueError) as error:
            raise SessionConfigurationError(
                "trusted_proxy_cidrs contains an invalid network."
            ) from error
        if any(network.prefixlen == 0 for network in networks):
            raise SessionConfigurationError("A catch-all trusted proxy CIDR is not permitted.")
        if any(proxy_network_is_too_broad(network) for network in networks):
            raise SessionConfigurationError(
                "A trusted proxy CIDR broader than /8 (IPv4) or /16 (IPv6) is not permitted."
            )
        if depth and not networks:
            raise SessionConfigurationError(
                "trusted_proxy_cidrs is required when trusted_proxy_depth is non-zero."
            )
        try:
            header = validate_client_ip_header(self.client_ip_header)
        except ValueError as error:
            raise SessionConfigurationError(f"client_ip_header {error}") from None
        if header is not None and depth:
            raise SessionConfigurationError(
                "client_ip_header and trusted_proxy_depth are two ways to find the client "
                "address: set one of them."
            )
        if header is not None and not networks:
            raise SessionConfigurationError(
                "trusted_proxy_cidrs is required when client_ip_header is set."
            )
        try:
            proof = validate_proxy_secret(self.proxy_secret_header, self.proxy_secrets, header)
        except ValueError as error:
            raise SessionConfigurationError(f"proxy_secret: {error}") from None
        if proof[0] is not None and not (depth or header is not None):
            raise SessionConfigurationError(
                "proxy_secret_header is used with trusted_proxy_depth or client_ip_header."
            )
        object.__setattr__(self, "trusted_proxy_cidrs", tuple(cidrs))
        object.__setattr__(self, "proxy_secrets", tuple(self.proxy_secrets or ()))
        if self.audit_pepper is not None:
            _secret_bytes(self.audit_pepper, "audit_pepper")
        if self.audit_signing_key is not None:
            # AuditSealer applies the 32-byte minimum.
            AuditSealer(self.audit_signing_key)
        if not isinstance(self.audit_logger_name, str) or not self.audit_logger_name:
            raise SessionConfigurationError("audit_logger_name must be a non-empty string.")
        try:
            validate_binding_prefixes(self.bind_ipv4_prefix, self.bind_ipv6_prefix)
            _binding.validate_user_agent_binding(self.user_agent_binding)
            _binding.validate_binding_enforcement(self.binding_enforcement)
        except ValueError as error:
            raise SessionConfigurationError(str(error)) from None
        validate_limit(self.max_sessions, self.session_limit_action, self.registry_touch_interval)
        # Not compared with the absolute timeout: an impersonated session never
        # outlives its actor's own, whatever this says.
        _seconds(self.impersonation_lifetime, "impersonation_lifetime")
        if self.impersonation_lifetime > _impersonation.MAX_LIFETIME:
            raise SessionConfigurationError(
                "impersonation_lifetime must be no greater than one day."
            )

    def record_expires_at(self, record: SessionRecord) -> float:
        """The moment after which a session registry may drop ``record``.

        For a store whose entries expire by themselves, such as Redis. Compute
        it again whenever the record is written or touched. Do not count from
        the moment of the write instead: a record can be dated ahead, and one
        that is dropped early lets something back in that was ended.
        """

        return record_expires_at(
            record,
            absolute_timeout=self.absolute_timeout,
            idle_timeout=self.idle_timeout,
            touch_interval=self.registry_touch_interval,
            clock_skew=self.clock_skew,
        )


@dataclass(frozen=True, slots=True)
class ClientContext:
    """Where a request came from, as the adapter read it from the connection.

    ``remote_addr`` is the socket peer. ``forwarded_for`` is the raw
    ``X-Forwarded-For`` header; it is ignored unless ``trusted_proxy_depth`` is
    set. ``proxy_client_ip`` is the raw value of the header that
    ``client_ip_header`` names; it is ignored unless that is set.
    ``proxy_secret`` is the raw value of the header that
    ``proxy_secret_header`` names. ``factors`` adds named continuity signals
    of your own, such as a device identifier or an mTLS certificate
    fingerprint.
    """

    remote_addr: str = ""
    forwarded_for: str = ""
    user_agent: str = ""
    factors: Mapping[str, str] | None = None
    #: The raw value of the header named by ``client_ip_header``, if one is set.
    proxy_client_ip: str = ""
    #: The raw value of the header named by ``proxy_secret_header``. Not in the repr.
    proxy_secret: str = field(default="", repr=False)


@dataclass(frozen=True, slots=True)
class SessionIdentity:
    """Who the session belongs to.

    ``subject`` is the user's stable identifier. ``claims`` are identity
    values that must stay the same for the life of the session (an email
    address, a tenant, a role set): a change terminates it with
    ``claim_drift``.
    """

    subject: str
    claims: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.subject, str) or not self.subject or len(self.subject) > 512:
            raise ValueError("subject must be a non-empty string of at most 512 characters.")
        if isinstance(self.claims, str) or not isinstance(self.claims, Sequence):
            raise TypeError("claims must be a sequence of strings.")
        if not all(isinstance(claim, str) for claim in self.claims):
            raise TypeError("claims must be a sequence of strings.")
        object.__setattr__(self, "claims", tuple(self.claims))


@dataclass(frozen=True, slots=True)
class SessionVerdict:
    """The result of evaluating one request.

    ``assurance`` is the evidence to publish for the request. ``violation`` is
    ``None`` when the session is valid; otherwise it is the termination reason,
    and the request must not proceed as the signed-in user:
    :meth:`SessionGuard.evaluate` has cleared the session mapping. The other
    methods that return a verdict have not.
    """

    assurance: SessionAssurance
    violation: str | None = None
    #: With ``binding_enforcement="observe"``: this request came from a client
    #: the session was not bound to, and the session was kept.
    binding_changed: bool = False
    #: The names of the factors that changed, when they could be told.
    changed_factors: tuple[str, ...] = ()

    def __bool__(self) -> NoReturn:
        raise TypeError("A SessionVerdict is no yes or no; test verdict.ok.")

    @property
    def ok(self) -> bool:
        return self.violation is None


RevocationLookup = Callable[[SessionIdentity], "float | None"]


class SessionGuard:
    """Bind sessions to their client and identity, and verify that on every request."""

    def __init__(
        self,
        config: SessionArmorConfig,
        *,
        sessions_valid_after: RevocationLookup | None = None,
        registry: SessionRegistry | None = None,
        client_label: Callable[[ClientContext], str] | None = None,
    ) -> None:
        if not isinstance(config, SessionArmorConfig):
            raise TypeError("config must be a SessionArmorConfig.")
        if sessions_valid_after is not None and not callable(sessions_valid_after):
            raise TypeError("sessions_valid_after must be callable.")
        if client_label is not None and not callable(client_label):
            raise TypeError("client_label must be callable.")
        if registry is None and config.max_sessions is not None:
            raise SessionConfigurationError("max_sessions requires a session registry.")
        if registry is not None and not config.require_establish:
            # A session its first request may bind could be bound again from
            # the same cookie after its record was removed.
            raise SessionConfigurationError(
                "A session registry requires require_establish=True: bind sessions "
                "with establish() at login."
            )
        self.config = config
        self._key = _secret_bytes(config.state_key, "state_key")
        self._fallbacks = tuple(
            _secret_bytes(value, "Each state_key_fallbacks key")
            for value in config.state_key_fallbacks
        )
        self._pepper = (
            self._key
            if config.audit_pepper is None
            else _secret_bytes(config.audit_pepper, "audit_pepper")
        )
        self._networks = tuple(_proxy_network(value) for value in config.trusted_proxy_cidrs)
        self._proxy_secrets = validate_proxy_secret(
            config.proxy_secret_header, config.proxy_secrets, config.client_ip_header
        )[1]
        self._sealer = (
            None if config.audit_signing_key is None else AuditSealer(config.audit_signing_key)
        )
        self._sessions_valid_after = sessions_valid_after
        self._client_label = client_label
        self._network_binding = config.bind_ipv4_prefix != 32 or config.bind_ipv6_prefix != 128
        self._stable_user_agent = config.user_agent_binding == _binding.USER_AGENT_STABLE
        self._observe_binding = config.binding_enforcement == _binding.OBSERVE
        if self._observe_binding:
            # Django reports this in check --deploy; an engine has only its log.
            logger.warning(
                'SessionArmor binding_enforcement is "observe": a session used from a '
                "client it was not bound to is audited and not ended."
            )
        self._ledger = (
            None
            if registry is None
            else SessionLedger(
                registry,
                absolute_timeout=config.absolute_timeout,
                idle_timeout=config.idle_timeout,
                max_sessions=config.max_sessions,
                limit_action=config.session_limit_action,
                touch_interval=config.registry_touch_interval,
                clock_skew=config.clock_skew,
            )
        )
        self._book = (
            None
            if self._ledger is None
            else SessionBook(self._ledger, self._mac, self._fallbacks)
        )
        #: The handshakes that the audit log has an event about.
        self._reported = Lately()

    # -- public API ---------------------------------------------------------

    def client_ip(self, client: ClientContext) -> str:
        """Return the client address, or ``""`` when it cannot be trusted.

        With ``trusted_proxy_depth = 0`` the socket peer is the client and
        ``X-Forwarded-For`` is ignored. With a depth of N, the peer and the
        N - 1 rightmost forwarded entries must be trusted proxies and the
        client is the entry to their left. With ``client_ip_header`` set, a
        peer inside ``trusted_proxy_cidrs`` must supply exactly one address in
        that header, and from any other peer the header is refused. With
        ``proxy_secret_header`` set, a peer inside ``trusted_proxy_cidrs``
        must also send one of ``proxy_secrets``, in either mode.
        """

        remote = _ip(client.remote_addr)
        if self._proxy_secrets and not proxy_is_proved(
            remote, client.proxy_secret, self._networks, self._proxy_secrets
        ):
            return ""
        if self.config.client_ip_header is not None:
            return header_client_ip(remote, client.proxy_client_ip, self._networks)
        depth = self.config.trusted_proxy_depth
        if depth == 0 or not client.forwarded_for:
            return "" if remote is None else str(remote)
        return forwarded_client_ip(remote, client.forwarded_for, depth, self._networks)

    def hash_ip(self, ip: str, length: int = 16) -> str:
        """Keyed pseudonym of an address, as audit events record it."""

        return keyed_hash(self._pepper, ip, length)

    @staticmethod
    def has_state(session: Mapping[str, object]) -> bool:
        return any(str(key).startswith(_PREFIX) for key in session)

    @staticmethod
    def discard_state(session: MutableMapping[str, object]) -> None:
        for key in [key for key in session if str(key).startswith(_PREFIX)]:
            del session[key]

    def establish(
        self,
        session: MutableMapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        *,
        now: float | None = None,
        authentication_methods: Iterable[str] = (),
        provider: ProviderSession | None = None,
    ) -> None:
        """Bind the session to this client and identity. Call it at login.

        Without it, the first request that presents the session sets the
        baseline, from whichever client sends it. ``require_establish`` refuses
        such a session instead.

        ``authentication_methods`` names how the user just signed in, such as
        ``["pwd"]`` or ``["pwd", "otp"]``. SessionArmor does not verify them:
        pass only what your login verified. They reach evidence with the time
        of this call (see :meth:`record_authentication`), and the
        ``session.established`` audit event that this writes.

        With a registry and ``session_limit_action="refuse"``, raises
        :class:`~session_armor.registry.SessionLimitExceeded` when the user
        already has ``max_sessions`` sessions. The session is then not bound.

        ``provider`` says which sign-in at an identity provider the session
        comes from, so that the provider can end it
        (``session_armor.identity_provider``). It needs a registry. Raises
        :class:`~session_armor.identity_provider.ProviderSessionEnded` when
        the provider ended the sign-in after it issued the ID token, or issued
        it longer ago than ``absolute_timeout`` or a day, when nobody can tell
        any more; the session is then not bound. A session that is established
        again without it still counts as one from the sign-in it came from.

        Raises ``PermissionError``, changing nothing, for an impersonated
        session: establishing it would make it an ordinary session of the
        user, without the actor's name or the deadline. Return to the actor
        with :meth:`end_impersonation`, or clear the mapping, before a sign-in.
        """

        self._check_identity(identity)
        methods = _authentication.method_names(authentication_methods)
        if provider is not None:
            provider_keys(provider)
            self._provider_book()
        if _impersonation.STATE_KEY in session or _impersonation.MAC_KEY in session:
            raise PermissionError(
                "An impersonated session cannot be established: end the impersonation, "
                "or clear the session, before a sign-in."
            )
        self._init(
            session, identity, client, time.time() if now is None else now, methods, provider
        )

    def record_authentication(
        self,
        session: MutableMapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        methods: Iterable[str],
        *,
        now: float | None = None,
    ) -> None:
        """Record that the user has just proven ``methods`` in this session.

        Call it after your code verified them, for example a one-time code
        entered before a sensitive action. Each method gets the time of this
        call; one recorded earlier is renewed. Evidence carries the record
        from the next ``evaluate()``.

        The session is verified first, as ``evaluate()`` verifies it: its
        integrity, its timeouts, revocation, its binding to ``client`` and to
        the identity's claims, and its record in the registry. A session that
        fails any of them gets nothing recorded and ``PermissionError`` is
        raised; it is not terminated here, the next ``evaluate()`` does that.

        SessionArmor verifies nothing about the method itself. What it
        guarantees is that the record cannot be altered, extended or moved to
        another session or user without the state key.
        """

        self._check_identity(identity)
        if not isinstance(client, ClientContext):
            raise TypeError("client must be a ClientContext.")
        names = _authentication.method_names(methods, allow_empty=False)
        current = time.time() if now is None else now
        if _stored_timestamp(current) is None:
            raise ValueError("now must be a finite, non-negative number.")
        notes: dict[str, object] = {}
        try:
            violation = self._validate(session, identity, client, current, notes)
        except Exception as error:
            # A failing hook or an unusable client never leaves a record behind.
            raise PermissionError(
                "record_authentication requires a session that verifies."
            ) from error
        if violation is not None:
            raise PermissionError("record_authentication requires a session that verifies.")
        if _impersonation.stored(session) is not None:
            # Whatever the actor proves, the user did not prove it.
            raise PermissionError("An impersonated session records no authentication.")
        nonce = str(session["_sa_nonce"])
        # _validate verified the record this extends.
        found = _authentication.stored(session)
        events = () if isinstance(found, str) else found[0]
        self._store_authentication(
            session, identity, nonce, _authentication.recorded(events, names, current)
        )
        self._audit_authentication(
            identity, self._session_id(session, identity.subject, notes), names
        )

    def impersonate(
        self,
        session: MutableMapping[str, object],
        actor: SessionIdentity,
        target: SessionIdentity,
        client: ClientContext,
        *,
        reason: str,
        lifetime: int | None = None,
        now: float | None = None,
    ) -> None:
        """Turn the actor's session into a session of ``target`` that names the actor.

        For support staff who need to see what a user sees. Decide first, in
        your own authorization, whether ``actor`` may impersonate ``target``:
        SessionArmor does not. ``session`` must be the actor's own verified
        session, from this ``client``; an impersonated session cannot
        impersonate. ``reason`` is what the actor gave, such as a ticket
        number, and is audited.

        The session that results is the user's for ``evaluate()``, with three
        differences. Evidence names the actor (``assurance.impersonator``) and
        carries no authentication methods, so whatever you guard with a
        step-up stays closed. It ends after ``impersonation_lifetime``
        seconds, or the shorter ``lifetime``, and never later than the actor's
        own session would have; ``evaluate()`` then answers
        ``impersonation_expired``. And with a registry it takes no place among
        the user's sessions: it lives on the actor's record, so ending the
        actor's sessions ends it.

        :meth:`end_impersonation` returns to the actor's session. Raises
        ``PermissionError``, changing nothing, when the actor's session does
        not verify.
        """

        self._check_identity(actor)
        self._check_identity(target)
        if not isinstance(client, ClientContext):
            raise TypeError("client must be a ClientContext.")
        if not self.config.require_establish:
            # Otherwise a session that lost its state would be bound again on
            # first use, as an ordinary session of the user.
            raise SessionConfigurationError(
                "impersonate() requires require_establish=True, so that a session "
                "without state is refused and never bound on first use."
            )
        if actor.subject == target.subject:
            raise ValueError("A user does not impersonate themselves.")
        text = _impersonation.reason_text(reason)
        seconds = _impersonation.lifetime_seconds(lifetime, self.config.impersonation_lifetime)
        current = time.time() if now is None else now
        if _stored_timestamp(current) is None:
            raise ValueError("now must be a finite, non-negative number.")
        refusal = "impersonate() requires the actor's own session, and it must verify."
        notes: dict[str, object] = {}
        try:
            violation = self._validate(session, actor, client, current, notes, rebind=True)
        except Exception as error:
            raise PermissionError(refusal) from error
        if violation is not None or _impersonation.stored(session) is not None:
            # The second: no impersonating from an impersonated session.
            raise PermissionError(refusal)
        self._report_observed(session, actor, client, notes)
        own = self._session_id(session, actor.subject, notes)
        started = float(session["_sa_started_at"])  # type: ignore[arg-type]
        found = _authentication.stored(session)
        grant = _impersonation.Grant(
            actor=actor.subject,
            expires_at=min(current + seconds, started + self.config.absolute_timeout),
            reason=text,
            actor_started_at=started,
            actor_claims_mac=str(session["_sa_claims_mac"]),
            actor_events=() if isinstance(found, str) else found[0],
        )
        identifier = self._switch(
            session,
            target,
            client,
            owner=actor.subject,
            record=notes.get("record"),
            started=current,
            now=current,
            claims_mac=self._claims_mac(target),
            grant=grant,
            refusal=refusal,
            failed=lambda: self._audit_impersonation(
                "session.impersonation_failed", target.subject, client, own, grant
            ),
        )
        self._audit_impersonation(
            "session.impersonation_started",
            target.subject,
            client,
            identifier,
            grant,
            actor_session=own,
        )

    def end_impersonation(
        self,
        session: MutableMapping[str, object],
        target: SessionIdentity,
        actor: SessionIdentity,
        client: ClientContext,
        *,
        now: float | None = None,
    ) -> SessionVerdict:
        """Return an impersonated session to the actor it names.

        ``target`` is the user the session is of now and ``actor`` the
        identity to return to; its subject must be the one the session
        records (``assurance.impersonator``). The actor's session comes back
        as it was: the time it started, its claims and what it had proven, so
        impersonating neither extends a session nor adds to its evidence. It
        is then evaluated, and the verdict returned: if it ended in the
        meantime (its absolute timeout, a revocation, a changed claim) the
        mapping is cleared and the verdict says why.

        Raises ``PermissionError``, changing nothing, when this is not a
        verified impersonated session of that actor.
        """

        self._check_identity(target)
        self._check_identity(actor)
        if not isinstance(client, ClientContext):
            raise TypeError("client must be a ClientContext.")
        current = time.time() if now is None else now
        if _stored_timestamp(current) is None:
            raise ValueError("now must be a finite, non-negative number.")
        refusal = "end_impersonation() requires a verified impersonated session of this actor."
        notes: dict[str, object] = {}
        try:
            violation = self._validate(session, target, client, current, notes, rebind=True)
        except Exception as error:
            raise PermissionError(refusal) from error
        grant = _impersonation.stored(session)
        if (
            violation is not None
            or not isinstance(grant, _impersonation.Grant)
            or not hmac.compare_digest(grant.actor.encode(), actor.subject.encode())
        ):
            raise PermissionError(refusal)
        self._report_observed(session, target, client, notes)
        ended = self._session_id(session, target.subject, notes)
        old_nonce = str(session["_sa_nonce"])
        own = self._switch(
            session,
            actor,
            client,
            owner=actor.subject,
            record=notes.get("record"),
            started=grant.actor_started_at,
            now=current,
            claims_mac=grant.actor_claims_mac,
            events=grant.actor_events,
            refusal=refusal,
            failed=lambda: self._audit_impersonation(
                "session.impersonation_failed", target.subject, client, ended, grant
            ),
        )
        try:
            if self._book is not None:
                self._book.unlink(old_nonce, actor.subject, target.subject)
        except Exception:
            # It names a session that no longer exists. It is counted by
            # nothing once the impersonation's own deadline has passed.
            logger.warning("SessionArmor could not remove a session record", exc_info=True)
        self._audit_impersonation(
            "session.impersonation_ended",
            target.subject,
            client,
            ended,
            grant,
            actor_session=own,
        )
        return self.evaluate(session, actor, client, now=current)

    def _switch(
        self,
        session: MutableMapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        *,
        owner: str,
        record: object,
        started: float,
        now: float,
        claims_mac: str,
        refusal: str,
        failed: Callable[[], None],
        grant: _impersonation.Grant | None = None,
        events: _authentication.AuthenticationEvents = (),
    ) -> str:
        """Replace verified state with new state of ``identity``, under a new nonce.

        The registry record, which is ``owner``'s before and after and was
        verified as ``record``, moves to the new nonce: a copy of the state
        that is replaced stops working, and the session limit is not applied
        to a session that already counted. Returns the session's new
        identifier. ``failed`` is called when a failure ended the session.
        """

        binding = self._binding_mac(client)
        old_nonce = session.get("_sa_nonce")
        nonce = secrets.token_hex(32)
        if self._book is not None and not self._book.move(str(record), nonce, owner):
            # Ended between the verification and here.
            raise PermissionError(refusal)
        try:
            if self._book is not None and grant is not None:
                self._book.link(nonce, owner, identity.subject, now, grant.expires_at)
            self.discard_state(session)
            session.update(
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
                session[_impersonation.STATE_KEY] = _impersonation.to_state(grant)
                session[_impersonation.MAC_KEY] = self._impersonation_mac(nonce, identity, grant)
            session["_sa_state_mac"] = self._state_mac(session, identity)
            session[_binding.FACTORS_KEY] = self._factor_digests(session, client)
            if events:
                self._store_authentication(session, identity, nonce, events)
        except BaseException:
            # The old state is gone and the new is incomplete: a half-switched
            # session belongs to nobody. The record it had goes with it.
            self.discard_state(session)
            if self._book is not None:
                try:
                    self._book.forget(
                        nonce, owner, None if grant is None else identity.subject
                    )
                except Exception:
                    logger.warning("SessionArmor could not remove a session record", exc_info=True)
            accounted_for(old_nonce)
            failed()
            raise
        accounted_for(old_nonce)
        identifier = self._mac(IDENTIFIER_PURPOSE, (nonce, owner))
        note(session, Served(identity.subject, nonce, identifier, grant))
        return identifier

    def session_identifier(
        self, session: Mapping[str, object], identity: SessionIdentity
    ) -> str | None:
        """The identifier of this session, as evidence and the registry name it.

        ``None`` when the session holds no usable state. The value is not
        verified here: use it to mark "this session" in a list, not to trust.
        With a registry it stays the same for as long as the session lives,
        also when the state key is rotated. An impersonated session's
        identifier is that of its record, which is the actor's:
        ``end_session(actor_subject, identifier)`` ends it.
        """

        self._check_identity(identity)
        nonce = session.get("_sa_nonce")
        if not isinstance(nonce, str) or len(nonce) != 64:
            return None
        return self._session_id(session, identity.subject)

    def sessions(self, subject: str, *, now: float | None = None) -> tuple[SessionRecord, ...]:
        """The subject's live sessions, most recently seen first. Needs a registry."""

        return self._registry_book().ledger.live(subject, time.time() if now is None else now)

    def prune_sessions(self, *, now: float | None = None) -> int:
        """Delete the registry's records of sessions that can no longer be used.

        For a scheduled job, with a registry that keeps every record until it
        is told otherwise, such as a database table. Returns how many went.
        The registry needs a method ``prune(*, established_before,
        last_seen_before) -> int``; without one this raises
        :class:`~session_armor.SessionConfigurationError`.
        """

        return self._registry_book().ledger.prune(time.time() if now is None else now)

    def end_session(self, subject: str, session_identifier: str) -> bool:
        """End one session by its identifier. Returns whether it existed.

        The session's next request is refused with ``session_ended``. Pass the
        subject of the signed-in user, never one read from the request, so a
        user can only end their own sessions.
        """

        ended = self._registry_book().ledger.end(refuse_reserved(subject), session_identifier)
        if ended:
            self._when_final(
                lambda: self._audit_ended(subject, (session_identifier,), "ended_on_request")
            )
        return ended

    def end_other_sessions(
        self,
        subject: str,
        keep: str,
        *,
        end_impersonations: bool = True,
        actor: str | None = None,
        now: float | None = None,
    ) -> int:
        """End every session of the subject except ``keep``. Returns how many ended.

        Impersonated sessions of the subject end as well, and are not in the
        number returned; ``end_impersonations=False`` leaves them. ``keep`` is
        the ``session_identifier()`` of the session to keep. ``actor`` names
        who asked, in the audit event, when the session that asked is an
        impersonated one (``assurance.impersonator``). It is written as you
        pass it: SessionArmor does not check who asked.
        """

        if not isinstance(keep, str) or not keep:
            raise ValueError("keep must be the identifier of the session to keep.")
        return self._end_all(
            subject, keep, impersonations=end_impersonations, actor=actor, now=now
        )

    def end_all_sessions(
        self,
        subject: str,
        *,
        end_impersonations: bool = True,
        actor: str | None = None,
        now: float | None = None,
    ) -> int:
        """End every session of the subject, the current one included.

        Impersonated sessions of the subject end as well, and are not in the
        number returned; ``end_impersonations=False`` leaves them. ``actor``
        names who asked, in the audit event, when the session that asked is
        an impersonated one.
        """

        return self._end_all(
            subject, None, impersonations=end_impersonations, actor=actor, now=now
        )

    def credential_changed(
        self,
        subject: str,
        *,
        keep: str | None = None,
        credential: str = "password",
        end_impersonations: bool = True,
        actor: str | None = None,
        now: float | None = None,
    ) -> int:
        """End the subject's sessions because a credential changed. Returns how many.

        Call it when a password was changed, set or reset, or a second factor
        was added or removed: whoever knew the old credential, or signed in
        before the new one existed, is signed out. ``keep`` is the identifier
        of the session that made the change (``session_identifier()``), or
        ``None`` to end them all, as after a reset from a signed-out browser.
        ``credential`` names what changed in the ``session.ended`` audit
        event, whose reason is ``credential_changed``. Whoever is
        impersonating the subject is signed out too, unless
        ``end_impersonations`` is false. ``actor`` names who made the change,
        in the audit event, when that was done in an impersonated session.
        """

        if keep is not None and (not isinstance(keep, str) or not keep):
            raise ValueError("keep must be a session identifier or None.")
        return self._end_all(
            subject,
            keep,
            reason="credential_changed",
            credential=credential_name(credential),
            impersonations=end_impersonations,
            actor=actor,
            now=now,
        )

    def end_provider_sessions(
        self,
        issuer: str | Sequence[str],
        *,
        subject: str | None = None,
        session_id: str | None = None,
        users: Iterable[str] = (),
        issued_at: float | None = None,
        signal_id: str | None = None,
        signal_type: str = "logout",
        now: float | None = None,
    ) -> int:
        """End the sessions that an identity provider says are over. Returns how many.

        The receivers in ``session_armor.identity_provider`` call it for a
        signal they verified. Call it yourself for a sign-out you learn of in
        another way, such as a webhook, after you checked who sent it.

        ``issuer`` is the provider, as the ID tokens name it; pass several
        names if it goes by several. ``session_id`` ends the sessions that
        came from that session at the provider, and those of ``subject``, the
        user there, that did not record which session they came from.
        ``subject`` alone ends all sessions that came from that user of the
        provider. ``users`` are subjects of your own users, all of whose
        sessions end, however they signed in. Impersonated sessions of theirs
        end as well, and are not in the number returned.

        Only sessions signed in up to ``issued_at``, the provider's time of
        the signal, end: a signal that arrives late or twice does not sign a
        user out who has signed in since. Without it, the time is now. A
        sign-in that is under way from before it is refused
        (:class:`~session_armor.identity_provider.ProviderSessionEnded`).
        ``signal_id`` and ``signal_type`` are for the audit events.
        """

        current = time.time() if now is None else now
        order = provider_order(
            issuer,
            subject=subject,
            session_id=session_id,
            users=users,
            issued_at=issued_at,
            now=current,
        )

        def end_user(user: str, only: Callable[[SessionRecord], bool]) -> int:
            return self._end_all(
                user, None, reason=ENDED_REASON, now=current, only=only, signal=signal_id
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
                routine=True,
                what="an identity provider's signal",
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

    def sign_out(
        self,
        session: MutableMapping[str, object],
        identity: SessionIdentity,
        client: ClientContext | None = None,
    ) -> bool:
        """Remove this session's record and its state. Call it at logout.

        Without a registry it only discards the state. The rest of the session
        mapping is the application's to clear. The audit log says that the
        user signed out: ``session.ended`` with the reason ``signed_out``,
        with the pseudonym of the address when ``client`` is given.

        Returns False when the record could not be removed because the
        registry failed. The state is discarded all the same, but a copy of a
        client-held session (a signed cookie) then stays valid until the record
        expires: retry, or tell the user.
        """

        self._check_identity(identity)
        served = self._held(session, identity)
        found = self._forget(session, identity, level=logging.ERROR)
        self.discard_state(session)
        if served is not None:
            self._report_end(served, SIGNED_OUT, client, found)
        return found is not None

    def evaluate(
        self,
        session: MutableMapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        *,
        now: float | None = None,
        passive: bool = False,
    ) -> SessionVerdict:
        """Verify the session for one request of a signed-in user.

        Any failure of the evaluation itself is a violation
        (``session_evaluation_error``): the engine fails closed. On a
        violation the session mapping is cleared and one audit event is
        written. Configuration errors propagate.

        ``passive=True`` is for a request that a page sends by itself: it asks
        for news every minute, or reconnects. It is verified, and refused, like
        any other, but is no activity of the user: the session is not marked as
        used, so that it times out although the page goes on asking.

        The handshake of a WebSocket has a method of its own,
        :meth:`evaluate_handshake`.
        """

        self._check_identity(identity)
        current = time.time() if now is None else now
        violation: str | None = None
        assurance: SessionAssurance | None = None
        notes: dict[str, object] = {}
        try:
            if "_sa_version" not in session:
                if self.has_state(session):
                    violation = "partial_security_state"
                elif self.config.require_establish:
                    # No trust on first use: only establish() binds a session.
                    violation = "session_not_established"
                else:
                    self._init(session, identity, client, current, first_use=True)
            if violation is None:
                violation = self._validate(
                    session, identity, client, current, notes, rebind=True, passive=passive
                )
            if violation is None:
                if not passive:
                    self._mark_used(session, identity, current)
                assurance = self._assurance(session, identity, client, current, notes)
                self._note_served(session, identity, assurance)
        except SessionConfigurationError:
            raise
        except Exception:
            # Fail closed, but keep the cause diagnosable. The record adds no
            # request path, header or claim value of its own.
            logger.warning("SessionArmor session evaluation failed", exc_info=True)
            violation = "session_evaluation_error"
        noted = notes.get("changed")
        changed: tuple[str, ...] = noted if isinstance(noted, tuple) else ()
        if violation is None and assurance is not None:
            if notes.get("observed"):
                self._report_observed(session, identity, client, notes)
                return SessionVerdict(assurance, binding_changed=True, changed_factors=changed)
            return SessionVerdict(assurance)
        reason = violation or "session_evaluation_error"
        # Before its record and its state go.
        identifier = self._audited_name(session, notes)
        accounted_for(notes.get("nonce"))
        if self._ledger is not None and (
            reason in _RECORD_ENDING_REASONS or reason == "session_ended"
        ):
            # A session that was ended has no record of its own left, and an
            # impersonated one may still have the other half: its link when
            # the actor's sessions were ended, its record when the user's were.
            self._forget(session, identity)
        try:
            session.clear()
        except Exception as error:
            raise RuntimeError("SessionArmor could not invalidate the session.") from error
        actor = notes.get("impersonator")
        self._audit_termination(
            identity,
            client,
            reason,
            changed if reason == "fingerprint_mismatch" else (),
            actor if isinstance(actor, str) else None,
            identifier,
        )
        return SessionVerdict(SessionAssurance.unverified(reason), reason)

    @staticmethod
    def _note_served(
        session: Mapping[str, object], identity: SessionIdentity, assurance: SessionAssurance
    ) -> None:
        """Have it noticed if the request drops this session, which was just verified."""

        if is_watched(session):
            grant = _impersonation.stored(session)
            note(
                session,
                Served(
                    identity.subject,
                    str(session["_sa_nonce"]),
                    assurance.session_identifier,
                    grant if isinstance(grant, _impersonation.Grant) else None,
                ),
            )

    def _mark_used(
        self, session: MutableMapping[str, object], identity: SessionIdentity, now: float
    ) -> None:
        """Note the time of the last activity in a session that was just verified."""

        previous = float(session["_sa_seen_at"])  # type: ignore[arg-type]
        if now - previous >= self.config.last_active_resolution:
            session["_sa_seen_at"] = now
            session["_sa_state_mac"] = self._state_mac(session, identity)

    def _was_used(
        self,
        session: MutableMapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        now: float,
    ) -> None:
        """A request that :meth:`evaluate` took for a ``passive`` one was not.

        It has been served, so nothing else comes of it. If the session is
        over by now, the next request is told.
        """

        try:
            if self._validate(session, identity, client, now, {}) is None:
                self._mark_used(session, identity, now)
        except Exception:
            logger.warning("SessionArmor could not mark a session as used", exc_info=True)

    def evaluate_handshake(
        self,
        session: Mapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        *,
        foreign_origin: str | None = None,
        now: float | None = None,
    ) -> SessionVerdict:
        """Verify the session of a signed-in user who asks for a WebSocket.

        Use this in place of :meth:`evaluate`, because the answer to a
        handshake may store nothing in the browser. A session gets a WebSocket
        if it would get an answer to a request. Do not accept the handshake
        when ``verdict.ok`` is false. Nothing is changed:

        * a session that no request has bound is refused, whatever
          ``config.require_establish`` says;
        * it is no activity of the user: pages open WebSockets by themselves,
          again and again when they are cut;
        * a session that cannot be used is refused and not ended. That is for
          its next request. The event is ``session.connection_refused``, and
          the same refusal is in the audit log once in ten minutes;
        * with ``binding_enforcement="observe"`` the session is not bound to
          its new client either. The change is reported as rarely, and
          ``verdict.binding_changed`` is set when it is.

        A browser lets a page of any site ask, sends the cookies along that
        ``SameSite`` does not hold back, and lets the page read what comes. It
        is up to the adapter to compare the ``Origin`` header with those that
        belong to the application. ``foreign_origin`` is one that does not: the
        handshake is refused, whatever the session is like.
        """

        self._check_identity(identity)
        notes: dict[str, object] = {}
        verdict = self._look(
            session, identity, client, time.time() if now is None else now, notes, again=False
        )
        reason = verdict.violation if foreign_origin is None else FOREIGN_ORIGIN
        # Of a session whose state did not verify this can be anything.
        nonce = str(session.get("_sa_nonce"))
        which = (identity.subject, nonce, self.client_ip(client))
        if reason is not None:
            if not self._reported.has(*which, reason, foreign_origin):
                self._audit_connection_refused(
                    identity, client, reason, session, notes, foreign_origin
                )
            return SessionVerdict(SessionAssurance.unverified(reason), reason)
        self._note_served(session, identity, verdict.assurance)
        changed = notes.get("changed")
        if not isinstance(changed, tuple) or self._reported.has(*which, *changed):
            return verdict
        self._audit_binding_change(
            identity, client, str(verdict.assurance.session_identifier), changed
        )
        return replace(verdict, binding_changed=True, changed_factors=changed)

    def recheck(
        self,
        session: Mapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        *,
        now: float | None = None,
    ) -> SessionVerdict:
        """Verify again the session of a connection that stays open.

        A WebSocket or an event stream is verified once, by :meth:`evaluate`
        when it is opened, and would go on after its session has ended. Call
        this from time to time while it is open, with the same ``session`` and
        ``client`` and with the ``identity`` as it is now, and close the
        connection when ``verdict.ok`` is false. ``verdict.assurance`` is
        evidence of this moment. The adapters do it with ``recheck_interval``.

        It changes nothing: ``session`` stays as it is, the audit log says
        nothing, and the session's record is not marked as seen, because an
        open connection is no activity of its user. What the user does
        elsewhere counts. With a registry the idle timeout runs from the last
        activity of the session, up to ``registry_touch_interval`` late.
        Without one nobody knows of other requests: it runs from the last
        activity that ``session`` has.

        A failure of the check itself is ``session_evaluation_error`` here as
        well. One such answer can be a database that is being restarted: look
        once more before you close the connection for it.
        """

        return self._recheck(session, identity, client, time.time() if now is None else now)[0]

    def time_left(
        self, assurance: SessionAssurance, *, now: float | None = None
    ) -> TimeLeft | None:
        """How many seconds the session has left, or ``None`` if it was not verified.

        ``time_left(assurance).idle`` is until it times out if nobody uses it,
        and ``.absolute`` until it ends in any case. Tell a page, so that it can
        warn the user in time. The adapters answer a page that asks at their
        ``status_path``. In an answer of your own, take care that the request
        for it is ``passive``.
        """

        return left_until(self._deadlines(assurance), time.time() if now is None else now)

    def recheck_connections(self, subject: str) -> int:
        """Check the open connections of a user's sessions now, not when their
        ``recheck_interval`` has passed.

        That happens by itself when this process ends a session through the
        registry. Call it in every process when something else did: another
        server, from a message of yours that names the user, or a stored time
        that ``sessions_valid_after`` returns. It concerns the connections of
        this process that an adapter watches, impersonated ones included. It
        can be called from any thread, and returns how many there are without
        waiting for them: each is closed if its session is over.
        """

        return _connections.recheck((refuse_reserved(subject),))

    # -- internals ----------------------------------------------------------

    def _recheck(
        self,
        session: Mapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        now: float,
    ) -> tuple[SessionVerdict, float | None]:
        """:meth:`recheck`, and when the session times out if nobody uses it before."""

        self._check_identity(identity)
        notes: dict[str, object] = {}
        verdict = self._look(session, identity, client, now, notes, again=True)
        until = notes.get("until")
        return verdict, until if verdict.ok and isinstance(until, float) else None

    def _look(
        self,
        session: Mapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        now: float,
        notes: dict[str, object],
        *,
        again: bool,
    ) -> SessionVerdict:
        """Verify a session and change nothing. ``again`` says that it is one
        of a connection which is open, and ``notes`` receives what
        :meth:`_validate` puts in it."""

        assurance: SessionAssurance | None = None
        violation: str | None
        try:
            # A copy: what the check writes is for the next request to store.
            state = dict(session)
            if "_sa_version" not in state:
                partial = self.has_state(state)
                violation = "partial_security_state" if partial else "session_not_established"
            else:
                violation = self._validate(
                    state, identity, client, now, notes, passive=True, again=again
                )
            if violation is None:
                assurance = self._assurance(state, identity, client, now, notes)
        except SessionConfigurationError:
            raise
        except Exception:
            logger.warning("SessionArmor session evaluation failed", exc_info=True)
            violation = "session_evaluation_error"
        if violation is None and assurance is not None:
            return SessionVerdict(assurance)
        reason = violation or "session_evaluation_error"
        return SessionVerdict(SessionAssurance.unverified(reason), reason)

    def _deadlines(self, assurance: SessionAssurance) -> Deadlines | None:
        return deadlines(
            assurance,
            idle_timeout=self.config.idle_timeout,
            absolute_timeout=self.config.absolute_timeout,
        )

    def _times_out(self, assurance: SessionAssurance) -> float | None:
        """When a session that was just verified times out if nobody uses it before."""

        ends = self._deadlines(assurance)
        return None if ends is None else min(ends)

    def _rests_on(self, session: Mapping[str, object], identity: SessionIdentity) -> set[str]:
        """The subjects whose sessions a connection with this session depends
        on. The session need not be verified yet: they only say who can have
        the connection looked at."""

        grant = _impersonation.stored(session)
        target = identity.subject
        if not isinstance(grant, _impersonation.Grant):
            return {target}
        if self._book is None:
            return {grant.actor, target}
        return self._book.impersonation_rests_on(grant.actor, target)

    @staticmethod
    def _check_identity(identity: object) -> None:
        if not isinstance(identity, SessionIdentity):
            raise TypeError("identity must be a SessionIdentity.")
        refuse_reserved(identity.subject)

    def _mac(self, purpose: str, values: Sequence[str], key: bytes | None = None) -> str:
        derived = _subkey(self._key if key is None else key, purpose)
        return hmac.digest(derived, _frame(values), "sha256").hex()

    def _verified_with(self, compute: Callable[[bytes | None], str], stored: str) -> bool | None:
        """True if ``stored`` verifies with the current key, False if only with a
        retired key, None if with neither."""

        if hmac.compare_digest(compute(None), stored):
            return True
        for key in self._fallbacks:
            if hmac.compare_digest(compute(key), stored):
                return False
        return None

    def _registry_book(self) -> SessionBook:
        if self._book is None:
            raise SessionConfigurationError("This SessionGuard has no session registry.")
        return self._book

    def _provider_book(self) -> ProviderBook:
        return ProviderBook(self._registry_book().ledger)

    def _session_id(
        self,
        session: Mapping[str, object],
        subject: str,
        notes: Mapping[str, object] | None = None,
    ) -> str:
        """The identifier evidence and audit events carry: the name of the
        session's record. An impersonated session's record is its actor's.
        ``notes`` are those of a verification that just found it."""

        record = None if notes is None else notes.get("record")
        if isinstance(record, str):
            return record
        grant = _impersonation.stored(session)
        owner = grant.actor if isinstance(grant, _impersonation.Grant) else subject
        nonce = str(session["_sa_nonce"])
        if self._book is not None:
            return self._book.known_as(nonce, owner)
        return self._mac(IDENTIFIER_PURPOSE, (nonce, owner))

    def _name(self, nonce: str, owner: str) -> str | None:
        """What evidence called a session, or ``None`` when nobody can tell:
        its record is gone and more than one key could have named it."""

        if self._book is not None:
            return self._book.named(nonce, owner)
        return self._mac(IDENTIFIER_PURPOSE, (nonce, owner))

    def _audited_name(
        self, session: Mapping[str, object], notes: Mapping[str, object]
    ) -> str | None:
        """What the audit event of a termination calls the session. ``None`` for
        state that did not verify: it could name any session."""

        owner = notes.get("owner")
        if not isinstance(owner, str):
            return None
        try:
            return self._name(str(session["_sa_nonce"]), owner)
        except Exception:
            logger.warning("SessionArmor could not name a terminated session", exc_info=True)
            return None

    def _held(
        self, session: Mapping[str, object], identity: SessionIdentity
    ) -> Served | None:
        """The session this mapping holds, or ``None`` unless its state is
        authentic and ``identity``'s. Whether it is still good is not asked."""

        try:
            nonce, mac = session.get("_sa_nonce"), session.get("_sa_state_mac")
            if not isinstance(nonce, str) or not isinstance(mac, str):
                return None
            if self._verified_with(lambda key: self._state_mac(session, identity, key), mac) is None:
                return None
            # The state MAC covers the grant's, which covers the grant.
            grant = _impersonation.stored(session)
            if isinstance(grant, str):
                return None
            if grant is not None:
                found = grant
                granted = self._verified_with(
                    lambda key: self._impersonation_mac(nonce, identity, found, key),
                    str(session[_impersonation.MAC_KEY]),
                )
                if granted is None:
                    return None
        except Exception:
            return None
        served = Served(identity.subject, nonce, None, grant)
        try:
            return replace(served, identifier=self._name(nonce, served.owner))
        except Exception:
            # The registry failed. The rest is still worth saying.
            return served

    def _report_end(
        self,
        served: Served,
        reason: str,
        client: ClientContext | None,
        found: bool | None,
    ) -> None:
        """Audit a session that ended in its own browser. ``found`` says whether
        it had a record: one without was ended before, and that was audited."""

        accounted_for(served.nonce)
        if served.grant is not None:
            self._audit_impersonation(
                "session.impersonation_ended",
                served.subject,
                client,
                served.identifier,
                served.grant,
            )
        elif found is not False:
            self._audit_ended(
                served.subject,
                () if served.identifier is None else (served.identifier,),
                reason,
                count=1,
                client=client,
            )

    def _end_dropped(self, watch: Watch, client: Callable[[], ClientContext]) -> None:
        """For an adapter, when a request has been answered: end the sessions
        that its session mapping no longer holds.

        The application cleared the mapping, or stored another user in it, and
        did not call :meth:`sign_out`. Their records would stay, and with them
        any copy of a client-held session. Nothing here raises.
        """

        try:
            dropped = watch.dropped()
            if not dropped:
                return
            reason = REPLACED if self.has_state(watch.mapping() or {}) else SIGNED_OUT
            origin: ClientContext | None = None
            try:
                origin = client()
            except Exception:
                # Only the address is missing from the event then.
                logger.warning("SessionArmor could not read where a request came from", exc_info=True)
            for served in dropped:
                found = self._remove(
                    served.nonce, served.owner, served.subject, level=logging.ERROR
                )
                self._report_end(served, reason, origin, found)
        except Exception:
            logger.error("SessionArmor could not end a dropped session", exc_info=True)

    def _report_observed(
        self,
        session: Mapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        notes: Mapping[str, object],
    ) -> None:
        """Audit a binding change that was observed, not enforced, before the
        session is bound again to this client."""

        if notes.get("observed"):
            noted = notes.get("changed")
            self._audit_binding_change(
                identity,
                client,
                self._session_id(session, identity.subject, notes),
                noted if isinstance(noted, tuple) else (),
            )

    def _end_all(
        self,
        subject: str,
        keep: str | None,
        *,
        reason: str = "ended_on_request",
        credential: str | None = None,
        impersonations: bool = True,
        actor: str | None = None,
        now: float | None = None,
        only: Callable[[SessionRecord], bool] | None = None,
        signal: str | None = None,
    ) -> int:
        refuse_reserved(subject)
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
                )
            )

        return self._registry_book().end_all(
            subject,
            keep,
            impersonations=impersonations,
            now=time.time() if now is None else now,
            report=report,
            only=only,
        )

    def _forget(
        self,
        session: Mapping[str, object],
        identity: SessionIdentity,
        *,
        level: int = logging.WARNING,
    ) -> bool | None:
        """Remove the record of the session a mapping holds, which is ending.

        Returns what :meth:`_remove` does.
        """

        if self._book is None:
            return True
        try:
            nonce = session.get("_sa_nonce")
            # An impersonated session's record is its actor's. Unverified
            # state can name any actor, but a record is found only under the
            # identifier this guard's key gives this session's own nonce.
            grant = _impersonation.stored(session)
            owner = grant.actor if isinstance(grant, _impersonation.Grant) else identity.subject
        except Exception:
            logger.log(level, "SessionArmor could not remove a session record", exc_info=True)
            return None
        return self._remove(nonce, owner, identity.subject, level=level)

    def _remove(
        self, nonce: object, owner: str, subject: str, *, level: int = logging.WARNING
    ) -> bool | None:
        """Remove the record of ``subject``'s session, which is kept under ``owner``.

        The session ends whatever happens here, so a registry failure is
        logged, not raised: the record then lingers until it expires. Returns
        whether there was a record, ``None`` when the registry failed. Without
        a registry the answer is yes: nothing says that the session was over.
        """

        if self._book is None:
            return True
        if not isinstance(nonce, str) or len(nonce) != 64:
            return False
        try:
            return self._book.forget(nonce, owner, None if owner == subject else subject)
        except Exception:
            logger.log(level, "SessionArmor could not remove a session record", exc_info=True)
            return None

    def _record(
        self,
        session: Mapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        now: float,
        provider: ProviderKeys | None,
    ) -> SessionRecord:
        ip = self.client_ip(client)
        label = client.user_agent if self._client_label is None else self._client_label(client)
        return SessionRecord(
            subject=identity.subject,
            session_identifier=self._mac(
                IDENTIFIER_PURPOSE, (str(session["_sa_nonce"]), identity.subject)
            ),
            established_at=now,
            last_seen_at=now,
            ip_hash=self.hash_ip(ip, length=32) if ip else None,
            client_label=label if isinstance(label, str) else "",
            provider=provider,
        )

    def _factor_items(
        self, client: ClientContext, *, exact_ip: bool = False, exact_user_agent: bool = False
    ) -> tuple[tuple[str, str], ...]:
        factors: dict[str, str] = {}
        if self.config.bind_ip:
            factors["ip"] = self.client_ip(client)
        if self.config.bind_user_agent:
            factors["user_agent"] = client.user_agent or _NO_USER_AGENT
        if client.factors is not None:
            if not isinstance(client.factors, Mapping):
                raise TypeError("ClientContext.factors must be a mapping.")
            factors.update(client.factors)
        if not exact_ip and self._network_binding and isinstance(factors.get("ip"), str):
            # Bind to the client's network instead of its exact address. As in
            # the Django adapter, this covers an "ip" factor the caller supplied.
            factors["ip"] = binding_address(
                factors["ip"], self.config.bind_ipv4_prefix, self.config.bind_ipv6_prefix
            )
        if (
            not exact_user_agent
            and self._stable_user_agent
            and isinstance(factors.get("user_agent"), str)
        ):
            # Bind to the browser and platform, not to their version numbers.
            factors["user_agent"] = _binding.stable_user_agent(factors["user_agent"])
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
                # An address that could not be trusted is "", and lands here.
                raise ValueError("fingerprint factors require bounded names and non-empty values.")
            items.append((name, value))
        if not items and self.config.require_binding:
            raise SessionConfigurationError(
                "At least one fingerprint factor is required by require_binding."
            )
        return tuple(items)

    def _binding_mac(
        self,
        client: ClientContext,
        key: bytes | None = None,
        *,
        exact_ip: bool = False,
        exact_user_agent: bool = False,
    ) -> str:
        items = self._factor_items(client, exact_ip=exact_ip, exact_user_agent=exact_user_agent)
        flattened = tuple(part for pair in items for part in pair)
        return self._mac("session-armor:binding:v1", flattened, key)

    def _stricter_bindings(self) -> tuple[tuple[bool, bool], ...]:
        """``(exact_ip, exact_user_agent)`` for each stricter form a session may
        still be bound in, from before a binding setting was relaxed."""

        forms: list[tuple[bool, bool]] = []
        if self._network_binding:
            forms.append((True, False))
        if self._stable_user_agent:
            forms.append((False, True))
        if self._network_binding and self._stable_user_agent:
            forms.append((True, True))
        return tuple(forms)

    def _factor_digests(
        self, session: Mapping[str, object], client: ClientContext
    ) -> dict[str, str]:
        return _binding.factor_digests(
            str(session["_sa_nonce"]), self._factor_items(client), self._mac
        )

    def _changed_factors(
        self, session: Mapping[str, object], client: ClientContext, nonce: str
    ) -> tuple[str, ...] | None:
        """Which factors differ from the session's binding, for the audit event."""

        try:
            macs = [self._mac] + [
                (lambda purpose, values, key=key: self._mac(purpose, values, key))
                for key in self._fallbacks
            ]
            # A factor that matches in the form the session was bound in,
            # before a setting was relaxed, did not change.
            forms = [self._factor_items(client)] + [
                self._factor_items(client, exact_ip=exact_ip, exact_user_agent=exact_user_agent)
                for exact_ip, exact_user_agent in self._stricter_bindings()
            ]
            return _binding.changed_factors(session.get(_binding.FACTORS_KEY), nonce, forms, macs)
        except Exception:
            # A diagnosis for the audit log: it never ends or keeps a session.
            return None

    def _claims_mac(self, identity: SessionIdentity, key: bytes | None = None) -> str:
        return self._mac("session-armor:claims:v1", identity.claims, key)

    def _impersonation_mac(
        self,
        nonce: str,
        identity: SessionIdentity,
        grant: _impersonation.Grant,
        key: bytes | None = None,
    ) -> str:
        return self._mac(
            _impersonation.MAC_PURPOSE,
            _impersonation.mac_values(nonce, identity.subject, grant),
            key,
        )

    def _state_mac(
        self,
        session: Mapping[str, object],
        identity: SessionIdentity,
        key: bytes | None = None,
    ) -> str:
        values = (
            str(session.get("_sa_version", "")),
            str(session.get("_sa_nonce", "")),
            format(float(session.get("_sa_started_at", 0)), ".17g"),  # type: ignore[arg-type]
            format(float(session.get("_sa_seen_at", 0)), ".17g"),  # type: ignore[arg-type]
            str(session.get("_sa_binding_mac", "")),
            str(session.get("_sa_claims_mac", "")),
            identity.subject,
            *_impersonation.state_mac_values(session),
        )
        return self._mac("session-armor:state:v1", values, key)

    def _authentication_events(
        self,
        session: MutableMapping[str, object],
        identity: SessionIdentity,
        nonce: str,
        *,
        started: float,
        now: float,
    ) -> tuple[_authentication.AuthenticationEvents, str | None]:
        """The session's verified authentication record, or a violation.

        Call it only after the state MAC verified. A record that verifies with
        a retired key is re-signed with the current one.
        """

        found = _authentication.stored(session)
        if isinstance(found, str):
            return (), found
        events, mac = found
        if mac is None:
            return (), None
        verified = self._verified_with(
            lambda key: self._mac(
                _authentication.MAC_PURPOSE,
                _authentication.mac_values(nonce, identity.subject, events),
                key,
            ),
            mac,
        )
        if verified is None:
            return (), "state_integrity_failure"
        violation = _authentication.timeline_violation(
            events, started=started, now=now, clock_skew=self.config.clock_skew
        )
        if violation is not None:
            return (), violation
        if not verified:
            self._store_authentication(session, identity, nonce, events)
        return events, None

    def _store_authentication(
        self,
        session: MutableMapping[str, object],
        identity: SessionIdentity,
        nonce: str,
        events: _authentication.AuthenticationEvents,
    ) -> None:
        session[_authentication.EVENTS_KEY] = _authentication.to_state(events)
        session[_authentication.MAC_KEY] = self._mac(
            _authentication.MAC_PURPOSE,
            _authentication.mac_values(nonce, identity.subject, events),
        )

    def _init(
        self,
        session: MutableMapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        now: float,
        methods: Sequence[str] = (),
        provider: ProviderSession | None = None,
        first_use: bool = False,
    ) -> None:
        binding = self._binding_mac(client)
        claims = self._claims_mac(identity)
        came_from = None if provider is None else provider_keys(provider)
        replaced = self._held(session, identity)
        found: bool | None = True
        if self._book is not None:
            if came_from is None:
                # Nobody said otherwise: it is still a session from the sign-in
                # it came from, which the provider can end.
                came_from = self._book.came_from(session.get("_sa_nonce"), identity.subject)
            # Establishing again replaces the session: its old record goes too,
            # so the same session is never counted twice against the limit.
            found = self._forget(session, identity)
        self.discard_state(session)
        if replaced is not None:
            self._report_end(replaced, REPLACED, client, found)
        session.update(
            {
                "_sa_version": _STATE_VERSION,
                "_sa_nonce": secrets.token_hex(32),
                "_sa_started_at": now,
                "_sa_seen_at": now,
                "_sa_binding_mac": binding,
                "_sa_claims_mac": claims,
            }
        )
        session["_sa_state_mac"] = self._state_mac(session, identity)
        session[_binding.FACTORS_KEY] = self._factor_digests(session, client)
        if methods:
            self._store_authentication(
                session,
                identity,
                str(session["_sa_nonce"]),
                _authentication.recorded((), methods, now),
            )
        if self._ledger is not None:
            try:
                record = self._record(session, identity, client, now, came_from)
                if provider is not None and came_from is not None:
                    self._provider_book().admit(came_from, now)
                evicted = self._ledger.register(record, now, on_settled=self._audit_limit)
                self._audit_limit(evicted)
                if came_from is not None:
                    self._provider_book().confirm(record, self._audit_provider_ended)
            except BaseException as error:
                # A session that is not registered must not stay bound.
                self.discard_state(session)
                self._audit_refused(identity.subject, client, error)
                raise
        nonce = str(session["_sa_nonce"])
        identifier = self._mac(IDENTIFIER_PURPOSE, (nonce, identity.subject))
        note(session, Served(identity.subject, nonce, identifier))
        self._audit(
            lambda: established_entry(
                identity.subject,
                identifier,
                self._address(client),
                methods=methods,
                issuer=None if provider is None else provider.issuer,
                first_use=first_use,
            ),
            routine=True,
            what="an established session",
        )

    def _audit_refused(self, subject: str, client: ClientContext, error: BaseException) -> None:
        """Record a sign-in that got no session, if that was a decision."""

        reason = refusal_reason(error)
        if reason is not None:
            self._audit(
                lambda: refused_entry(subject, reason, self._address(client)),
                routine=False,
                what="a refused sign-in",
            )

    def _audit_limit(self, ended: Sequence[SessionRecord]) -> None:
        for record in ended:
            self._when_final(
                functools.partial(
                    self._audit_ended,
                    record.subject,
                    (record.session_identifier,),
                    "session_limit",
                )
            )

    def _audit_provider_ended(self, record: SessionRecord) -> None:
        self._audit_ended(record.subject, (record.session_identifier,), ENDED_REASON)

    def _validate(
        self,
        session: MutableMapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        now: float,
        notes: dict[str, object],
        *,
        rebind: bool = False,
        passive: bool = False,
        again: bool = False,
    ) -> str | None:
        """Why the session is not usable, or ``None``.

        ``notes`` receives what the caller may need to know: ``nonce``, once
        the state is verified; ``owner``, whose the session's record is;
        ``record``, the name of that record; ``impersonator``, once the grant
        is verified; ``changed``, the binding factors that differ; and
        ``observed``, when a binding change was seen and not enforced. Only
        with ``rebind`` is such a session bound to this client, and reported
        by the caller, so that one change is reported once.

        A ``passive`` request does not mark the session's record as seen.
        ``again`` is a look at the session of a connection that is still open.
        It does not either, and the record says how far the session's other
        requests got. ``session`` receives that as well, so it has to be a
        copy, and ``notes`` receives ``until``, when it times out if nobody
        uses it.
        """

        if session.get("_sa_version") != _STATE_VERSION or isinstance(
            session.get("_sa_version"), bool
        ):
            return "unsupported_security_state"
        if not _STATE_KEYS <= set(session.keys()):
            return "partial_security_state"
        nonce = session.get("_sa_nonce")
        if not isinstance(nonce, str) or len(nonce) != 64:
            return "invalid_security_state"
        started = _stored_timestamp(session.get("_sa_started_at"))
        seen = _stored_timestamp(session.get("_sa_seen_at"))
        if started is None or seen is None or seen < started:
            return "invalid_security_state"
        stored_binding = session.get("_sa_binding_mac")
        stored_claims = session.get("_sa_claims_mac")
        stored_state = session.get("_sa_state_mac")
        if (
            not isinstance(stored_binding, str)
            or not isinstance(stored_claims, str)
            or not isinstance(stored_state, str)
        ):
            return "invalid_security_state"
        # Integrity first: the timestamps are acted on only once the state MAC
        # covers them. Otherwise altered state with old timestamps would be
        # reported, and audited, as a routine timeout.
        state = self._verified_with(
            lambda key: self._state_mac(session, identity, key), stored_state
        )
        if state is None:
            return "state_integrity_failure"
        notes["nonce"] = nonce
        grant = _impersonation.stored(session)
        if grant is None:
            notes["owner"] = identity.subject
        skew = self.config.clock_skew
        if started > now + skew or seen > now + skew:
            return "future_security_state"
        _events, violation = self._authentication_events(
            session, identity, nonce, started=started, now=now
        )
        if violation is not None:
            return violation
        if isinstance(grant, str):
            return grant
        granted: bool | None = True
        if grant is not None:
            found = grant
            granted = self._verified_with(
                lambda key: self._impersonation_mac(nonce, identity, found, key),
                str(session[_impersonation.MAC_KEY]),
            )
            if granted is None:
                return "state_integrity_failure"
            # Verified: a termination may name who was using the session.
            notes["impersonator"] = notes["owner"] = grant.actor
            violation = _impersonation.violation(grant, started=started, now=now, clock_skew=skew)
            if violation is not None:
                return violation
        if self._sessions_valid_after is not None:
            # An impersonated session also ends when its actor's sessions do.
            checked = [(identity, started)]
            if grant is not None:
                checked.append((SessionIdentity(grant.actor), grant.actor_started_at))
            for whose, since in checked:
                valid_after = self._sessions_valid_after(whose)
                if valid_after is not None:
                    if _stored_timestamp(valid_after) is None:
                        # Contained by the caller: an unusable answer never keeps a session.
                        raise TypeError("sessions_valid_after must return a timestamp or None.")
                    if since < valid_after:
                        return "session_revoked"
        if now - started > self.config.absolute_timeout:
            return "absolute_timeout"
        # An impersonated session lives on its actor's record: ending the
        # actor's sessions ends it, and it takes no place among the user's.
        owner = identity.subject if grant is None else grant.actor
        known: SessionRecord | None = None
        idle_since = seen
        if again:
            if self._book is not None:
                known = self._book.look(nonce, owner)
                if known is None:
                    return "session_ended"
                # The record trails the session's last request by up to this
                # much. A session that may still be in use is not given up.
                trails = self.config.registry_touch_interval
                idle_since = max(seen, known.last_seen_at + trails)
                session["_sa_seen_at"] = max(seen, known.last_seen_at)
            ends = [started + self.config.absolute_timeout, idle_since + self.config.idle_timeout]
            notes["until"] = min(ends if grant is None else [*ends, grant.expires_at])
        if now - idle_since > self.config.idle_timeout:
            return "idle_timeout"
        binding = self._verified_with(lambda key: self._binding_mac(client, key), stored_binding)
        if binding is None:
            # State bound before a binding setting was relaxed (a network in
            # place of the address, the User-Agent without its versions) names
            # the exact value. That is the stricter match, so accept it and
            # re-sign below in the configured form.
            for exact_ip, exact_user_agent in self._stricter_bindings():

                def stricter(
                    key: bytes | None, ip: bool = exact_ip, agent: bool = exact_user_agent
                ) -> str:
                    return self._binding_mac(client, key, exact_ip=ip, exact_user_agent=agent)

                if self._verified_with(stricter, stored_binding) is not None:
                    binding = False
                    break
        observed = False
        if binding is None:
            notes["changed"] = self._changed_factors(session, client, nonce)
            if not self._observe_binding:
                return "fingerprint_mismatch"
            # Not enforced: the session is kept. It is bound to this client,
            # and the change reported, only if nothing else ends the session;
            # without ``rebind`` that is left to the next evaluate().
            observed, binding = rebind, not rebind
        claims: bool | None = True
        if self.config.detect_claim_drift:
            claims = self._verified_with(lambda key: self._claims_mac(identity, key), stored_claims)
            if claims is None:
                return "claim_drift"
        if not (state and binding and claims and granted):
            # Verified with a retired key: re-sign what was verified with the
            # current key, so the fallback is needed for one request only.
            if not binding:
                session["_sa_binding_mac"] = self._binding_mac(client)
                session[_binding.FACTORS_KEY] = self._factor_digests(session, client)
            if not claims:
                session["_sa_claims_mac"] = self._claims_mac(identity)
            if grant is not None and not granted:
                session[_impersonation.MAC_KEY] = self._impersonation_mac(nonce, identity, grant)
            session["_sa_state_mac"] = self._state_mac(session, identity)
        if self._book is not None:
            record = (
                self._book.find(nonce, owner, None if passive else now)
                if known is None
                else known.session_identifier
            )
            if record is None:
                # Ended from another session, by an administrator, or by the limit.
                return "session_ended"
            if grant is not None and not self._book.linked(nonce, grant.actor, identity.subject):
                # The user's sessions were ended, as after a changed password. The
                # actor's record of this session is removed when it is terminated.
                return "session_ended"
            notes["record"] = record
        if observed:
            notes["observed"] = True
        return None

    def _assurance(
        self,
        session: Mapping[str, object],
        identity: SessionIdentity,
        client: ClientContext,
        now: float,
        notes: Mapping[str, object],
    ) -> SessionAssurance:
        """Evidence of a session that just verified, with the ``notes`` of that."""

        # A binding that is only observed vouches for nothing.
        factors = (
            ()
            if self._observe_binding
            else tuple(name for name, _value in self._factor_items(client))
        )
        session_identifier = self._session_id(session, identity.subject, notes)
        # Stored times may lead this clock by up to clock_skew (another instance
        # wrote them); evidence never reports activity after its verification.
        established = min(float(session["_sa_started_at"]), now)  # type: ignore[arg-type]
        # _validate verified this record on this request, before any timeout.
        found = _authentication.stored(session)
        events = () if isinstance(found, str) else found[0]
        # _validate verified the grant as well.
        grant = _impersonation.stored(session)
        impersonated = isinstance(grant, _impersonation.Grant)
        return SessionAssurance(
            status=AssuranceStatus.TRUSTED,
            reason="validated",
            impersonator=grant.actor if isinstance(grant, _impersonation.Grant) else None,
            impersonation_expires_at=(
                max(grant.expires_at, now) if isinstance(grant, _impersonation.Grant) else None
            ),
            subject_identifier=identity.subject,
            session_identifier=session_identifier,
            established_at=established,
            verified_at=now,
            last_activity_at=min(float(session["_sa_seen_at"]), now),  # type: ignore[arg-type]
            binding_factors=factors,
            claims_bound=self.config.detect_claim_drift,
            authentication=(
                ()
                if impersonated
                else _authentication.as_evidence(events, established=established, now=now)
            ),
        )

    def _address(self, client: ClientContext | None) -> str | None:
        """The pseudonym of the client's address, as audit events carry it."""

        ip = "" if client is None else self.client_ip(client)
        return self.hash_ip(ip, length=32) if ip else None

    def _audit_impersonation(
        self,
        event: str,
        subject: str,
        client: ClientContext | None,
        session_identifier: str | None,
        grant: _impersonation.Grant,
        actor_session: str | None = None,
    ) -> None:
        """Record that an impersonation started, ended or failed: who acted as
        whom, the reason the actor gave and when the session ends."""

        self._audit(
            lambda: impersonation_entry(
                event,
                subject,
                session_identifier,
                grant.actor,
                grant.reason,
                grant.expires_at,
                self._address(client),
                actor_session,
            ),
            routine=event != "session.impersonation_failed",
            what="an impersonation",
        )

    def _audit_termination(
        self,
        identity: SessionIdentity,
        client: ClientContext,
        reason: str,
        factors: Sequence[str] = (),
        impersonator: str | None = None,
        session_identifier: str | None = None,
    ) -> None:
        """Record an invalidated session: the reason, the subject and a keyed
        address hash, never a path, User-Agent or raw address. A failure to
        record it is logged at CRITICAL and never undoes the termination."""

        timeout = reason in _TIMEOUT_REASONS

        def entry() -> Mapping[str, object]:
            event: dict[str, object] = {
                "event": "session.terminated",
                "reason": reason,
                "uid": sanitize_for_log(identity.subject, max_length=500) or None,
                "ip_hash": self._address(client),
            }
            if session_identifier is not None:
                # Only of a session whose state verified.
                event["sid"] = short_identifier(session_identifier)
            if factors:
                # Which binding factors changed: names only, never a value.
                event["factors"] = [sanitize_for_log(name, max_length=64) for name in factors]
            if impersonator is not None:
                event["actor"] = sanitize_for_log(impersonator, max_length=500) or None
            return event

        self._audit(entry, routine=timeout, what="a session termination")

    def _audit_binding_change(
        self,
        identity: SessionIdentity,
        client: ClientContext,
        session_identifier: str,
        factors: Sequence[str],
    ) -> None:
        """Record a binding change that was observed and not enforced."""

        def entry() -> Mapping[str, object]:
            event: dict[str, object] = {
                "event": "session.binding_changed",
                "uid": sanitize_for_log(identity.subject, max_length=500) or None,
                "sid": short_identifier(session_identifier),
                "ip_hash": self._address(client),
            }
            if factors:
                event["factors"] = [sanitize_for_log(name, max_length=64) for name in factors]
            return event

        self._audit(entry, routine=False, what="a binding change", denied=False)

    def _audit_closed(
        self, opened: SessionAssurance, client: ClientContext, reason: str, connection: str
    ) -> None:
        """Record that a connection was closed because its session is over.
        ``opened`` is the evidence it was opened with."""

        self._audit(
            lambda: closed_entry(
                opened.subject_identifier,
                opened.session_identifier,
                reason,
                connection,
                self._address(client),
                opened.impersonator,
            ),
            routine=reason != "session_evaluation_error",
            what="a closed connection",
        )

    def _audit_connection_refused(
        self,
        identity: SessionIdentity,
        client: ClientContext,
        reason: str,
        session: Mapping[str, object],
        notes: Mapping[str, object],
        origin: str | None,
    ) -> None:
        """Record that a user who is signed in did not get the WebSocket that
        was asked for with their session, which is as it was."""

        self._audit(
            lambda: connection_refused_entry(
                identity.subject,
                self._audited_name(session, notes),
                reason,
                "websocket",
                self._address(client),
                factors=notes.get("changed") if reason == "fingerprint_mismatch" else None,
                origin=origin,
                actor=notes.get("impersonator"),
            ),
            routine=reason in _TIMEOUT_REASONS,
            what="a refused connection",
        )

    def _audit_authentication(
        self, identity: SessionIdentity, session_identifier: str, methods: Sequence[str]
    ) -> None:
        """Record that methods were proven: who, which session, which methods."""

        def entry() -> Mapping[str, object]:
            return {
                "event": "session.authentication_recorded",
                "uid": sanitize_for_log(identity.subject, max_length=500) or None,
                "sid": short_identifier(session_identifier),
                "methods": list(methods),
            }

        self._audit(entry, routine=True, what="a recorded authentication")

    def _when_final(self, act: Callable[[], None]) -> None:
        """Call ``act``, which writes an audit event about sessions that were
        ended through the registry, once that cannot be taken back: a
        transaction that is rolled back brings the sessions back."""

        self._registry_book().ledger.when_final(act)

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
        client: ClientContext | None = None,
    ) -> None:
        """Record sessions that ended: by the user, an administrator, the
        session limit, a changed credential or an identity provider. ``count``
        is for sessions whose identifier is not known."""

        def entry() -> Mapping[str, object]:
            return ended_entry(
                subject,
                identifiers,
                reason,
                len(identifiers) if count is None else count,
                credential,
                impersonations,
                actor,
                signal,
                self._address(client),
            )

        self._audit(entry, routine=True, what="an ended session")

    def _audit(
        self,
        build: Callable[[], Mapping[str, object]],
        *,
        routine: bool,
        what: str,
        denied: bool = True,
    ) -> None:
        audit = logging.getLogger(self.config.audit_logger_name)
        try:
            entry = build()
            level = logging.INFO if routine else logging.WARNING
            if self._sealer is not None:
                if not audit.isEnabledFor(level):
                    # A dropped line must not use an event number.
                    return
                entry = self._sealer.seal(entry)
            message = json.dumps(entry, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
            prefix = "AUDIT_DENIED" if denied and not routine else "AUDIT"
            audit.log(level, "%s %s", prefix, message)
        except Exception:
            audit.critical("Security audit failed while recording %s", what, exc_info=True)
