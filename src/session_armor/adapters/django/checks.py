"""Django system checks for a SessionArmor deployment.

The middleware validates its settings when the first signed-in request arrives.
These checks report the same problems, and the ordering mistakes that would
silently switch the middleware off, when ``manage.py check`` runs instead.
``manage.py check --deploy`` adds advice about cookie flags, key length, proxy
topology and revocation.

Importing this module registers the checks. The optional app
``session_armor.adapters.django`` does that at start-up.
"""

from __future__ import annotations

import contextlib
import logging
import sys
import weakref
from collections.abc import Callable
from importlib import import_module
from importlib.util import find_spec
from typing import Any

from django.apps import apps
from django.conf import settings
from django.core.checks import CheckMessage, Error, Tags, Warning, register
from django.utils.module_loading import import_string

from ...binding import OBSERVE
from ...exceptions import SessionConfigurationError
from ...nist import AAL_LIMITS, timeout_findings
from ...registry import InMemorySessionRegistry
from ._live import live_media_types, recheck_interval
from .gate import GateMiddleware
from .session import (
    SessionSecurityMiddleware,
    _binding_enforcement,
    _binding_prefixes,
    _boolean,
    _clear_site_data,
    _fallback_keys,
    _impersonation_lifetime,
    _key,
    _passive_paths,
    _registry_settings,
    _seconds,
    _session_ledger,
    _status_path,
    _user_agent_binding,
)
from .utils import (
    _audit_pepper,
    _audit_sealer,
    _client_ip_header,
    _proxy_depth,
    _proxy_networks,
    _proxy_secret,
)

logger = logging.getLogger("session_armor.session")

_SESSION_MIDDLEWARE = "django.contrib.sessions.middleware.SessionMiddleware"
_AUTH_MIDDLEWARE = "django.contrib.auth.middleware.AuthenticationMiddleware"
_SIGNED_COOKIES = "django.contrib.sessions.backends.signed_cookies"
_DATABASE_REGISTRY_MODULE = "session_armor.adapters.django.registry.store"
_DATABASE_REGISTRY = _DATABASE_REGISTRY_MODULE + ".DatabaseSessionRegistry"
_ENGINES = "session_armor.adapters.django.backends"


def _nist_aal() -> int | None:
    """The level ``check --deploy`` compares the deployment with, or None."""

    value = getattr(settings, "SESSION_ARMOR_NIST_AAL", None)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value not in AAL_LIMITS:
        raise SessionConfigurationError("SESSION_ARMOR_NIST_AAL must be 1, 2, 3 or None.")
    return value


def _hidden_in_error_reports(header: str) -> bool:
    """Whether Django's error reports replace this request header's value.

    True as well when the project's reporter filter cannot be asked: a filter
    of the project's own has rules this check does not know.
    """

    from django.utils.module_loading import import_string

    try:
        # Read from the setting: Django caches the filter it built first.
        hidden = import_string(settings.DEFAULT_EXCEPTION_REPORTER_FILTER).hidden_settings
        return bool(hidden.search("HTTP_" + header.upper().replace("-", "_")))
    except Exception:
        return True


def _reads_an_old_snapshot(registry: object) -> bool:
    """Whether a transaction on the database registry's database goes on seeing
    the records as they were when it began.

    MySQL's and MariaDB's ``REPEATABLE READ`` does that without an error, where
    PostgreSQL raises one. Django replaces it with ``READ COMMITTED`` unless
    ``isolation_level`` says otherwise; ``None`` leaves the server's default.
    """

    from django.db import connections

    from .registry.store import DatabaseSessionRegistry

    try:
        store = registry if isinstance(registry, DatabaseSessionRegistry) else None
        connection = connections[(store or DatabaseSessionRegistry())._alias()]
        level = connection.settings_dict["OPTIONS"].get("isolation_level", "read committed")
        return connection.vendor == "mysql" and (level or "repeatable read").lower() == (
            "repeatable read"
        )
    except Exception:
        # A database that cannot be set up is Django's to report.
        return False


def _session_key_warnings() -> list[CheckMessage]:
    """Whether somebody who reads what the server stores finds session keys."""

    from django.contrib.sessions.backends import cache, cached_db, db, file

    from .backends._names import HashedNames
    from .backends._rows import HashedRows

    engine = getattr(settings, "SESSION_ENGINE", "django.contrib.sessions.backends.db")
    try:
        store = import_module(engine).SessionStore
    except Exception:
        # An engine that cannot be imported is Django's to report.
        return []
    messages: list[CheckMessage] = []
    if not issubclass(store, HashedNames):
        # In this order, because cached_db's engine extends db's.
        for theirs, name in ((cached_db, "cached_db"), (db, "db"), (cache, "cache"), (file, "db")):
            if issubclass(store, theirs.SessionStore):
                messages.append(
                    Warning(
                        f"SESSION_ENGINE is {engine}, which stores each session under its key. "
                        "The key is what the cookie holds, so whoever reads the session store, "
                        "a backup of it or a log of its queries has the cookie of every session.",
                        hint=f"Use {_ENGINES}.{name}, or extend it if the engine is your own: "
                        "it stores a hash of the key and is otherwise the same. First read "
                        "docs/session-keys.md: everybody is signed out once unless you let the "
                        "sessions go on, and code that looks for keys in the store has to change.",
                        id="session_armor.W027",
                    )
                )
                break
    elif apps.is_installed("allauth.usersessions"):
        message = (
            "allauth.usersessions keeps the key of every session in a table of its own, "
            "where whoever reads the database still finds them."
        )
        hint = (
            "Let users see and end their sessions with SESSION_ARMOR_REGISTRY, whose "
            "records hold no key (docs/sessions.md), and remove the app."
        )
        if issubclass(store, HashedRows):
            message += (
                " Its command clear_usersessions looks for those keys in the session table, "
                "which has none, and takes every session off its user's list."
            )
            hint += " Until then do not run clear_usersessions."
        messages.append(Warning(message, hint=hint, id="session_armor.W029"))
    if getattr(settings, "SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS", False) is True:
        if issubclass(store, HashedRows):
            message = (
                "SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS is True: sessions that are still "
                "stored under their key are accepted, and a log of the queries shows the "
                "keys of all sessions."
            )
            hint = (
                "Once every server uses this SESSION_ENGINE, run manage.py "
                "hash_session_keys and remove the setting."
            )
        else:
            message = (
                "SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS is True and does nothing with "
                f"SESSION_ENGINE = {engine!r}."
            )
            hint = f"It is for {_ENGINES}.db and .cached_db. Remove it."
        messages.append(Warning(message, hint=hint, id="session_armor.W028"))
    return messages


def _nist_warnings(aal: int) -> list[CheckMessage]:
    """Where the deployment is outside NIST SP 800-63B-4 for ``aal``."""

    messages: list[CheckMessage] = []
    absolute_timeout = _seconds("SESSION_ARMOR_ABSOLUTE_TIMEOUT", 28_800)
    for finding in timeout_findings(
        aal,
        absolute_timeout=absolute_timeout,
        idle_timeout=_seconds("SESSION_ARMOR_IDLE_TIMEOUT", 1_800),
    ):
        messages.append(
            Warning(
                f"{finding.message} (NIST SP 800-63B-4, section {finding.section}; "
                f"SESSION_ARMOR_NIST_AAL = {aal}.)",
                hint="Lower SESSION_ARMOR_ABSOLUTE_TIMEOUT or SESSION_ARMOR_IDLE_TIMEOUT, "
                "or document why the application differs.",
                id="session_armor.W021",
            )
        )
    name = getattr(settings, "SESSION_COOKIE_NAME", "sessionid")
    path = getattr(settings, "SESSION_COOKIE_PATH", "/")
    domain = getattr(settings, "SESSION_COOKIE_DOMAIN", None)
    prefixed = isinstance(name, str) and name.startswith("__Host-")
    if not prefixed:
        messages.append(
            Warning(
                "SESSION_COOKIE_NAME does not start with '__Host-', so a sibling "
                "subdomain or a plain-HTTP response can set a session cookie for this "
                "site. NIST SP 800-63B-4 (section 5.1.1) says session cookies should "
                "have the prefix.",
                hint="Set SESSION_COOKIE_NAME = '__Host-sessionid', with "
                "SESSION_COOKIE_SECURE = True, SESSION_COOKIE_PATH = '/' and no "
                "SESSION_COOKIE_DOMAIN. Renaming the cookie signs every user out once.",
                id="session_armor.W022",
            )
        )
    elif path != "/" or domain:
        messages.append(
            Warning(
                "SESSION_COOKIE_NAME starts with '__Host-', but SESSION_COOKIE_PATH is "
                "not '/' or SESSION_COOKIE_DOMAIN is set: browsers refuse such a "
                "cookie, so nobody can stay signed in.",
                hint="Set SESSION_COOKIE_PATH = '/' and SESSION_COOKIE_DOMAIN = None.",
                id="session_armor.W022",
            )
        )
    age = getattr(settings, "SESSION_COOKIE_AGE", 1_209_600)
    if (
        not getattr(settings, "SESSION_EXPIRE_AT_BROWSER_CLOSE", False)
        and isinstance(age, int)
        and age > absolute_timeout
    ):
        messages.append(
            Warning(
                f"SESSION_COOKIE_AGE ({age} seconds) is longer than "
                f"SESSION_ARMOR_ABSOLUTE_TIMEOUT ({absolute_timeout} seconds), so the "
                "browser keeps the cookie after the session has ended. NIST SP "
                "800-63B-4 (section 5.1.1) says the cookie should expire at or soon "
                "after the session does. The timeout itself is enforced on the server "
                "either way.",
                hint="Set SESSION_COOKIE_AGE to SESSION_ARMOR_ABSOLUTE_TIMEOUT.",
                id="session_armor.W023",
            )
        )
    if getattr(settings, "SESSION_ENGINE", "") == _SIGNED_COOKIES:
        messages.append(
            Warning(
                "Sessions are stored in signed cookies: the cookie holds the session's "
                "data, signed but readable by anyone who has it. NIST SP 800-63B-4 "
                "(section 5.1.1) says a session cookie should hold only an opaque "
                "string and shall not hold personal information in cleartext.",
                hint="Use a server-side session backend, or make sure nothing personal "
                "is stored in the session.",
                id="session_armor.W024",
            )
        )
    return messages


def _forgets_on_logout() -> bool:
    """Whether a ``forget_on_logout`` receiver is connected to ``user_logged_out``."""

    try:
        from django.contrib.auth.signals import user_logged_out

        for entry in user_logged_out.receivers:
            for part in entry:
                # Receivers are held weakly; a bound classmethod is a WeakMethod.
                receiver = part() if isinstance(part, weakref.ReferenceType) else part
                owner = getattr(receiver, "__self__", None)
                if (
                    getattr(receiver, "__name__", "") == "forget_on_logout"
                    and isinstance(owner, type)
                    and issubclass(owner, SessionSecurityMiddleware)
                ):
                    return True
    except Exception:
        # Not knowable on this Django version: say so by warning.
        return False
    return False


_BOOLEAN_SETTINGS = (
    ("SESSION_ARMOR_BIND_IP", True),
    ("SESSION_ARMOR_BIND_USER_AGENT", True),
    ("SESSION_ARMOR_DETECT_CLAIM_DRIFT", True),
    ("SESSION_ARMOR_REQUIRE_BINDING", True),
    ("SESSION_ARMOR_REQUIRE_ESTABLISH", False),
    ("SESSION_ARMOR_NO_STORE", True),
    ("SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS", False),
)
# HMAC-SHA256 keeps its full strength, including against a quantum search,
# only with a key at least as long as its output.
RECOMMENDED_KEY_BYTES = 32


def _middleware() -> list[tuple[int, str, object]]:
    """Return ``(position, dotted path, object)`` for each importable entry."""

    entries: list[tuple[int, str, object]] = []
    configured = getattr(settings, "MIDDLEWARE", None) or ()
    for position, path in enumerate(configured):
        if not isinstance(path, str):
            continue
        try:
            entries.append((position, path, import_string(path)))
        except ImportError:
            # Django reports an entry it cannot import; nothing to add here.
            continue
    return entries


def _is_subclass(value: object, parent: type) -> bool:
    return isinstance(value, type) and issubclass(value, parent)


def _position(entries: list[tuple[int, str, object]], parent: type) -> int | None:
    for position, _path, value in entries:
        if _is_subclass(value, parent):
            return position
    return None


def _installed_middleware(
    entries: list[tuple[int, str, object]],
) -> tuple[int, type[SessionSecurityMiddleware]] | None:
    for position, _path, value in entries:
        if isinstance(value, type) and issubclass(value, SessionSecurityMiddleware):
            return position, value
    return None


def _django_position(entries: list[tuple[int, str, object]], dotted_path: str) -> int | None:
    try:
        parent = import_string(dotted_path)
    except ImportError:
        return None
    return _position(entries, parent)


def _setting_errors(middleware: type[SessionSecurityMiddleware]) -> list[CheckMessage]:
    readers: list[Callable[[], object]] = [
        lambda: _seconds("SESSION_ARMOR_ABSOLUTE_TIMEOUT", 28_800),
        lambda: _seconds("SESSION_ARMOR_IDLE_TIMEOUT", 1_800),
        lambda: _seconds("SESSION_ARMOR_CLOCK_SKEW", 60, allow_zero=True),
        lambda: _seconds("SESSION_ARMOR_LAST_ACTIVE_RESOLUTION", 0, allow_zero=True),
        _impersonation_lifetime,
        _key,
        _fallback_keys,
        _audit_pepper,
        _audit_sealer,
        _proxy_depth,
        lambda: _proxy_networks(getattr(settings, "SESSION_ARMOR_TRUSTED_PROXY_CIDRS", ())),
        _client_ip_header,
        _proxy_secret,
        _binding_prefixes,
        _user_agent_binding,
        _binding_enforcement,
        _clear_site_data,
        # Validates the settings and then imports the registry, as a request does.
        _session_ledger,
        recheck_interval,
        live_media_types,
        _passive_paths,
        _status_path,
    ]
    readers.extend(
        (lambda name=name, default=default: _boolean(name, default))
        for name, default in _BOOLEAN_SETTINGS
    )
    errors: list[CheckMessage] = []
    for reader in readers:
        try:
            reader()
        except SessionConfigurationError as error:
            errors.append(
                Error(
                    str(error),
                    hint="The middleware raises this on the first signed-in request.",
                    id="session_armor.E001",
                )
            )
    if errors:
        return errors

    resolution = middleware.last_active_resolution
    if resolution is None:
        resolution = _seconds("SESSION_ARMOR_LAST_ACTIVE_RESOLUTION", 0, allow_zero=True)
    idle_timeout = _seconds("SESSION_ARMOR_IDLE_TIMEOUT", 1_800)
    if isinstance(resolution, bool) or not isinstance(resolution, int) or resolution < 0:
        errors.append(
            Error(
                "last_active_resolution must be a non-negative integer.",
                id="session_armor.E001",
            )
        )
    elif resolution >= idle_timeout:
        errors.append(
            Error(
                "The last-active resolution must be smaller than SESSION_ARMOR_IDLE_TIMEOUT.",
                hint="A session's activity would be recorded less often than it times out.",
                id="session_armor.E001",
            )
        )
    if _proxy_depth() and not getattr(settings, "SESSION_ARMOR_TRUSTED_PROXY_CIDRS", ()):
        errors.append(
            Error(
                "SESSION_ARMOR_TRUSTED_PROXY_CIDRS is required when "
                "SESSION_ARMOR_TRUSTED_PROXY_DEPTH is non-zero.",
                hint="List the networks your reverse proxies connect from.",
                id="session_armor.E001",
            )
        )
    if _client_ip_header() is not None:
        if _proxy_depth():
            errors.append(
                Error(
                    "SESSION_ARMOR_CLIENT_IP_HEADER and SESSION_ARMOR_TRUSTED_PROXY_DEPTH are "
                    "two ways to find the client address.",
                    hint="Set the header for a CDN that writes one client address, or the "
                    "depth for an X-Forwarded-For chain, not both.",
                    id="session_armor.E001",
                )
            )
        elif not getattr(settings, "SESSION_ARMOR_TRUSTED_PROXY_CIDRS", ()):
            errors.append(
                Error(
                    "SESSION_ARMOR_TRUSTED_PROXY_CIDRS is required when "
                    "SESSION_ARMOR_CLIENT_IP_HEADER is set.",
                    hint="List the networks the CDN or proxy connects from. The header is "
                    "read only from those.",
                    id="session_armor.E001",
                )
            )
    if _proxy_secret()[0] is not None and not _proxy_depth() and _client_ip_header() is None:
        errors.append(
            Error(
                "SESSION_ARMOR_PROXY_SECRET_HEADER is set, but no forwarded client address "
                "is read.",
                hint="It is used with SESSION_ARMOR_TRUSTED_PROXY_DEPTH or "
                "SESSION_ARMOR_CLIENT_IP_HEADER.",
                id="session_armor.E001",
            )
        )
    return errors


def _order_errors(entries: list[tuple[int, str, object]], armor: int | None) -> list[CheckMessage]:
    errors: list[CheckMessage] = []
    sessions = _django_position(entries, _SESSION_MIDDLEWARE)
    authentication = _django_position(entries, _AUTH_MIDDLEWARE)
    if armor is not None:
        if sessions is None or sessions > armor:
            errors.append(
                Error(
                    "SessionSecurityMiddleware must come after Django's SessionMiddleware.",
                    hint=f"List {_SESSION_MIDDLEWARE} before it in MIDDLEWARE.",
                    id="session_armor.E002",
                )
            )
        if authentication is not None and authentication > armor:
            errors.append(
                Error(
                    "SessionSecurityMiddleware runs before AuthenticationMiddleware, so it "
                    "never sees a signed-in user and protects no session.",
                    hint=f"List {_AUTH_MIDDLEWARE} before it in MIDDLEWARE.",
                    id="session_armor.E003",
                )
            )
    for position, path, value in entries:
        if not _is_subclass(value, GateMiddleware):
            continue
        gate = value
        if (
            getattr(gate, "requires_auth", True) is True
            and authentication is not None
            and authentication > position
        ):
            errors.append(
                Error(
                    f"{path} runs before AuthenticationMiddleware, so it never sees a "
                    "signed-in user and lets every request through.",
                    hint=f"List {_AUTH_MIDDLEWARE} before it in MIDDLEWARE.",
                    id="session_armor.E004",
                )
            )
        if getattr(gate, "requires_trusted_session", False) is True and (
            armor is None or armor > position
        ):
            errors.append(
                Error(
                    f"{path} requires a trusted session but runs before "
                    "SessionSecurityMiddleware, so it rejects every request.",
                    hint="List SessionSecurityMiddleware before it in MIDDLEWARE.",
                    id="session_armor.E005",
                )
            )
    return errors


@register(Tags.security)
def check_configuration(app_configs: object = None, **kwargs: object) -> list[CheckMessage]:
    """Report settings and middleware order that break or bypass SessionArmor."""

    del app_configs, kwargs
    entries = _middleware()
    installed = _installed_middleware(entries)
    messages: list[CheckMessage] = []
    if installed is None:
        messages.append(
            Warning(
                "SessionSecurityMiddleware is not in MIDDLEWARE, so no session is protected.",
                hint="Add session_armor.adapters.django.SessionSecurityMiddleware after "
                "the session and authentication middleware.",
                id="session_armor.W001",
            )
        )
    armor, middleware = installed or (None, SessionSecurityMiddleware)
    messages.extend(_setting_errors(middleware))
    try:
        _nist_aal()
    except SessionConfigurationError as error:
        messages.append(
            Error(
                str(error),
                hint="It names the NIST SP 800-63B-4 assurance level that "
                "manage.py check --deploy compares this deployment with.",
                id="session_armor.E007",
            )
        )
    messages.extend(_order_errors(entries, armor))
    return messages


@register(Tags.security, deploy=True)
def check_deployment(app_configs: object = None, **kwargs: object) -> list[CheckMessage]:
    """Advise on a production deployment. Runs with ``manage.py check --deploy``."""

    del app_configs, kwargs
    installed = _installed_middleware(_middleware())
    if installed is None:
        # check_configuration() already says nothing is protected.
        return []
    middleware = installed[1]
    messages: list[CheckMessage] = []

    if getattr(settings, "SESSION_COOKIE_SECURE", False) is not True:
        messages.append(
            Warning(
                "SESSION_COOKIE_SECURE is not True, so the session cookie can travel over "
                "plain HTTP, where the bindings SessionArmor checks can be copied with it.",
                hint="Set SESSION_COOKIE_SECURE = True.",
                id="session_armor.W010",
            )
        )
    if getattr(settings, "SESSION_COOKIE_HTTPONLY", True) is not True:
        messages.append(
            Warning(
                "SESSION_COOKIE_HTTPONLY is not True, so page scripts can read the session cookie.",
                hint="Set SESSION_COOKIE_HTTPONLY = True.",
                id="session_armor.W011",
            )
        )
    if getattr(settings, "SESSION_COOKIE_SAMESITE", "Lax") not in ("Lax", "Strict"):
        messages.append(
            Warning(
                "SESSION_COOKIE_SAMESITE is not 'Lax' or 'Strict', so other sites can "
                "send the session cookie with their requests.",
                hint="Set SESSION_COOKIE_SAMESITE = 'Lax' or 'Strict'.",
                id="session_armor.W012",
            )
        )

    try:
        keys = {"SESSION_ARMOR_STATE_KEY (or SECRET_KEY)": _key()}
        keys["SESSION_ARMOR_AUDIT_PEPPER (or SECRET_KEY)"] = _audit_pepper()
        establish_required = _boolean("SESSION_ARMOR_REQUIRE_ESTABLISH", False)
        binding_required = _boolean("SESSION_ARMOR_REQUIRE_BINDING", True)
        bind_ip = _boolean("SESSION_ARMOR_BIND_IP", True)
        proxy_depth = _proxy_depth()
        client_ip_header = _client_ip_header()
        proxy_secret_header = _proxy_secret()[0]
        proxy_networks = _proxy_networks(getattr(settings, "SESSION_ARMOR_TRUSTED_PROXY_CIDRS", ()))
        registry = _registry_settings()[0]
        observing = _binding_enforcement() == OBSERVE
        passive_paths = _passive_paths()
        nist_aal = _nist_aal()
        nist = [] if nist_aal is None else _nist_warnings(nist_aal)
    except SessionConfigurationError:
        # check_configuration() reports the invalid setting itself.
        return messages
    for name, key in keys.items():
        if len(key) < RECOMMENDED_KEY_BYTES:
            messages.append(
                Warning(
                    f"{name} is shorter than {RECOMMENDED_KEY_BYTES} bytes.",
                    hint="Use at least 32 random bytes, for example "
                    "secrets.token_urlsafe(48). HMAC-SHA256 with a full-length key stays "
                    "strong against quantum search; a short key does not.",
                    id="session_armor.W013",
                )
            )

    overrides_revocation = (
        middleware.get_sessions_valid_after
        is not SessionSecurityMiddleware.get_sessions_valid_after
    )
    recalled = getattr(settings, "SESSION_ENGINE", "") != _SIGNED_COOKIES or overrides_revocation
    if not recalled and registry is None:
        messages.append(
            Warning(
                "Sessions are stored in signed cookies, which no server can delete: a "
                "copied cookie keeps working after sign-out until it times out.",
                hint="Use a server-side session backend, set SESSION_ARMOR_REGISTRY so that "
                "a signed-out session is refused, or override get_sessions_valid_after() so "
                "sessions can be revoked.",
                id="session_armor.W014",
            )
        )
    elif not recalled and middleware.exempt_paths and not _forgets_on_logout():
        # With a registry the middleware ends a signed-out session wherever
        # it looks at sessions, which it does not on an exempt path.
        messages.append(
            Warning(
                "Sessions are stored in signed cookies, and nothing ends one that is signed "
                "out on an exempt path: a copied cookie keeps working until it times out.",
                hint="Connect forget_on_logout to user_logged_out, or do not exempt the path "
                "users sign out on.",
                id="session_armor.W014",
            )
        )
    if registry == _DATABASE_REGISTRY or type(registry).__module__ == _DATABASE_REGISTRY_MODULE:
        if not apps.is_installed("session_armor.adapters.django.registry"):
            messages.append(
                Error(
                    "SESSION_ARMOR_REGISTRY is the database registry, but its app is not "
                    "installed.",
                    hint='Add "session_armor.adapters.django.registry" to INSTALLED_APPS and '
                    "run migrate.",
                    id="session_armor.E006",
                )
            )
        elif _reads_an_old_snapshot(registry):
            messages.append(
                Warning(
                    "The session registry's database uses REPEATABLE READ: inside a "
                    "transaction (ATOMIC_REQUESTS), ending all of a user's sessions can miss "
                    "one that began or was replaced since the transaction started.",
                    hint='Leave "isolation_level" out of the OPTIONS of that database, or set '
                    'it to "read committed", which is Django\'s default.',
                    id="session_armor.W026",
                )
            )
    if isinstance(registry, InMemorySessionRegistry) or (
        isinstance(registry, str) and registry.endswith(".InMemorySessionRegistry")
    ):
        messages.append(
            Warning(
                "SESSION_ARMOR_REGISTRY is an in-memory registry: its records are not "
                "shared between worker processes and are lost on restart, which ends "
                "every session.",
                hint="Use session_armor.adapters.django.registry.store."
                "DatabaseSessionRegistry, or a registry over a store every process shares.",
                id="session_armor.W018",
            )
        )
    if not establish_required:
        messages.append(
            Warning(
                "SESSION_ARMOR_REQUIRE_ESTABLISH is False: a session that was not bound "
                "at sign-in is bound to whichever client presents its cookie first.",
                hint="Connect SessionSecurityMiddleware.establish_on_login to "
                "user_logged_in (or call establish() at sign-in), then set "
                "SESSION_ARMOR_REQUIRE_ESTABLISH = True.",
                id="session_armor.W015",
            )
        )
    behind_proxy = bool(getattr(settings, "SECURE_PROXY_SSL_HEADER", None)) or bool(
        getattr(settings, "USE_X_FORWARDED_HOST", False)
    )
    if behind_proxy and bind_ip and proxy_depth == 0 and client_ip_header is None:
        messages.append(
            Warning(
                "Django is configured to run behind a proxy, but "
                "SESSION_ARMOR_TRUSTED_PROXY_DEPTH is 0: every client is seen at the "
                "proxy's address, so IP binding tells no two clients apart.",
                hint="Set SESSION_ARMOR_TRUSTED_PROXY_DEPTH and "
                "SESSION_ARMOR_TRUSTED_PROXY_CIDRS to match the proxies in front of "
                "the application, or SESSION_ARMOR_CLIENT_IP_HEADER for a CDN that "
                "writes the client address in a header of its own.",
                id="session_armor.W016",
            )
        )
    if (
        (client_ip_header is not None or proxy_depth > 0)
        and proxy_secret_header is None
        and any(not network.is_private for network in proxy_networks)
    ):
        believed = (
            "SESSION_ARMOR_CLIENT_IP_HEADER"
            if client_ip_header is not None
            else "X-Forwarded-For (SESSION_ARMOR_TRUSTED_PROXY_DEPTH)"
        )
        messages.append(
            Warning(
                f"{believed} is believed from every address in "
                "SESSION_ARMOR_TRUSTED_PROXY_CIDRS, and those include public addresses. "
                "A CDN's or a cloud load balancer's addresses are shared by its other "
                "customers, so a connection from one does not show that the request came "
                "through your configuration. The address is used for IP binding and in "
                "audit records.",
                hint="Have the proxy add a secret header to the requests it sends to the "
                "origin and set SESSION_ARMOR_PROXY_SECRET_HEADER and "
                "SESSION_ARMOR_PROXY_SECRETS, or silence this check if the addresses are "
                "yours alone or the server verifies the proxy another way, such as "
                "mutual TLS.",
                id="session_armor.W020",
            )
        )
    if proxy_secret_header is not None and not _hidden_in_error_reports(proxy_secret_header):
        messages.append(
            Warning(
                f"SESSION_ARMOR_PROXY_SECRET_HEADER is {proxy_secret_header!r}, a name "
                "Django's error reports do not hide: the debug page and the error emails "
                "sent to ADMINS show request headers, and hide only those whose names "
                "hold API, TOKEN, KEY, SECRET, PASS or SIGNATURE (AUTH too, from Django "
                "5.2 on).",
                hint="Use a header name that holds one of those words, such as "
                "X-Origin-Secret, or set DEFAULT_EXCEPTION_REPORTER_FILTER to a filter "
                "that hides this header. Check what your error tracker and your access "
                "logs record as well: they have rules of their own.",
                id="session_armor.W025",
            )
        )
    if not binding_required:
        messages.append(
            Warning(
                "SESSION_ARMOR_REQUIRE_BINDING is False, so a session with no continuity "
                "factor is accepted and a copied cookie is not noticed.",
                hint="Set SESSION_ARMOR_REQUIRE_BINDING = True and keep at least one "
                "binding factor.",
                id="session_armor.W017",
            )
        )
    if observing:
        messages.append(
            Warning(
                'SESSION_ARMOR_BINDING_ENFORCEMENT is "observe": a session used from a '
                "client it was not bound to is not ended. The change is only audited "
                "(session.binding_changed), and evidence names no binding factors.",
                hint="Observe to measure how often bindings change, then set "
                'SESSION_ARMOR_BINDING_ENFORCEMENT = "enforce".',
                id="session_armor.W019",
            )
        )
    if getattr(settings, "SESSION_SAVE_EVERY_REQUEST", False) and (
        passive_paths or middleware.is_passive is not SessionSecurityMiddleware.is_passive
    ):
        messages.append(
            Warning(
                "SESSION_SAVE_EVERY_REQUEST is True, so the answer to a request that is no "
                "activity of the user stores the session as that request found it. What the "
                "user did while it was being answered is forgotten: with long polling they "
                "are signed out although they work.",
                hint="Set SESSION_SAVE_EVERY_REQUEST = False. For users who are signed in it "
                "is not needed: SessionArmor stores the session at each request that is "
                "activity, and with that Django renews the cookie.",
                id="session_armor.W030",
            )
        )
    messages.extend(_session_key_warnings())
    messages.extend(nist)
    return messages


def _inside(application: Any, routing: Any) -> list[object]:
    """What an ASGI application may hand a connection to."""

    if isinstance(application, routing.ProtocolTypeRouter):
        return list(application.application_mapping.values())
    if isinstance(application, routing.URLRouter):
        return [route.callback for route in application.routes]
    # What is around another one has it in an attribute, or in the closure of a function.
    kept = list(getattr(application, "__dict__", {}).values())
    for cell in getattr(application, "__closure__", None) or ():
        with contextlib.suppress(ValueError):
            kept.append(cell.cell_contents)
    return kept


def _unverified_consumers(application: object, routing: Any, sessions: Any) -> list[str]:
    """The consumers that Channels gives a session which SessionArmor has not looked at.

    A consumer behind something that cannot be followed is not among them, nor
    is one that gets no session.
    """

    from .websockets import SessionSecurityWebSocketMiddleware

    found: set[str] = set()
    seen: set[tuple[int, bool]] = set()
    waiting: list[tuple[object, bool]] = [(application, False)]
    while waiting:
        each, has_session = waiting.pop()
        if (
            not callable(each)
            or isinstance(each, (type, SessionSecurityWebSocketMiddleware))
            or (id(each), has_session) in seen
        ):
            continue
        seen.add((id(each), has_session))
        consumer = getattr(each, "consumer_class", None)
        if consumer is None:
            has_session = has_session or isinstance(each, sessions.SessionMiddleware)
            waiting.extend((inner, has_session) for inner in _inside(each, routing))
        elif has_session:
            found.add(f"{consumer.__module__}.{consumer.__qualname__}")
    return sorted(found)


@register(Tags.security, deploy=True)
def check_consumers(app_configs: object = None, **kwargs: object) -> list[CheckMessage]:
    """Report the consumers of Channels that get a session nobody has looked at.

    ``manage.py check --deploy`` imports ``ASGI_APPLICATION`` for it, as the
    server does.
    """

    del app_configs, kwargs
    path = getattr(settings, "ASGI_APPLICATION", None)
    if not path or find_spec("channels") is None or _installed_middleware(_middleware()) is None:
        return []
    try:
        application = import_string(path)
        routing, sessions = (sys.modules.get(f"channels.{it}") for it in ("routing", "sessions"))
        if routing is None or sessions is None:
            return []
        found = _unverified_consumers(application, routing, sessions)
    except Exception:
        logger.warning("SessionArmor could not look at ASGI_APPLICATION", exc_info=True)
        return []
    if not found:
        return []
    names = ", ".join(found[:3]) + (f" and {len(found) - 3} more" if len(found) > 3 else "")
    return [
        Warning(
            f"Nobody has looked at the session that Channels gives to {names}. Nothing in "
            "MIDDLEWARE runs for a consumer, so a session that has timed out, was ended, or is "
            "used by another client than its own is good enough there.",
            hint="In asgi.py, put "
            "session_armor.adapters.django.websockets.SessionSecurityWebSocketMiddleware "
            "around the router of the WebSockets, in place of AuthMiddlewareStack. There is no "
            "such middleware for consumers of HTTP requests: answer those with a view.",
            id="session_armor.W031",
        )
    ]
