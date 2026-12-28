"""
Shared utilities for SessionArmor middleware.
"""

import functools
import hashlib
import ipaddress
from collections.abc import Iterable

from django.conf import settings

from ..._primitives import (
    _ANSI_ESCAPE_RE,
    _DOT_SEGMENT_RE,
    _KEY_DERIVATION_NAMESPACE,
    _LOG_UNSAFE_RE,
    _ip,
    _is_port,
    _proxy_network,
    _secret_bytes,
    forwarded_client_ip,
    header_client_ip,
    keyed_hash,
    path_is_exempt,
    proxy_is_proved,
    proxy_network_is_too_broad,
    sanitize_for_log,
    validate_client_ip_header,
    validate_proxy_secret,
)
from ...audit_integrity import MINIMUM_SEAL_KEY_BYTES, AuditSealer
from ...exceptions import SessionConfigurationError

# Defined in the framework-neutral module and kept importable from here.
__all__ = [
    "_ANSI_ESCAPE_RE",
    "_DOT_SEGMENT_RE",
    "_KEY_DERIVATION_NAMESPACE",
    "_LOG_UNSAFE_RE",
    "_ip",
    "_is_port",
    "_proxy_network",
    "_secret_bytes",
    "get_client_fingerprint",
    "get_client_ip",
    "hash_ip",
    "hash_value",
    "is_authenticated",
    "path_is_exempt",
    "sanitize_for_log",
    "subject_identifier",
]


def hash_value(value: str, length: int = 0) -> str:
    """SHA-256 hash of a string. Optionally truncate to ``length`` chars.

    Note: this is an *unkeyed* digest. Do not use it to pseudonymize
    low-entropy values (such as IP addresses), which are trivially
    recoverable from an unsalted hash — use :func:`hash_ip` instead.
    """
    h = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return h[:length] if length else h


def _audit_pepper() -> bytes:
    """
    Return the secret key used to make audit pseudonymization non-reversible.

    Prefers ``SESSION_ARMOR_AUDIT_PEPPER`` and falls back to Django's
    ``SECRET_KEY`` (always present in a configured project). A dedicated
    pepper lets operators rotate it — or share it across services for
    cross-log correlation — independently of ``SECRET_KEY``.
    """
    pepper = getattr(settings, "SESSION_ARMOR_AUDIT_PEPPER", "") or getattr(
        settings, "SECRET_KEY", ""
    )
    return _secret_bytes(pepper, "SESSION_ARMOR_AUDIT_PEPPER (or SECRET_KEY)")


@functools.lru_cache(maxsize=4)
def _sealer_for(key: bytes) -> AuditSealer:
    # One sealer, and so one chain of event numbers, for each key in a process.
    return AuditSealer(key)


def _audit_sealer() -> AuditSealer | None:
    """Return the process's audit sealer, or ``None`` when sealing is off."""

    configured = getattr(settings, "SESSION_ARMOR_AUDIT_SIGNING_KEY", None)
    if configured is None or configured == "" or configured == b"":
        return None
    if isinstance(configured, str):
        configured = configured.encode("utf-8")
    elif isinstance(configured, bytearray):
        configured = bytes(configured)
    if not isinstance(configured, bytes):
        raise SessionConfigurationError(
            "SESSION_ARMOR_AUDIT_SIGNING_KEY must be bytes or a string."
        )
    if len(configured) < MINIMUM_SEAL_KEY_BYTES:
        raise SessionConfigurationError(
            f"SESSION_ARMOR_AUDIT_SIGNING_KEY must contain at least {MINIMUM_SEAL_KEY_BYTES} bytes."
        )
    return _sealer_for(configured)


def hash_ip(ip: str, length: int = 16) -> str:
    """
    Keyed (HMAC-SHA256) pseudonymous hash of an IP address.

    An IP address has very low entropy (the entire IPv4 space is ~4.3
    billion values), so an *unsalted* SHA-256 is reversible in seconds with
    a precomputed table. Keying the digest with a secret pepper makes the
    mapping non-reversible without the key, while staying deterministic so
    the same IP yields a stable token for correlation across log lines.

    Truncated to ``length`` hex chars (default 16); pass ``length=0`` for
    the full digest. Values starting with ``session-armor:`` are hashed
    under a separate derived key: that namespace is reserved for key
    derivation.
    """
    if not isinstance(ip, str):
        raise TypeError("ip must be a string.")
    if isinstance(length, bool) or not isinstance(length, int) or not 0 <= length <= 64:
        raise ValueError("length must be an integer between 0 and 64.")
    # The pepper and the state key both default to SECRET_KEY; keyed_hash()
    # keeps the key-derivation namespace under a separate key.
    return keyed_hash(_audit_pepper(), ip, length)


def _proxy_networks(
    values: Iterable[str],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    if isinstance(values, str):
        raise SessionConfigurationError("SESSION_ARMOR_TRUSTED_PROXY_CIDRS must be an iterable.")
    try:
        networks = tuple(_proxy_network(value) for value in values)
    except (TypeError, ValueError) as error:
        raise SessionConfigurationError(
            "SESSION_ARMOR_TRUSTED_PROXY_CIDRS contains an invalid network."
        ) from error
    if any(network.prefixlen == 0 for network in networks):
        raise SessionConfigurationError("A catch-all trusted proxy CIDR is not permitted.")
    if any(proxy_network_is_too_broad(network) for network in networks):
        raise SessionConfigurationError(
            "A trusted proxy CIDR broader than /8 (IPv4) or /16 (IPv6) is not permitted."
        )
    return networks


def _proxy_depth() -> int:
    depth = getattr(settings, "SESSION_ARMOR_TRUSTED_PROXY_DEPTH", 0)
    if isinstance(depth, bool) or not isinstance(depth, int) or not 0 <= depth <= 16:
        raise SessionConfigurationError(
            "SESSION_ARMOR_TRUSTED_PROXY_DEPTH must be an integer between 0 and 16."
        )
    return depth


def _client_ip_header() -> str | None:
    try:
        return validate_client_ip_header(getattr(settings, "SESSION_ARMOR_CLIENT_IP_HEADER", None))
    except ValueError as error:
        raise SessionConfigurationError(f"SESSION_ARMOR_CLIENT_IP_HEADER {error}") from None


def _proxy_secret() -> tuple[str | None, tuple[bytes, ...]]:
    header = getattr(settings, "SESSION_ARMOR_PROXY_SECRET_HEADER", None)
    secrets = getattr(settings, "SESSION_ARMOR_PROXY_SECRETS", ())
    if header is None and secrets in ((), [], None, ""):
        return None, ()
    try:
        return validate_proxy_secret(header, secrets, _client_ip_header())
    except ValueError as error:
        raise SessionConfigurationError(
            f"SESSION_ARMOR_PROXY_SECRET_HEADER and SESSION_ARMOR_PROXY_SECRETS: {error}"
        ) from None


def get_client_ip(request) -> str:
    """
    Return the originating client IP, or ``""`` when it cannot be trusted.

    ``SESSION_ARMOR_TRUSTED_PROXY_DEPTH`` (default ``0``) is the number of
    reverse proxies in front of the app. With ``0``, ``X-Forwarded-For`` is
    ignored and ``REMOTE_ADDR`` is returned.

    With a depth of ``N``, the socket peer (``REMOTE_ADDR``) and the ``N - 1``
    rightmost ``X-Forwarded-For`` entries are the trusted hops, and every one
    must fall inside ``SESSION_ARMOR_TRUSTED_PROXY_CIDRS`` (required, or
    :class:`SessionConfigurationError` is raised). The client is the entry
    immediately to their left; entries further left are never read. A request
    without the header is treated as a direct connection and gets
    ``REMOTE_ADDR``. A malformed client entry or hop, too short a chain or an
    untrusted hop returns ``""``, which the session middleware treats as a
    violation. So does a Unix-socket peer, which has no address: override
    ``get_fingerprint_factors()`` or disable IP binding behind one.

    Forwarded entries may carry a port (``a.b.c.d:port`` or ``[v6]:port``).
    IPv4-mapped IPv6 addresses are returned, and matched, in IPv4 form.

    ``SESSION_ARMOR_CLIENT_IP_HEADER`` names a header in which a CDN or proxy
    writes the one client address (``CF-Connecting-IP``, ``True-Client-IP``,
    ``X-Real-IP``) and replaces the chain: the depth must then be ``0``. The
    header is read only when ``REMOTE_ADDR`` is inside
    ``SESSION_ARMOR_TRUSTED_PROXY_CIDRS`` and must hold exactly one address,
    or the result is ``""``. From any other peer a request with the header
    gets ``""`` and one without it gets ``REMOTE_ADDR``.

    Examples with ``CIDRS = ("10.0.0.0/8",)`` and ``REMOTE_ADDR = "10.0.0.5"``.
    The default ``DEPTH = 0`` ignores the header::

        X-Forwarded-For: 203.0.113.7                 -> "10.0.0.5"

    ``DEPTH = 1`` trusts only the socket peer::

        X-Forwarded-For: 198.51.100.66, 203.0.113.7  -> "203.0.113.7"
        X-Forwarded-For: 203.0.113.7                 -> "203.0.113.7"
        X-Forwarded-For: unknown, 203.0.113.7:51234  -> "203.0.113.7"
        X-Forwarded-For: not-an-ip                   -> ""

    With ``SESSION_ARMOR_PROXY_SECRET_HEADER`` and ``SESSION_ARMOR_PROXY_SECRETS``,
    a request from the trusted networks must also carry one of the secrets in
    that header, or it has no client address.

    ``DEPTH = 2`` also needs the rightmost entry to be a trusted proxy::

        X-Forwarded-For: 198.51.100.66, 203.0.113.7, 10.0.0.7  -> "203.0.113.7"
        X-Forwarded-For: 203.0.113.7, 198.51.100.66             -> ""
    """
    depth = _proxy_depth()
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    remote = _ip(request.META.get("REMOTE_ADDR", ""))
    header = _client_ip_header()
    secret_header, secrets = _proxy_secret()
    if secret_header is not None:
        if not depth and header is None:
            raise SessionConfigurationError(
                "SESSION_ARMOR_PROXY_SECRET_HEADER is used with "
                "SESSION_ARMOR_TRUSTED_PROXY_DEPTH or SESSION_ARMOR_CLIENT_IP_HEADER."
            )
        # A request from the proxy's networks must show that it came through
        # your configuration of the proxy, whichever way the address is read.
        if not proxy_is_proved(
            remote,
            request.META.get("HTTP_" + secret_header.upper().replace("-", "_"), ""),
            _proxy_networks(getattr(settings, "SESSION_ARMOR_TRUSTED_PROXY_CIDRS", ())),
            secrets,
        ):
            return ""
    if header is not None:
        if depth:
            raise SessionConfigurationError(
                "SESSION_ARMOR_CLIENT_IP_HEADER and SESSION_ARMOR_TRUSTED_PROXY_DEPTH are two "
                "ways to find the client address: set one of them."
            )
        networks = _proxy_networks(getattr(settings, "SESSION_ARMOR_TRUSTED_PROXY_CIDRS", ()))
        if not networks:
            raise SessionConfigurationError(
                "Trusted proxy CIDRs are required when SESSION_ARMOR_CLIENT_IP_HEADER is set."
            )
        # A header sent twice reaches Django as a list, which is refused.
        value = request.META.get("HTTP_" + header.upper().replace("-", "_"), "")
        return header_client_ip(remote, value, networks)

    # Secure default: with no trusted proxy topology configured, forwarded
    # headers are ignored completely.
    if depth == 0 or not forwarded:
        return "" if remote is None else str(remote)

    networks = _proxy_networks(getattr(settings, "SESSION_ARMOR_TRUSTED_PROXY_CIDRS", ()))
    if not networks:
        raise SessionConfigurationError(
            "Trusted proxy CIDRs are required when SESSION_ARMOR_TRUSTED_PROXY_DEPTH is non-zero."
        )
    # Only the client entry and the trusted hops are read. Entries to their left
    # are client-controlled and never used, so they cannot invalidate the chain.
    return forwarded_client_ip(remote, forwarded, depth, networks)


def get_client_fingerprint(request, parts: list[str] | None = None) -> str:
    """
    Build a privacy-preserving fingerprint from client connection properties.

    By default hashes IP + User-Agent. Pass *parts* to override.
    """
    if parts is None:
        parts = [
            get_client_ip(request),
            request.META.get("HTTP_USER_AGENT", ""),
        ]
    raw = "|".join(parts)
    return hash_value(raw)


def is_authenticated(request) -> bool:
    """Check whether the request has an authenticated user.

    Only ``is_authenticated`` decides. The user object's own truth value is
    never consulted: a user class that defines ``__len__`` or ``__bool__`` (a
    claims mapping, for example) can be falsy while authenticated, and would
    otherwise pass every SessionArmor middleware unchecked.
    """
    user = getattr(request, "user", None)
    return user is not None and bool(getattr(user, "is_authenticated", False))


def subject_identifier(user) -> str:
    """Return the stable identifier SessionArmor uses for ``user``, or ``""``.

    The first of ``sub``, ``pk`` and ``id`` that is neither ``None`` nor empty,
    as a string. Session state, assurance evidence, the gate cache scope and
    audit events all name the subject through this one function, so they agree.
    """
    for name in ("sub", "pk", "id"):
        value = getattr(user, name, None)
        if value is None:
            continue
        text = str(value)
        if text:
            return text
    return ""
