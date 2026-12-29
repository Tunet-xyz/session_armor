"""Framework-neutral primitives shared by the session engine and its adapters.

Private: the public surface is the package's documented API. Nothing here
reads configuration or a request; every input is an argument.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import inspect
import ipaddress
import math
import re
from collections.abc import Sequence

from .exceptions import SessionConfigurationError

# Characters that can corrupt structured log parsing (newlines, ANSI escapes,
# null bytes, control characters).
_LOG_UNSAFE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\r\n]")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
# A "." or ".." path segment: never exempt (see path_is_exempt).
_DOT_SEGMENT_RE = re.compile(r"(?:^|/)\.\.?(?:/|$)")
# Every purpose the session middleware derives a MAC subkey for starts with this.
_KEY_DERIVATION_NAMESPACE = "session-armor:"


def _secret_bytes(value: object, name: str) -> bytes:
    """Encode a configured secret. Only text and bytes are keys: ``bytes()``
    would turn an integer into a public all-zero key."""
    if isinstance(value, str):
        encoded = value.encode("utf-8")
    elif isinstance(value, bytes | bytearray):
        encoded = bytes(value)
    else:
        raise SessionConfigurationError(f"{name} must be bytes or a string.")
    if len(encoded) < 16:
        raise SessionConfigurationError(f"{name} must contain at least 16 bytes.")
    return encoded


def require_plain(name: str, hook: object) -> None:
    """Refuse a hook that is async where nobody awaits it: what it was to do
    would never be done."""

    if any(
        inspect.iscoroutinefunction(function)
        for function in (hook, getattr(hook, "__call__", None))  # noqa: B004
    ):
        raise SessionConfigurationError(
            f"{name} must be an ordinary function, not an async one: nothing awaits it."
        )


def _proxy_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    network = ipaddress.ip_network(value, strict=False)
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
        mapped = network.network_address.ipv4_mapped
        if mapped is not None:
            # Compare IPv4-mapped ranges in IPv4 form, like addresses (see _ip).
            return ipaddress.ip_network(f"{mapped}/{network.prefixlen - 96}")
    return network


def _ip(
    value: object, *, allow_port: bool = False
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if allow_port:
        # Some proxies append the port: "a.b.c.d:port" or "[v6]:port".
        if text.startswith("["):
            text, bracket, port = text[1:].partition("]")
            if not bracket or (port and not (port[0] == ":" and _is_port(port[1:]))):
                return None
        elif text.count(":") == 1:
            text, _, port = text.partition(":")
            if not _is_port(port):
                return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    # A dual-stack socket reports IPv4 peers as "::ffff:a.b.c.d". Use the IPv4
    # form so IPv4 CIDRs match it and the result does not depend on how the
    # running Python version prints mapped addresses.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _is_port(value: str) -> bool:
    return value.isascii() and value.isdigit()


def sanitize_for_log(value: str, max_length: int = 200) -> str:
    """
    Sanitize a user-controlled string for safe inclusion in log entries.

    Strips control characters, ANSI escape sequences, null bytes, and
    truncates to ``max_length`` to prevent log injection / log flooding.
    """
    if not isinstance(value, str):
        raise TypeError("log values must be strings.")
    if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length < 0:
        raise ValueError("max_length must be a non-negative integer.")
    clean = _ANSI_ESCAPE_RE.sub("", value)
    clean = _LOG_UNSAFE_RE.sub("", clean)
    return clean[:max_length]


def path_is_exempt(path: str, prefixes: tuple[str, ...]) -> bool:
    """
    Return ``True`` if *path* falls under any exempt *prefix*.

    Matching respects path-segment boundaries: a prefix matches the exact
    path or a path immediately followed by ``/``. So ``/health`` exempts
    ``/health`` and ``/health/live`` but **not** ``/health-internal``.

    Plain ``str.startswith`` would let ``/health`` accidentally exempt
    sibling paths like ``/health-internal`` that merely share a string
    prefix — a classic way to widen an exemption further than intended.
    For the same reason ``/`` exempts only the root path, not every path.

    A path with a ``.`` or ``..`` segment is never exempt. Django routes such a
    path literally, but anything that later normalizes it (a view that maps
    the path to a file or an upstream URL) would leave the exempt prefix, so
    ``/static/../admin/`` must not inherit ``/static``'s exemption.
    """
    if not isinstance(path, str) or not path.startswith("/"):
        return False
    exemptible = _DOT_SEGMENT_RE.search(path) is None
    if not isinstance(prefixes, tuple):
        raise SessionConfigurationError("exempt_paths must be a tuple.")
    for prefix in prefixes:
        if (
            not isinstance(prefix, str)
            or not prefix.startswith("/")
            or "?" in prefix
            or "#" in prefix
        ):
            raise SessionConfigurationError(
                "Every exempt path must be an absolute URL path without a query or fragment."
            )
        if not exemptible:
            # Keep validating the remaining prefixes, but exempt nothing.
            continue
        if path == prefix:
            return True
        if prefix == "/":
            continue
        boundary = prefix if prefix.endswith("/") else prefix + "/"
        if path.startswith(boundary):
            return True
    return False


def _frame(values: Sequence[str]) -> bytes:
    if isinstance(values, str) or not isinstance(values, Sequence):
        raise TypeError("security inputs must be a sequence of strings.")
    if len(values) > 128:
        raise ValueError("security inputs exceed the maximum item count.")
    framed = bytearray(len(values).to_bytes(4, "big"))
    for value in values:
        if not isinstance(value, str):
            raise TypeError("security inputs must contain only strings.")
        encoded = value.encode("utf-8")
        if len(encoded) > 16_384:
            raise ValueError("a security input exceeds the maximum encoded length.")
        framed.extend(len(encoded).to_bytes(4, "big"))
        framed.extend(encoded)
    return bytes(framed)


@functools.lru_cache(maxsize=64)
def _subkey(key: bytes, purpose: str) -> bytes:
    # Keyed on the key bytes, so a rotated or overridden key derives afresh.
    return hmac.digest(key, purpose.encode("ascii"), hashlib.sha256)


def _stored_timestamp(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    result = float(value)
    if not math.isfinite(result) or result < 0:
        return None
    return result


def keyed_hash(pepper: bytes, value: str, length: int) -> str:
    """HMAC-SHA256 of ``value`` under ``pepper``, truncated to ``length`` hex characters.

    Values starting with ``session-armor:`` are hashed under a separate derived
    key: the session engine derives its MAC subkeys as HMAC(key, purpose) with
    purposes in that namespace, and the pepper and the state key may be the
    same secret, so no digest returned here can be one of those subkeys.
    """

    if value.startswith(_KEY_DERIVATION_NAMESPACE):
        pepper = hmac.digest(pepper, b"session-armor:audit:v1", hashlib.sha256)
    digest = hmac.new(pepper, value.encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:length] if length else digest


def forwarded_client_ip(
    remote: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    forwarded: str,
    depth: int,
    networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> str:
    """Return the client address behind ``depth`` trusted proxies, or ``""``.

    The socket peer and the ``depth - 1`` rightmost ``X-Forwarded-For`` entries
    are the trusted hops and must all fall inside ``networks``. The client is
    the entry immediately to their left; entries further left are
    client-controlled and never read.
    """

    entries = forwarded.split(",")
    if remote is None or len(entries) < depth:
        return ""
    chain = [_ip(part, allow_port=True) for part in entries[-depth:]]
    if any(part is None for part in chain):
        return ""
    addresses = [part for part in chain if part is not None] + [remote]

    trusted_hops = addresses[-depth:]
    if any(not any(address in network for network in networks) for address in trusted_hops):
        return ""

    return str(addresses[-depth - 1])


_HEADER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}", re.ASCII)
# Chains of addresses, read by counting trusted hops and never as one address.
_CHAIN_HEADERS = frozenset({"x-forwarded-for", "forwarded"})
# Standard request headers, which the client writes and a proxy passes on. The
# list cannot be complete: it stops a mistake, not a decision to trust a header.
_CLIENT_HEADERS = frozenset(
    {
        "accept",
        "accept-charset",
        "accept-encoding",
        "accept-language",
        "authorization",
        "cache-control",
        "connection",
        "content-encoding",
        "content-length",
        "content-type",
        "cookie",
        "date",
        "expect",
        "from",
        "host",
        "if-match",
        "if-modified-since",
        "if-none-match",
        "if-range",
        "if-unmodified-since",
        "max-forwards",
        "origin",
        "pragma",
        "proxy-authorization",
        "range",
        "referer",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "user-agent",
        "via",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-proto",
        "x-requested-with",
    }
)
# Broader than any proxy tier: a list of such networks is a catch-all in parts.
_MIN_PROXY_PREFIX = {4: 8, 6: 16}


def proxy_network_is_too_broad(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """True for a trusted network wider than /8 (IPv4) or /16 (IPv6)."""

    return 0 < network.prefixlen < _MIN_PROXY_PREFIX[network.version]


def validate_client_ip_header(name: object) -> str | None:
    """Return the configured client-address header name, or None when there is none."""

    if name is None:
        return None
    if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
        raise ValueError("must be an HTTP header name of letters, digits and hyphens, or None.")
    if name.lower() in _CHAIN_HEADERS:
        raise ValueError(
            "cannot be X-Forwarded-For or Forwarded, which hold a chain: set the trusted "
            "proxy depth for those."
        )
    if name.lower() in _CLIENT_HEADERS:
        raise ValueError(
            "cannot be a standard request header, which the client writes: name the "
            "header your CDN documents for the client address."
        )
    return name


# Visible ASCII without the comma: a header sent twice arrives joined by one.
_PROXY_SECRET = re.compile(r"[!-+\--~]{32,512}", re.ASCII)
_MAX_PROXY_SECRETS = 8


#: What a ``Clear-Site-Data`` response header may name.
CLEAR_SITE_DATA_DIRECTIVES = (
    "cache",
    "clientHints",
    "cookies",
    "executionContexts",
    "prefetchCache",
    "prerenderCache",
    "storage",
    "*",
)


def clear_site_data_value(directives: object, name: str = "clear_site_data") -> str | None:
    """Return the ``Clear-Site-Data`` header value for ``directives``, or None for none.

    ``directives`` is a sequence of directive names such as ``("cache",
    "storage")``. A string is refused: ``"cache"`` would otherwise be read
    as five directives, and a pre-quoted header value as one.
    """

    if directives is None:
        return None
    if isinstance(directives, (str, bytes)) or not isinstance(directives, (tuple, list)):
        raise ValueError(f"{name} must be a list or tuple of directive names.")
    if not directives:
        return None
    for directive in directives:
        if not isinstance(directive, str) or directive not in CLEAR_SITE_DATA_DIRECTIVES:
            known = ", ".join(CLEAR_SITE_DATA_DIRECTIVES)
            raise ValueError(f"{name} may only name: {known}.")
    if len(set(directives)) != len(directives):
        raise ValueError(f"{name} names a directive twice.")
    if "*" in directives and len(directives) > 1:
        raise ValueError(f'{name} names "*" together with what it already includes.')
    return ", ".join(f'"{directive}"' for directive in directives)


_CREDENTIAL_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")


def credential_name(value: object) -> str:
    """A short name for the credential that changed, as audit events carry it."""

    if not isinstance(value, str) or not _CREDENTIAL_NAME.fullmatch(value):
        raise ValueError(
            "credential must be a short lower-case name, such as 'password' or 'mfa_removed'."
        )
    return value


#: The most sessions one ``session.ended`` event names.
_MAX_NAMED = 100


def short_identifier(session_identifier: str | None) -> str | None:
    """How audit events name a session: enough of its identifier to match
    evidence and records, without being the whole value."""

    return session_identifier[:16] if session_identifier else None


def established_entry(
    subject: str,
    session_identifier: str,
    ip_hash: str | None,
    *,
    methods: Sequence[str] = (),
    issuer: str | None = None,
    first_use: bool = False,
) -> dict[str, object]:
    """The ``session.established`` audit event, the same from the engine and from Django.

    ``methods`` are how the user signed in, as the application says.
    ``issuer`` is the identity provider the sign-in came from. ``first_use``
    says that no sign-in established the session: the first request that
    presented it did.
    """

    entry: dict[str, object] = {
        "event": "session.established",
        "uid": sanitize_for_log(subject, max_length=500) or None,
        "sid": short_identifier(session_identifier),
        "ip_hash": ip_hash,
    }
    if methods:
        entry["methods"] = list(methods)
    if issuer:
        entry["issuer"] = sanitize_for_log(issuer, max_length=500)
    if first_use:
        entry["first_use"] = True
    return entry


def refused_entry(subject: str, reason: str, ip_hash: str | None) -> dict[str, object]:
    """The ``session.refused`` audit event: a sign-in that got no session."""

    return {
        "event": "session.refused",
        "reason": reason,
        "uid": sanitize_for_log(subject, max_length=500) or None,
        "ip_hash": ip_hash,
    }


def ended_entry(
    subject: str,
    identifiers: list[str] | tuple[str, ...],
    reason: str,
    count: int,
    credential: str | None = None,
    impersonations: int = 0,
    actor: str | None = None,
    signal: str | None = None,
    ip_hash: str | None = None,
) -> dict[str, object]:
    """The ``session.ended`` audit event, the same from the engine and from Django.

    ``identifiers`` are those of the sessions that ended, as far as they are
    known. ``impersonations`` is how many impersonated sessions of the subject
    were ended as well; they are not in ``count``. ``actor`` is who asked,
    when that was someone using the subject's account in an impersonated
    session. ``signal`` identifies the signal of an identity provider that
    ended them. ``ip_hash`` is for a session that ended in its own browser.
    """

    entry: dict[str, object] = {
        "event": "session.ended",
        "reason": reason,
        "uid": sanitize_for_log(subject, max_length=500) or None,
        "sid": short_identifier(identifiers[0]) if len(identifiers) == 1 else None,
        "count": count,
    }
    if len(identifiers) > 1:
        entry["sids"] = [name[:16] for name in identifiers[:_MAX_NAMED]]
    if ip_hash:
        entry["ip_hash"] = ip_hash
    if credential is not None:
        entry["credential"] = credential
    if impersonations:
        entry["impersonations"] = impersonations
    if actor:
        entry["actor"] = sanitize_for_log(actor, max_length=500)
    if signal:
        entry["signal"] = sanitize_for_log(signal, max_length=200)
    return entry


def closed_entry(
    subject: str | None,
    session_identifier: str | None,
    reason: str,
    connection: str,
    ip_hash: str | None,
    actor: str | None = None,
) -> dict[str, object]:
    """The ``session.connection_closed`` audit event, the same from every adapter.

    A connection that outlasted the request it was opened with was closed
    because its session is over. ``reason`` is why, as the next request of the
    session is told, and ``connection`` is what it was: ``websocket`` or
    ``stream``. ``actor`` is who used the session in the user's place.
    """

    entry: dict[str, object] = {
        "event": "session.connection_closed",
        "reason": reason,
        "connection": connection,
        "uid": None if subject is None else sanitize_for_log(subject, max_length=500) or None,
        "sid": short_identifier(session_identifier),
        "ip_hash": ip_hash,
    }
    if actor:
        entry["actor"] = sanitize_for_log(actor, max_length=500)
    return entry


def connection_refused_entry(
    subject: str | None,
    session_identifier: str | None,
    reason: str,
    connection: str,
    ip_hash: str | None,
    *,
    factors: object = None,
    origin: str | None = None,
    actor: object = None,
) -> dict[str, object]:
    """The ``session.connection_refused`` audit event.

    Somebody tried to open a connection as a user who is signed in, and did
    not get it. ``reason`` is why their session cannot be used, or
    ``foreign_origin`` when a page of another site tried, from ``origin``.
    ``factors`` are the names of the binding factors that changed. The other
    values are those of :func:`closed_entry`. The session is as it was.
    """

    entry: dict[str, object] = {
        "event": "session.connection_refused",
        "reason": reason,
        "connection": connection,
        "uid": None if subject is None else sanitize_for_log(subject, max_length=500) or None,
        "ip_hash": ip_hash,
    }
    if session_identifier is not None:
        entry["sid"] = short_identifier(session_identifier)
    if isinstance(factors, tuple) and factors:
        entry["factors"] = [sanitize_for_log(name, max_length=64) for name in factors]
    if origin is not None:
        entry["origin"] = sanitize_for_log(origin, max_length=200)
    if isinstance(actor, str) and actor:
        entry["actor"] = sanitize_for_log(actor, max_length=500)
    return entry


def provider_signal_entry(
    signal_type: str, issuer: str, signal: str | None, issued_at: float, count: int
) -> dict[str, object]:
    """The audit event of an identity provider's signal that was acted on, also
    when it ended nothing. It names no one: ``session.ended`` does, for each
    user, with the same ``signal``."""

    return {
        "event": "session.provider_signal",
        "type": sanitize_for_log(signal_type, max_length=64),
        "issuer": sanitize_for_log(issuer, max_length=500),
        "signal": None if signal is None else sanitize_for_log(signal, max_length=200),
        "issued_at": int(issued_at),
        "count": count,
    }


def impersonation_entry(
    event: str,
    subject: str,
    session_identifier: str | None,
    actor: str,
    reason: str,
    expires_at: float,
    ip_hash: str | None,
    actor_session: str | None = None,
) -> dict[str, object]:
    """An impersonation audit event, the same from the engine and from Django.

    ``actor_session`` is the actor's own session: the one that became the
    impersonated session when it started, and the one it became when it ended.
    """

    entry: dict[str, object] = {
        "event": event,
        "uid": sanitize_for_log(subject, max_length=500) or None,
        "actor": sanitize_for_log(actor, max_length=500) or None,
        "sid": short_identifier(session_identifier),
        "why": sanitize_for_log(reason, max_length=200),
        "expires_at": int(expires_at),
        "ip_hash": ip_hash,
    }
    if actor_session:
        entry["actor_sid"] = short_identifier(actor_session)
    return entry


def validate_proxy_secret(
    header: object, secrets: object, client_ip_header: str | None
) -> tuple[str | None, tuple[bytes, ...]]:
    """Return the proxy-secret header name and the digests of its accepted values.

    ``(None, ())`` when neither is configured. Several secrets are accepted so
    that one can be replaced without a gap.
    """

    if secrets is None or secrets == "":
        # What an unset environment variable usually becomes.
        secrets = ()
    if isinstance(secrets, str | bytes) or not isinstance(secrets, Sequence):
        raise ValueError("secrets must be a sequence of strings.")
    if header is None:
        if secrets:
            raise ValueError("secrets are set, but the header that carries one is not.")
        return None, ()
    if not isinstance(header, str) or not _HEADER_NAME.fullmatch(header):
        raise ValueError("header must be an HTTP header name of letters, digits and hyphens.")
    lowered = header.lower()
    if lowered in _CHAIN_HEADERS or lowered in _CLIENT_HEADERS:
        raise ValueError(
            "header cannot be a standard request header: name one that only your proxy sets."
        )
    if client_ip_header is not None and lowered == client_ip_header.lower():
        raise ValueError("header cannot be the header that carries the client address.")
    if not secrets:
        raise ValueError("header is set, but no secret is.")
    if len(secrets) > _MAX_PROXY_SECRETS:
        raise ValueError(f"secrets holds more than {_MAX_PROXY_SECRETS} values.")
    if not all(isinstance(secret, str) and _PROXY_SECRET.fullmatch(secret) for secret in secrets):
        raise ValueError(
            "secrets must each be 32 to 512 visible ASCII characters, without a comma."
        )
    if len(set(secrets)) != len(secrets):
        raise ValueError("secrets repeats a value.")
    return header, tuple(hashlib.sha256(secret.encode("ascii")).digest() for secret in secrets)


def proxy_is_proved(
    remote: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    value: object,
    networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
    digests: Sequence[bytes],
) -> bool:
    """False when a peer inside ``networks`` did not send one of the proxy secrets.

    A proxy's addresses can be shared with others who use the same provider,
    so the address shows which provider connected and the secret shows that
    the request came through your own configuration of it. A peer outside the
    networks is not a proxy and is not asked for the secret.
    """

    if remote is None or not any(remote in network for network in networks):
        return True
    if not isinstance(value, str):
        return False
    offered = hashlib.sha256(value.encode("utf-8", "surrogatepass")).digest()
    matched = False
    # Every accepted value is compared, so the time does not say which matched.
    for digest in digests:
        matched |= hmac.compare_digest(offered, digest)
    return matched


def header_client_ip(
    remote: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    value: object,
    networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> str:
    """Return the client address a trusted proxy wrote in a one-address header, or ``""``.

    The header is read only when the socket peer is inside ``networks``, and
    must then hold exactly one address: a missing header, a list, a port or
    anything else is ``""``, because binding every user to the proxy's own
    address would tell no two of them apart. From any other peer the header is
    the caller's claim: with it the result is ``""``, and without it the peer
    is the client, as for any direct connection.
    """

    if remote is None:
        return ""
    if not any(remote in network for network in networks):
        return "" if value else str(remote)
    if not isinstance(value, str):
        return ""
    text = value.strip(" \t")
    # One plain address: no zone ("fe80::1%eth0"), and no other white space.
    if "%" in text or text != text.strip():
        return ""
    address = _ip(text)
    return "" if address is None else str(address)


def validate_binding_prefixes(ipv4: object, ipv6: object) -> None:
    """Check the address-binding prefix lengths. Raises ``ValueError``.

    The floors keep "bound to the client address" meaningful: a shorter prefix
    would bind a session to a whole provider rather than to a network.
    """

    for value, name, low, high in ((ipv4, "IPv4", 24, 32), (ipv6, "IPv6", 48, 128)):
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f"The {name} binding prefix must be an integer from {low} to {high}.")


def binding_address(address: str, ipv4_prefix: int, ipv6_prefix: int) -> str:
    """Return what a session binds to for ``address``.

    With full-length prefixes (the default) that is the address itself. With a
    shorter prefix it is the address's network, such as ``2001:db8:1:2::/64``,
    so a client that moves inside its network keeps its session. A value that
    is not an address is returned unchanged.
    """

    parsed = _ip(address)
    if parsed is None:
        return address
    prefix = ipv4_prefix if parsed.version == 4 else ipv6_prefix
    if prefix == parsed.max_prefixlen:
        return address
    return str(ipaddress.ip_network((parsed, prefix), strict=False))
