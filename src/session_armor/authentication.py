"""Which authentication methods a session has proven, and when.

A session starts with the methods the user signed in with (a password, a
passkey) and gains more when the application verifies another one later (a
one-time code before a payment). SessionArmor does not verify any method: the
application does, and then records it. What SessionArmor adds is that the
record is bound to the session and the user, cannot be altered or moved to
another session, and reaches authorization code as evidence with a time on
every method.

Method names are yours. The values of RFC 8176 (``pwd``, ``otp``, ``hwk``,
``swk``, ``sms``, ``fpt``, ``mfa``) are a good vocabulary to start from.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

from ._primitives import _stored_timestamp

__all__ = [
    "MAX_AUTHENTICATION_METHODS",
    "AuthenticationEvents",
    "method_names",
]

#: The most methods one session records.
MAX_AUTHENTICATION_METHODS = 16

#: ``(method, when)`` pairs, sorted by method, one for each method.
AuthenticationEvents = tuple[tuple[str, float], ...]

EVENTS_KEY = "_sa_auth"
MAC_KEY = "_sa_auth_mac"
MAC_PURPOSE = "session-armor:authentication:v1"

_NAME = re.compile(r"[a-z0-9][a-z0-9_.:+-]{0,63}")


def method_names(methods: object, *, allow_empty: bool = True) -> tuple[str, ...]:
    """Validate method names and return them sorted, each once.

    A name is 1 to 64 characters: lower-case letters, digits and ``_ . : + -``,
    starting with a letter or digit.
    """

    if isinstance(methods, str | bytes | Mapping) or not isinstance(methods, Iterable):
        raise TypeError("authentication methods must be a collection of names.")
    names = list(methods)
    if not all(isinstance(name, str) and _NAME.fullmatch(name) for name in names):
        raise ValueError(
            "an authentication method is 1 to 64 characters: lower-case letters, digits "
            "and _ . : + -, starting with a letter or digit."
        )
    unique = tuple(sorted(set(names)))
    if len(unique) > MAX_AUTHENTICATION_METHODS:
        raise ValueError(
            f"a session records at most {MAX_AUTHENTICATION_METHODS} authentication methods."
        )
    if not unique and not allow_empty:
        raise ValueError("name at least one authentication method.")
    return unique


def recorded(
    events: AuthenticationEvents, methods: Iterable[str], now: float
) -> AuthenticationEvents:
    """``events`` with each of ``methods`` proven at ``now``."""

    merged = dict(events)
    merged.update(dict.fromkeys(method_names(methods), float(now)))
    if len(merged) > MAX_AUTHENTICATION_METHODS:
        raise ValueError(
            f"a session records at most {MAX_AUTHENTICATION_METHODS} authentication methods."
        )
    return tuple(sorted(merged.items()))


def stored(session: Mapping[str, object]) -> tuple[AuthenticationEvents, str | None] | str:
    """The events a session mapping holds with their MAC, or a violation.

    Nothing recorded is ``((), None)``. The events are not yet verified: the
    caller checks the MAC before using them.
    """

    raw, mac = session.get(EVENTS_KEY), session.get(MAC_KEY)
    if raw is None and mac is None:
        return (), None
    if raw is None or mac is None:
        return "partial_security_state"
    # A session serializer may turn tuples into lists.
    if (
        not isinstance(mac, str)
        or not isinstance(raw, list | tuple)
        or not 0 < len(raw) <= MAX_AUTHENTICATION_METHODS
    ):
        return "invalid_security_state"
    events: list[tuple[str, float]] = []
    for item in raw:
        if not isinstance(item, list | tuple) or len(item) != 2:
            return "invalid_security_state"
        name, when = item
        moment = _stored_timestamp(when)
        if not isinstance(name, str) or not _NAME.fullmatch(name) or moment is None:
            return "invalid_security_state"
        events.append((name, moment))
    if [name for name, _ in events] != sorted({name for name, _ in events}):
        return "invalid_security_state"
    return tuple(events), mac


def mac_values(nonce: str, subject: str, events: AuthenticationEvents) -> tuple[str, ...]:
    """What the authentication MAC covers: the session, the user and every event."""

    values = [nonce, subject]
    for name, when in events:
        values.extend((name, format(when, ".17g")))
    return tuple(values)


def timeline_violation(
    events: AuthenticationEvents, *, started: float, now: float, clock_skew: float
) -> str | None:
    """A method cannot be proven before its session began, or in the future."""

    for _name, when in events:
        if when > now + clock_skew:
            return "future_security_state"
        if when < started - clock_skew:
            return "invalid_security_state"
    return None


def as_evidence(
    events: AuthenticationEvents, *, established: float, now: float
) -> AuthenticationEvents:
    """The events as evidence reports them: never before the session, never
    after the verification that reports them."""

    return tuple((name, min(max(when, established), now)) for name, when in events)


def to_state(events: AuthenticationEvents) -> list[list[object]]:
    return [[name, when] for name, when in events]
