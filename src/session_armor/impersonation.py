"""Impersonation: one user acting in another's session, marked and limited in time.

Support staff sometimes need to see what a user sees. An impersonated session
is a session of the user that names, inside its signed state, the person who
is really using it (the actor), why, and when it ends. Evidence carries the
actor, so authorization can refuse what an impersonator must not do, and the
session carries no authentication record: the user proved nothing in it.

This module holds what the engine and the Django adapter share: the stored
form, its bounds and what its MAC covers. SessionArmor does not decide who may
impersonate whom; that is an authorization decision of the application.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from . import authentication as _authentication
from ._primitives import _stored_timestamp
from .authentication import AuthenticationEvents

__all__ = [
    "DEFAULT_LIFETIME",
    "MAX_REASON",
    "reason_text",
]

#: How long an impersonated session lasts unless the configuration says otherwise.
DEFAULT_LIFETIME = 900
#: The longest an impersonation may be configured to last: a day.
MAX_LIFETIME = 86_400
#: The longest reason a session records.
MAX_REASON = 200

STATE_KEY = "_sa_imp"
MAC_KEY = "_sa_imp_mac"
MAC_PURPOSE = "session-armor:impersonation:v1"
# An impersonated session's record is its actor's. A second record, the link,
# is kept under a subject derived with this purpose from the user it is of,
# so that ending that user's sessions can find and end the impersonation.
LINK_PURPOSE = "session-armor:impersonated:v1"
# The link's own identifier, derived from the identifier of the session's
# record: a registry may require identifiers to be unique across subjects.
LINK_IDENTIFIER_PURPOSE = "session-armor:impersonated-link:v1"
LINK_LABEL = "link of an impersonated session"
# On a Django request: the actor of the impersonated session it was made on,
# for the audit middleware, or a callable that works it out when asked.
REQUEST_ACTOR = "_session_armor_actor"
# What every link's subject begins with. No identity may use it, so a user's
# own subject can never be the subject another user's links are kept under.
LINK_SUBJECT_PREFIX = "session-armor:impersonated:"


def reserved_subject(subject: object) -> bool:
    """Whether a subject is one SessionArmor keeps for links, not a person's."""

    return isinstance(subject, str) and subject.startswith(LINK_SUBJECT_PREFIX)

EXPIRED = "impersonation_expired"

_MAX_SUBJECT = 512
_FIELDS = 6


@dataclass(frozen=True, slots=True)
class Grant:
    """What an impersonated session records.

    ``actor`` is the subject of the person using the session, ``expires_at``
    the moment it ends and ``reason`` what the actor gave for it. The other
    three are the actor's own session, kept so that it can be resumed as it
    was: impersonating neither extends it nor adds to what it proved.
    """

    actor: str
    expires_at: float
    reason: str
    actor_started_at: float
    actor_claims_mac: str
    actor_events: AuthenticationEvents = ()


def reason_text(value: object) -> str:
    """Validate the reason an actor gives, such as a ticket number."""

    if not isinstance(value, str):
        raise TypeError("reason must be text.")
    text = value.strip()
    if not text or len(text) > MAX_REASON or not text.isprintable():
        raise ValueError(
            f"reason must be 1 to {MAX_REASON} printable characters, such as a ticket number."
        )
    return text


def lifetime_seconds(value: object, limit: int) -> int:
    """The lifetime asked for one impersonation: it can only shorten ``limit``."""

    if value is None:
        return limit
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= limit:
        raise ValueError(f"lifetime must be a number of seconds from 1 to the configured {limit}.")
    return value


def to_state(grant: Grant) -> list[object]:
    return [
        grant.actor,
        grant.expires_at,
        grant.reason,
        grant.actor_started_at,
        grant.actor_claims_mac,
        _authentication.to_state(grant.actor_events),
    ]


def stored(session: Mapping[str, object]) -> Grant | None | str:
    """The grant a session mapping holds, ``None`` without one, or a violation.

    The grant is not yet verified: the caller checks the MAC before using it.
    """

    raw, mac = session.get(STATE_KEY), session.get(MAC_KEY)
    if raw is None and mac is None:
        return None
    if raw is None or mac is None:
        return "partial_security_state"
    # A session serializer may turn tuples into lists.
    if not isinstance(mac, str) or not isinstance(raw, list | tuple) or len(raw) != _FIELDS:
        return "invalid_security_state"
    actor, expires, reason, actor_started, claims_mac, events = raw
    expires_at, started_at = _stored_timestamp(expires), _stored_timestamp(actor_started)
    if (
        not isinstance(actor, str)
        or not 0 < len(actor) <= _MAX_SUBJECT
        or not isinstance(reason, str)
        or not 0 < len(reason) <= MAX_REASON
        or not isinstance(claims_mac, str)
        or len(claims_mac) > 128
        or expires_at is None
        or started_at is None
        or not isinstance(events, list | tuple)
    ):
        return "invalid_security_state"
    record: AuthenticationEvents = ()
    if events:
        found = _authentication.stored(
            {_authentication.EVENTS_KEY: events, _authentication.MAC_KEY: ""}
        )
        if isinstance(found, str):
            return "invalid_security_state"
        record = found[0]
    return Grant(actor, expires_at, reason, started_at, claims_mac, record)


def mac_values(nonce: str, subject: str, grant: Grant) -> tuple[str, ...]:
    """What the impersonation MAC covers: the session, the user and the whole grant."""

    values = [
        nonce,
        subject,
        grant.actor,
        format(grant.expires_at, ".17g"),
        grant.reason,
        format(grant.actor_started_at, ".17g"),
        grant.actor_claims_mac,
    ]
    for name, when in grant.actor_events:
        values.extend((name, format(when, ".17g")))
    return tuple(values)


def state_mac_values(session: Mapping[str, object]) -> tuple[str, ...]:
    """What an impersonated session adds to its state MAC.

    The state MAC then covers the grant's MAC, so a session cannot be turned
    into an ordinary one by removing the grant, nor into an impersonated one
    by adding it. A session without a grant adds nothing: its MAC is what it
    was before impersonation existed.
    """

    mac = session.get(MAC_KEY)
    if mac is None and session.get(STATE_KEY) is None:
        return ()
    return ("impersonation", str(mac))


def violation(grant: Grant, *, started: float, now: float, clock_skew: float) -> str | None:
    """A verified grant that no longer holds, or never could have."""

    if grant.expires_at < started or grant.actor_started_at > started + clock_skew:
        return "invalid_security_state"
    if now >= grant.expires_at:
        return "impersonation_expired"
    return None
