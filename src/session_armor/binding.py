"""How strictly a session is bound to its client, shared by the engine and the
Django middleware.

Two choices live here. ``user_agent_binding`` says what of the User-Agent a
session is bound to: the exact string, or a form without version numbers that
survives a browser update. ``binding_enforcement`` says what a binding change
does: end the session, or only report it.

The per-factor digests are for diagnosis: they let an audit event name the
factor that changed. They never decide whether a session is valid; the single
binding MAC over all factors does.
"""

from __future__ import annotations

import hmac
import re
from collections.abc import Callable, Mapping, Sequence

__all__ = [
    "ENFORCE",
    "OBSERVE",
    "USER_AGENT_EXACT",
    "USER_AGENT_STABLE",
    "stable_user_agent",
]

#: Bind to the User-Agent string exactly as sent (the default).
USER_AGENT_EXACT = "exact"
#: Bind to the User-Agent with every version number removed.
USER_AGENT_STABLE = "stable"
USER_AGENT_BINDINGS = (USER_AGENT_EXACT, USER_AGENT_STABLE)

#: A session whose client no longer matches its binding is ended (the default).
ENFORCE = "enforce"
#: A binding change is audited and the session continues, bound to the new client.
OBSERVE = "observe"
BINDING_ENFORCEMENTS = (ENFORCE, OBSERVE)

FACTORS_KEY = "_sa_factors"
FACTOR_PURPOSE = "session-armor:binding-factor:v1"
FACTOR_NAME_PURPOSE = "session-armor:binding-factor-name:v1"
#: Reported for a factor the session was bound with and this request did not
#: supply. The session stores no factor names, so it cannot be named.
MISSING_FACTOR = "(missing)"
_DIGEST_LENGTH = 16
_DIGEST = re.compile(r"[0-9a-f]{16}", re.ASCII)
_MAX_FACTORS = 32
# The longest value a MAC input may have (see _primitives._frame).
_MAX_INPUT_BYTES = 16_384
_VERSION = re.compile(r"\d+(?:[._]\d+)*", re.ASCII)

#: ``mac(purpose, values)`` with one key.
Mac = Callable[[str, Sequence[str]], str]


def validate_user_agent_binding(value: object) -> None:
    if value not in USER_AGENT_BINDINGS or not isinstance(value, str):
        raise ValueError('user-agent binding must be "exact" or "stable".')


def validate_binding_enforcement(value: object) -> None:
    if value not in BINDING_ENFORCEMENTS or not isinstance(value, str):
        raise ValueError('binding enforcement must be "enforce" or "observe".')


def stable_user_agent(value: str) -> str:
    """Return ``value`` with every number replaced by ``0``.

    What stays is the browser, the engine and the platform:
    ``Mozilla/0 (Windows NT 0; Win0; x0) AppleWebKit/0 (KHTML, like Gecko)
    Chrome/0 Safari/0``. A browser or operating-system update no longer changes
    it; a different browser or a different kind of device still does.

    A value too long to be bound at all is returned unchanged, so that it is
    refused exactly as it is without this form.
    """

    if len(value) > _MAX_INPUT_BYTES or len(value.encode("utf-8")) > _MAX_INPUT_BYTES:
        return value
    return _VERSION.sub("0", value)


def _label(nonce: str, name: str, mac: Mac) -> str:
    return mac(FACTOR_NAME_PURPOSE, (nonce, name))[:_DIGEST_LENGTH]


def _digest(nonce: str, name: str, value: str, mac: Mac) -> str:
    return mac(FACTOR_PURPOSE, (nonce, name, value))[:_DIGEST_LENGTH]


def factor_digests(nonce: str, items: Sequence[tuple[str, str]], mac: Mac) -> dict[str, str]:
    """A short keyed digest of each factor's value, under a keyed digest of its name.

    Both are bound to this session's nonce. Neither a value nor a name can be
    read from the result, which matters where the session is a signed cookie
    that the client can read: it shows how many factors are bound, not which.
    """

    return {_label(nonce, name, mac): _digest(nonce, name, value, mac) for name, value in items}


def changed_factors(
    stored: object,
    nonce: str,
    forms: Sequence[Sequence[tuple[str, str]]],
    macs: Sequence[Mac],
) -> tuple[str, ...] | None:
    """The names of this request's factors that differ from the stored digests.

    ``forms`` is this request's factors in the configured form and then in each
    stricter form a session may still be bound in; a factor that matches in any
    of them did not change. ``macs`` computes with the current key first and
    then each retired key. A factor the session was bound with and the request
    does not supply is reported as :data:`MISSING_FACTOR`.

    None when it cannot be told: the session holds no usable digests (it was
    bound by a release that did not store them, or they were altered), or no
    factor differs. This is a diagnosis for the audit log. It never raises and
    never decides whether a session is accepted.
    """

    try:
        if (
            not isinstance(stored, Mapping)
            or not 0 < len(stored) <= _MAX_FACTORS
            or not all(
                isinstance(label, str)
                and isinstance(value, str)
                and _DIGEST.fullmatch(label)
                and _DIGEST.fullmatch(value)
                for label, value in stored.items()
            )
            or not forms
        ):
            return None
        values: dict[str, list[str]] = {}
        for items in forms:
            for name, value in items:
                values.setdefault(name, []).append(value)
        changed: set[str] = set()
        seen: set[str] = set()
        for name, candidates in values.items():
            same = False
            for mac in macs:
                label = _label(nonce, name, mac)
                if label not in stored:
                    continue
                seen.add(label)
                if any(
                    hmac.compare_digest(_digest(nonce, name, value, mac), stored[label])
                    for value in candidates
                ):
                    same = True
                    break
            if not same:
                changed.add(name)
        if len(seen) < len(stored):
            changed.add(MISSING_FACTOR)
        return tuple(sorted(changed)) or None
    except Exception:
        return None
