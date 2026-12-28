"""Helpers for testing code that reads SessionArmor evidence.

Since 1.2 the Django adapter and AccessGate accept only a real
:class:`~session_armor.SessionAssurance` as a trusted session; a test double is
refused. These helpers build real evidence in one line, so tests exercise the
same checks as production.

Nothing here weakens a check, and nothing here belongs in application code:
:func:`trusted_assurance` states that a session was verified without verifying
one.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping

from .assurance import AssuranceStatus, SessionAssurance
from .guard import ClientContext, SessionArmorConfig, SessionGuard, SessionIdentity

__all__ = [
    "TEST_STATE_KEY",
    "attach_assurance",
    "established_session",
    "make_test_guard",
    "trusted_assurance",
    "unverified_assurance",
]

# A fixed, public key for tests only. A deployment that used it would let
# anyone forge session state.
TEST_STATE_KEY = "session-armor-test-key-not-for-production"


def trusted_assurance(
    subject: str = "user-1",
    *,
    age: float = 0.0,
    idle: float = 0.0,
    binding_factors: Iterable[str] = ("ip", "user_agent"),
    claims_bound: bool = True,
    now: float | None = None,
    session_identifier: str | None = None,
    authentication: Mapping[str, float] | None = None,
    impersonator: str | None = None,
) -> SessionAssurance:
    """Return trusted evidence for ``subject``, as the middleware would publish it.

    ``age`` is how many seconds ago the user signed in, which is what
    ``require_trusted_session(max_age=...)`` and AccessGate's
    ``SessionAssurancePolicy(max_session_age=...)`` measure. ``idle`` is the
    time since the previous request.

    ``authentication`` maps each authentication method the session has proven
    to how many seconds ago it was: ``{"pwd": 3600, "otp": 30}``. No method
    can be older than ``age``.

    ``impersonator`` makes it the evidence of an impersonated session, used
    by that subject in the user's place and ending in fifteen minutes. Such a
    session carries no authentication methods.
    """

    for name, value in (("age", age), ("idle", idle)):
        if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
            raise ValueError(f"{name} must be a non-negative number of seconds.")
    if idle > age:
        raise ValueError("idle cannot be greater than age.")
    verified_at = time.time() if now is None else float(now)
    if verified_at - age < 0:
        raise ValueError("age cannot be greater than now.")
    events = []
    for method, ago in sorted((authentication or {}).items()):
        if isinstance(ago, bool) or not isinstance(ago, int | float) or not 0 <= ago <= age:
            raise ValueError("an authentication method is proven between 0 and age seconds ago.")
        events.append((method, verified_at - ago))
    return SessionAssurance(
        status=AssuranceStatus.TRUSTED,
        reason="validated",
        subject_identifier=subject,
        session_identifier=session_identifier or f"test-session-{subject}",
        established_at=verified_at - age,
        verified_at=verified_at,
        last_activity_at=verified_at - idle,
        binding_factors=tuple(binding_factors),
        claims_bound=claims_bound,
        authentication=tuple(events),
        impersonator=impersonator,
        impersonation_expires_at=None if impersonator is None else verified_at + 900,
    )


def unverified_assurance(reason: str = "unauthenticated") -> SessionAssurance:
    """Return the evidence published for a request with no verified session."""

    return SessionAssurance.unverified(reason)


def attach_assurance(request: object, assurance: SessionAssurance | None = None) -> SessionAssurance:
    """Set ``request.session_assurance``, as the session middleware does.

    Use it for a view or policy tested without the middleware. With no
    ``assurance`` it builds trusted evidence for the request's user (``sub``,
    else ``pk``, else ``id``), or for ``"user-1"`` when the request has none.
    """

    if assurance is None:
        user = getattr(request, "user", None)
        subject = "user-1"
        for name in ("sub", "pk", "id"):
            value = getattr(user, name, None)
            if value is not None and str(value):
                subject = str(value)
                break
        assurance = trusted_assurance(subject)
    elif not isinstance(assurance, SessionAssurance):
        raise TypeError("assurance must be a SessionAssurance.")
    request.session_assurance = assurance  # type: ignore[attr-defined]
    return assurance


def make_test_guard(**options: object) -> SessionGuard:
    """Return a :class:`~session_armor.SessionGuard` signed with :data:`TEST_STATE_KEY`.

    Keyword arguments are :class:`~session_armor.SessionArmorConfig` options.
    """

    options.setdefault("state_key", TEST_STATE_KEY)
    return SessionGuard(SessionArmorConfig(**options))  # type: ignore[arg-type]


def established_session(
    guard: SessionGuard,
    subject: str = "user-1",
    *,
    claims: Iterable[str] = (),
    remote_addr: str = "127.0.0.1",
    user_agent: str = "test-client",
    now: float | None = None,
    authentication_methods: Iterable[str] = (),
) -> dict[str, object]:
    """Return session data that ``guard`` established for this subject and client.

    Put it in the framework's session store to start a test from a signed-in,
    bound session, then send requests from the same address and User-Agent.
    ``authentication_methods`` names how the user signed in, such as
    ``["pwd"]``.
    """

    session: dict[str, object] = {}
    guard.establish(
        session,
        SessionIdentity(subject, tuple(claims)),
        ClientContext(remote_addr=remote_addr, user_agent=user_agent),
        now=now,
        authentication_methods=authentication_methods,
    )
    return session
