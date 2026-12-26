"""Requirements a sensitive action places on the session, beyond being signed in."""

from __future__ import annotations

import math
import time
from collections.abc import Iterable
from dataclasses import dataclass

from .assurance import MAX_BINDING_FACTORS, SessionAssurance
from .decisions import GateDecision

#: The request has no trusted SessionArmor evidence.
TRUSTED_SESSION_REQUIRED = "trusted_session_required"
#: The session was established (the user logged in) too long ago.
RECENT_LOGIN_REQUIRED = "recent_login_required"
#: The session is not bound to a factor the action requires.
BINDING_FACTOR_REQUIRED = "binding_factor_required"
#: The session is not bound to the user's critical claims.
CLAIMS_BINDING_REQUIRED = "claims_binding_required"

STEP_UP_REASONS = frozenset(
    {
        TRUSTED_SESSION_REQUIRED,
        RECENT_LOGIN_REQUIRED,
        BINDING_FACTOR_REQUIRED,
        CLAIMS_BINDING_REQUIRED,
    }
)
_MAX_AGE_LIMIT = 366 * 24 * 60 * 60


@dataclass(frozen=True, slots=True)
class StepUpRequirement:
    """What a sensitive action requires of the session that asks for it.

    Every requirement includes trusted SessionArmor evidence. ``max_age`` is
    the longest time, in seconds, since the session was established: since the
    user last logged in. ``binding_factors`` names factors the session must be
    bound to, and ``claims_bound`` requires binding to the critical claims.
    """

    max_age: float | None = None
    binding_factors: frozenset[str] = frozenset()
    claims_bound: bool = False
    clock_skew: float = 60.0

    def __post_init__(self) -> None:
        if self.max_age is not None:
            if isinstance(self.max_age, bool) or not isinstance(self.max_age, int | float):
                raise TypeError("max_age must be a number of seconds or None.")
            if not math.isfinite(self.max_age) or not 0 < self.max_age <= _MAX_AGE_LIMIT:
                raise ValueError("max_age must be positive and at most 366 days.")
        if isinstance(self.clock_skew, bool) or not isinstance(self.clock_skew, int | float):
            raise TypeError("clock_skew must be a number of seconds.")
        if not math.isfinite(self.clock_skew) or not 0 <= self.clock_skew <= 3_600:
            raise ValueError("clock_skew must be between 0 and 3600 seconds.")
        factors = self.binding_factors
        if isinstance(factors, str | bytes) or not isinstance(factors, Iterable):
            raise TypeError("binding_factors must be a collection of factor names.")
        frozen = frozenset(factors)
        if not all(isinstance(name, str) and name and len(name) <= 64 for name in frozen):
            raise TypeError("binding_factors must be bounded non-empty strings.")
        if len(frozen) > MAX_BINDING_FACTORS:
            raise ValueError(f"binding_factors must name at most {MAX_BINDING_FACTORS} factors.")
        object.__setattr__(self, "binding_factors", frozen)
        if not isinstance(self.claims_bound, bool):
            raise TypeError("claims_bound must be a boolean.")

    def check(self, assurance: object, *, now: float | None = None) -> GateDecision:
        """Return whether ``assurance`` meets the requirement. Anything else rejects."""

        # Only evidence SessionArmor issued counts: an object that merely has a
        # truthy ``trusted`` attribute is not a verified session.
        if not isinstance(assurance, SessionAssurance) or not assurance.trusted:
            return GateDecision.reject(TRUSTED_SESSION_REQUIRED)
        if self.max_age is not None:
            current = time.time() if now is None else now
            established = assurance.established_at
            if (
                isinstance(current, bool)
                or not isinstance(current, int | float)
                or not math.isfinite(current)
                or established is None
                # A session established in this clock's future is not recent: it
                # is evidence that cannot be placed in time.
                or not -self.clock_skew <= current - established <= self.max_age
            ):
                return GateDecision.reject(RECENT_LOGIN_REQUIRED)
        if not self.binding_factors <= set(assurance.binding_factors):
            return GateDecision.reject(BINDING_FACTOR_REQUIRED)
        if self.claims_bound and not assurance.claims_bound:
            return GateDecision.reject(CLAIMS_BINDING_REQUIRED)
        return GateDecision.allow("step_up_satisfied")
