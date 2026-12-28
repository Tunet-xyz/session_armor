"""Requirements a sensitive action places on the session, beyond being signed in."""

from __future__ import annotations

import math
import time
from collections.abc import Iterable
from dataclasses import dataclass

from .assurance import MAX_BINDING_FACTORS, SessionAssurance
from .authentication import method_names
from .decisions import GateDecision

#: The request has no trusted SessionArmor evidence.
TRUSTED_SESSION_REQUIRED = "trusted_session_required"
#: The session was established (the user logged in) too long ago.
RECENT_LOGIN_REQUIRED = "recent_login_required"
#: The session is not bound to a factor the action requires.
BINDING_FACTOR_REQUIRED = "binding_factor_required"
#: The session is not bound to the user's critical claims.
CLAIMS_BINDING_REQUIRED = "claims_binding_required"
#: The session has not proven an authentication method the action requires.
AUTHENTICATION_METHOD_REQUIRED = "authentication_method_required"
#: The authentication the action requires was proven too long ago.
RECENT_AUTHENTICATION_REQUIRED = "recent_authentication_required"

#: The session is impersonated, and the action is not open to an impersonator.
IMPERSONATION_NOT_ALLOWED = "impersonation_not_allowed"
STEP_UP_REASONS = frozenset(
    {
        IMPERSONATION_NOT_ALLOWED,
        TRUSTED_SESSION_REQUIRED,
        RECENT_LOGIN_REQUIRED,
        BINDING_FACTOR_REQUIRED,
        CLAIMS_BINDING_REQUIRED,
        AUTHENTICATION_METHOD_REQUIRED,
        RECENT_AUTHENTICATION_REQUIRED,
    }
)
#: The reasons the user can clear by proving an authentication method again,
#: without signing out: send them to a step-up page, not the login page.
STEP_UP_BY_AUTHENTICATION = frozenset(
    {AUTHENTICATION_METHOD_REQUIRED, RECENT_AUTHENTICATION_REQUIRED}
)
_MAX_AGE_LIMIT = 366 * 24 * 60 * 60


@dataclass(frozen=True, slots=True)
class StepUpRequirement:
    """What a sensitive action requires of the session that asks for it.

    Every requirement includes trusted SessionArmor evidence. ``max_age`` is
    the longest time, in seconds, since the session was established: since the
    user last logged in. ``binding_factors`` names factors the session must be
    bound to, and ``claims_bound`` requires binding to the critical claims.

    ``authentication_methods`` names methods the session must have proven (all
    of them), as the application recorded them at sign-in or later with
    ``record_authentication``. ``max_authentication_age`` is the longest time,
    in seconds, since each of those was proven; with no methods named, since
    any method was. A session with nothing recorded meets neither.

    ``allow_impersonation`` decides about an impersonated session, one that
    someone else is using in the user's place. By default (``None``) such a
    session meets no requirement about how or when the user authenticated
    (``max_age``, ``authentication_methods``, ``max_authentication_age``): the
    user did not. ``False`` refuses it whatever else is asked, for actions
    that are the user's alone, such as changing a password. ``True`` judges
    it like any session, so one just started meets ``max_age``.
    """

    max_age: float | None = None
    binding_factors: frozenset[str] = frozenset()
    claims_bound: bool = False
    clock_skew: float = 60.0
    authentication_methods: frozenset[str] = frozenset()
    max_authentication_age: float | None = None
    allow_impersonation: bool | None = None

    def __post_init__(self) -> None:
        if self.allow_impersonation is not None and not isinstance(
            self.allow_impersonation, bool
        ):
            raise TypeError("allow_impersonation must be True, False or None.")
        for name in ("max_age", "max_authentication_age"):
            value = getattr(self, name)
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise TypeError(f"{name} must be a number of seconds or None.")
            if not math.isfinite(value) or not 0 < value <= _MAX_AGE_LIMIT:
                raise ValueError(f"{name} must be positive and at most 366 days.")
        object.__setattr__(
            self, "authentication_methods", frozenset(method_names(self.authentication_methods))
        )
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
        if assurance.impersonated and self.allow_impersonation is not True:
            about_the_user = (
                self.max_age is not None
                or self.max_authentication_age is not None
                or bool(self.authentication_methods)
            )
            if self.allow_impersonation is False or about_the_user:
                return GateDecision.reject(IMPERSONATION_NOT_ALLOWED)
        current = time.time() if now is None else now
        timed = self.max_age is not None or self.max_authentication_age is not None
        if timed and (
            isinstance(current, bool)
            or not isinstance(current, int | float)
            or not math.isfinite(current)
        ):
            # Without a usable clock nothing can be shown to be recent.
            return GateDecision.reject(
                RECENT_LOGIN_REQUIRED if self.max_age is not None else RECENT_AUTHENTICATION_REQUIRED
            )
        if self.max_age is not None:
            established = assurance.established_at
            if (
                established is None
                # A session established in this clock's future is not recent: it
                # is evidence that cannot be placed in time.
                or not -self.clock_skew <= current - established <= self.max_age
            ):
                return GateDecision.reject(RECENT_LOGIN_REQUIRED)
        if not self.binding_factors <= set(assurance.binding_factors):
            return GateDecision.reject(BINDING_FACTOR_REQUIRED)
        if self.claims_bound and not assurance.claims_bound:
            return GateDecision.reject(CLAIMS_BINDING_REQUIRED)
        proven = dict(assurance.authentication)
        if not self.authentication_methods <= proven.keys():
            return GateDecision.reject(AUTHENTICATION_METHOD_REQUIRED)
        if self.max_authentication_age is not None:
            # Each required method, or failing any requirement the latest one.
            times = [proven[name] for name in self.authentication_methods] or (
                [max(proven.values())] if proven else []
            )
            if not times or not all(
                -self.clock_skew <= current - when <= self.max_authentication_age
                for when in times
            ):
                return GateDecision.reject(RECENT_AUTHENTICATION_REQUIRED)
        return GateDecision.allow("step_up_satisfied")
