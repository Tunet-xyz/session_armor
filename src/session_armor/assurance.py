"""Typed session-assurance evidence for authorization and application code."""

from __future__ import annotations

import math
import re
import warnings
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

ASSURANCE_SCHEMA = "session-armor.assurance/v1"
ASSURANCE_CONTEXT_KEY = "session_assurance"
# AccessGate's SessionAssurancePolicy refuses evidence that names more factors.
MAX_BINDING_FACTORS = 32
# The same bounds session_armor.authentication applies when a method is recorded.
MAX_AUTHENTICATION_METHODS = 16
_METHOD_NAME = re.compile(r"[a-z0-9][a-z0-9_.:+-]{0,63}")


class AssuranceStatus(str, Enum):
    """Whether SessionArmor established trust for the current request."""

    TRUSTED = "trusted"
    UNVERIFIED = "unverified"


def _timestamp(value: float | None, *, field_name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TypeError(f"{field_name} must be a number or None.")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"{field_name} must be a finite non-negative timestamp.")
    return result


@dataclass(frozen=True, slots=True)
class SessionAssurance:
    """Immutable evidence produced after SessionArmor evaluates a request.

    A request of nobody has evidence too, which says that nothing was
    verified: test ``trusted``, not the object.

    The object contains signals, never raw fingerprint inputs, claim values,
    cookies, or tokens. :meth:`to_authorization_context` is the stable bridge
    consumed by AccessGate and other framework-neutral policy engines.

    ``authentication`` lists the authentication methods the application
    recorded for this session, each with the time it was last proven, as
    ``(method, when)`` pairs sorted by method. It is empty when none was
    recorded: SessionArmor does not know how a user signed in unless it is
    told.

    ``impersonator`` is ``None`` for a user's own session. In an impersonated
    session it is the subject of the person who is really using it, and
    ``impersonation_expires_at`` is when that session ends. Such a session
    carries no authentication methods: the user proved nothing in it.
    """

    status: AssuranceStatus
    reason: str
    subject_identifier: str | None = None
    session_identifier: str | None = None
    established_at: float | None = None
    verified_at: float | None = None
    last_activity_at: float | None = None
    binding_factors: tuple[str, ...] = ()
    claims_bound: bool = False
    authentication: tuple[tuple[str, float], ...] = ()
    impersonator: str | None = None
    impersonation_expires_at: float | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, AssuranceStatus):
            raise TypeError("status must be an AssuranceStatus value.")
        if not isinstance(self.reason, str) or not self.reason or len(self.reason) > 128:
            raise ValueError("reason must be a non-empty string of at most 128 characters.")
        for field_name in ("subject_identifier", "session_identifier", "impersonator"):
            value = getattr(self, field_name)
            if value is not None and (not isinstance(value, str) or not value or len(value) > 512):
                raise ValueError(f"{field_name} must be a bounded non-empty string or None.")
        for field_name in (
            "established_at",
            "verified_at",
            "last_activity_at",
            "impersonation_expires_at",
        ):
            object.__setattr__(
                self,
                field_name,
                _timestamp(getattr(self, field_name), field_name=field_name),
            )
        if not isinstance(self.binding_factors, tuple) or not all(
            isinstance(value, str) and value and len(value) <= 64
            for value in self.binding_factors
        ):
            raise TypeError("binding_factors must be a tuple of bounded non-empty strings.")
        if len(self.binding_factors) > MAX_BINDING_FACTORS:
            raise ValueError(f"binding_factors must name at most {MAX_BINDING_FACTORS} factors.")
        if len(set(self.binding_factors)) != len(self.binding_factors):
            raise ValueError("binding_factors must not contain duplicates.")
        if not isinstance(self.claims_bound, bool):
            raise TypeError("claims_bound must be a boolean.")
        if not isinstance(self.authentication, tuple) or not all(
            isinstance(event, tuple)
            and len(event) == 2
            and isinstance(event[0], str)
            and _METHOD_NAME.fullmatch(event[0])
            for event in self.authentication
        ):
            raise TypeError("authentication must be a tuple of (method, time) pairs.")
        if len(self.authentication) > MAX_AUTHENTICATION_METHODS:
            raise ValueError(
                f"authentication must name at most {MAX_AUTHENTICATION_METHODS} methods."
            )
        events = tuple(
            (name, _timestamp(when, field_name="authentication time"))
            for name, when in self.authentication
        )
        if any(when is None for _name, when in events):
            raise TypeError("authentication must be a tuple of (method, time) pairs.")
        if [name for name, _when in events] != sorted({name for name, _when in events}):
            raise ValueError("authentication must be sorted by method and name each once.")
        object.__setattr__(self, "authentication", events)
        if self.status is not AssuranceStatus.TRUSTED and events:
            raise ValueError("only trusted assurance carries authentication methods.")
        if (self.impersonator is None) != (self.impersonation_expires_at is None):
            raise ValueError("impersonator and impersonation_expires_at are given together.")
        if self.impersonator is not None:
            if self.status is not AssuranceStatus.TRUSTED:
                raise ValueError("only trusted assurance names an impersonator.")
            if events:
                raise ValueError("an impersonated session carries no authentication methods.")
            if self.impersonator == self.subject_identifier:
                raise ValueError("a user does not impersonate themselves.")
        if self.status is AssuranceStatus.TRUSTED:
            required = (
                self.subject_identifier,
                self.session_identifier,
                self.established_at,
                self.verified_at,
                self.last_activity_at,
            )
            if any(value is None for value in required):
                raise ValueError("trusted assurance requires complete session evidence.")
            # A session is established, then active, then verified. Evidence out
            # of that order describes no session, and a consumer such as
            # AccessGate denies it; refuse to issue it as trusted at all.
            if not self.established_at <= self.last_activity_at <= self.verified_at:  # type: ignore[operator]
                raise ValueError(
                    "trusted assurance requires established_at <= last_activity_at <= verified_at."
                )
            # A method is proven during the session it belongs to.
            if not all(
                self.established_at <= when <= self.verified_at  # type: ignore[operator]
                for _name, when in events
            ):
                raise ValueError(
                    "trusted assurance requires established_at <= authentication time "
                    "<= verified_at."
                )

    def __bool__(self) -> bool:
        warnings.warn(
            "A SessionAssurance used as a boolean is true even when the session is not "
            "trusted; test assurance.trusted, and `is None` where there may be none. "
            "SessionArmor 2.0 will raise TypeError.",
            FutureWarning,
            stacklevel=2,
        )
        return True

    @property
    def trusted(self) -> bool:
        return self.status is AssuranceStatus.TRUSTED

    @property
    def impersonated(self) -> bool:
        """Whether someone other than the user is using this session."""

        return self.impersonator is not None

    @property
    def authentication_methods(self) -> tuple[str, ...]:
        """The methods recorded for this session, sorted."""

        return tuple(name for name, _when in self.authentication)

    @property
    def authenticated_at(self) -> float | None:
        """When a method was most recently proven, or None if none was recorded."""

        return max((when for _name, when in self.authentication), default=None)

    def authenticated_with(self, method: str) -> float | None:
        """When ``method`` was last proven in this session, or None if it was not."""

        return dict(self.authentication).get(method)

    @classmethod
    def unverified(cls, reason: str) -> SessionAssurance:
        return cls(status=AssuranceStatus.UNVERIFIED, reason=reason)

    def to_authorization_context(self) -> Mapping[str, object]:
        """Return the versioned, primitive-only AccessGate interoperability shape."""

        return MappingProxyType(
            {
                "schema": ASSURANCE_SCHEMA,
                "status": self.status.value,
                "reason": self.reason,
                "subject_identifier": self.subject_identifier,
                "session_identifier": self.session_identifier,
                "established_at": self.established_at,
                "verified_at": self.verified_at,
                "last_activity_at": self.last_activity_at,
                "binding_factors": self.binding_factors,
                "claims_bound": self.claims_bound,
                # Method name to the time it was last proven. Added after 1.2:
                # a consumer that predates it ignores the key. A plain dict,
                # built for this call, so the record stays JSON-serializable.
                "authentication": dict(self.authentication),
                # None for a user's own session, otherwise the subject of the
                # person using it. Added after 1.2 as well.
                "impersonator": self.impersonator,
                "impersonation_expires_at": self.impersonation_expires_at,
            }
        )
