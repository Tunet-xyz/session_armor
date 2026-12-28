"""Compare session timeouts with NIST SP 800-63B-4.

Revision 4 of *Digital Identity Guidelines: Authentication and Authenticator
Management* gives each authenticator assurance level (AAL) a limit on how long
a session may last before the subscriber authenticates again (sections 2.1.3,
2.2.3 and 2.3.3, as published at https://pages.nist.gov/800-63-4/ and read on
2026-12-28):

===== =========================== ==========================
Level Overall timeout             Inactivity timeout
===== =========================== ==========================
AAL1  should be 30 days or less   not required
AAL2  should be 24 hours or less  should be 1 hour or less
AAL3  shall be 12 hours or less   should be 15 minutes or less
===== =========================== ==========================

This module only compares numbers. Whether an application meets a level is
decided by how its users authenticate, which SessionArmor does not do, and by
an assessment of the deployed system, which no library can stand in for.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["AAL_LIMITS", "AalLimits", "NistFinding", "timeout_findings"]

_HOUR = 3_600
_DAY = 24 * _HOUR


@dataclass(frozen=True, slots=True)
class AalLimits:
    """The session time limits of one authenticator assurance level, in seconds."""

    #: The section of SP 800-63B-4 that states them.
    section: str
    overall: int
    #: True where the overall limit is a "SHALL"; False where it is a "SHOULD".
    overall_required: bool
    #: None where the level asks for no inactivity timeout.
    inactivity: int | None


AAL_LIMITS: dict[int, AalLimits] = {
    1: AalLimits("2.1.3", 30 * _DAY, False, None),
    2: AalLimits("2.2.3", _DAY, False, _HOUR),
    3: AalLimits("2.3.3", 12 * _HOUR, True, 15 * 60),
}


@dataclass(frozen=True, slots=True)
class NistFinding:
    """One place where a configuration is outside a level's limits."""

    section: str
    #: ``"shall"`` for a requirement, ``"should"`` for a recommendation.
    requirement: str
    message: str


def _aal(aal: object) -> AalLimits:
    if isinstance(aal, bool) or not isinstance(aal, int) or aal not in AAL_LIMITS:
        raise ValueError("The assurance level must be 1, 2 or 3.")
    return AAL_LIMITS[aal]


def _seconds(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive number of seconds.")
    return value


def _duration(seconds: int) -> str:
    for size, unit in ((_DAY, "day"), (_HOUR, "hour"), (60, "minute")):
        if seconds % size == 0:
            count = seconds // size
            return f"{count} {unit}{'' if count == 1 else 's'}"
    return f"{seconds} seconds"


def timeout_findings(
    aal: int, *, absolute_timeout: int, idle_timeout: int
) -> tuple[NistFinding, ...]:
    """Return where the two timeouts exceed what SP 800-63B-4 gives ``aal``.

    ``absolute_timeout`` and ``idle_timeout`` are the values given to
    ``SessionArmorConfig`` (or ``SESSION_ARMOR_ABSOLUTE_TIMEOUT`` and
    ``SESSION_ARMOR_IDLE_TIMEOUT``). An empty result means the two numbers are
    within the level's limits, and nothing more than that.
    """

    limits = _aal(aal)
    overall = _seconds(absolute_timeout, "absolute_timeout")
    inactivity = _seconds(idle_timeout, "idle_timeout")
    findings: list[NistFinding] = []
    if overall > limits.overall:
        findings.append(
            NistFinding(
                limits.section,
                "shall" if limits.overall_required else "should",
                f"The absolute timeout is {_duration(overall)}; at AAL{aal} the overall "
                f"timeout {'shall' if limits.overall_required else 'should'} be no more "
                f"than {_duration(limits.overall)}.",
            )
        )
    if limits.inactivity is not None and inactivity > limits.inactivity:
        findings.append(
            NistFinding(
                limits.section,
                "should",
                f"The idle timeout is {_duration(inactivity)}; at AAL{aal} the inactivity "
                f"timeout should be no more than {_duration(limits.inactivity)}.",
            )
        )
    return tuple(findings)
