"""What can say no is never a yes by itself.

An object is true to Python whatever it says. ``if request.session_assurance:``
would let everybody in, and nothing would show it.
"""

from __future__ import annotations

import warnings
from typing import Any

import pytest

from session_armor import (
    AssuranceStatus,
    AuditLogReport,
    GateDecision,
    SessionAssurance,
    StepUpRequirement,
    verify_audit_log,
)
from session_armor.guard import SessionVerdict
from session_armor.testing import trusted_assurance, unverified_assurance

ALTERED = AuditLogReport(3, invalid=(2,), unsigned=(), gaps=(), replayed=(), skipped=0)
INTACT = AuditLogReport(3, invalid=(), unsigned=(), gaps=(), replayed=(), skipped=0)


@pytest.mark.parametrize(
    ("value", "advice"),
    [
        (unverified_assurance(), "test assurance.trusted"),
        (trusted_assurance("user-42"), "test assurance.trusted"),
        (GateDecision.reject(), "test decision.passed instead"),
        (GateDecision.skip(), "test decision.passed instead"),
        (GateDecision.allow(), "test decision.passed instead"),
        (StepUpRequirement(max_age=1).check(None), "test decision.passed instead"),
        (ALTERED, "test report.ok instead"),
        (INTACT, "test report.ok instead"),
        (verify_audit_log([], "k" * 32), "test report.ok instead"),
    ],
    ids=lambda value: type(value).__name__ if not isinstance(value, str) else "",
)
def test_a_result_used_as_a_boolean_warns_where_it_is_written(value: Any, advice: str) -> None:
    with pytest.warns(FutureWarning) as caught:
        answers = [bool(value), not value, value and "the rest", value or "the rest"]

    # It is still true, as before. That is why it warns.
    assert answers == [True, False, "the rest", value]
    assert len(caught) == len(answers)
    for warning in caught:
        assert advice in str(warning.message) and warning.filename == __file__
        assert str(warning.message).endswith("SessionArmor 2.0 will raise TypeError.")


def test_a_verdict_is_no_yes_or_no() -> None:
    """New after 1.2, so no application relies on it."""

    for violation in (None, "fingerprint_mismatch"):
        verdict = SessionVerdict(unverified_assurance(), violation)
        with pytest.raises(TypeError, match="test verdict.ok"):
            bool(verdict)
        with pytest.raises(TypeError, match="test verdict.ok"):
            assert not verdict
        assert verdict.ok is (violation is None)


def test_the_answers_themselves_do_not_warn() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for assurance in (trusted_assurance("user-42"), unverified_assurance()):
            trusted = assurance.status is AssuranceStatus.TRUSTED
            assert assurance.trusted is trusted
            assert assurance is not None and assurance == assurance
            assert assurance in [assurance] and {assurance: 1}[assurance] == 1
            assert repr(assurance).startswith("SessionAssurance(")
            assert StepUpRequirement().check(assurance).passed is trusted
        assert (ALTERED.ok, INTACT.ok) == (False, True)
        assert SessionAssurance.unverified("anonymous") != trusted_assurance("user-42")
