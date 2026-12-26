"""Tests for the helpers in ``session_armor.testing``."""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from django.http import HttpResponse
from django.test import RequestFactory

from session_armor import AssuranceStatus, SessionAssurance, StepUpRequirement
from session_armor.adapters.django import require_trusted_session
from session_armor.testing import (
    TEST_STATE_KEY,
    attach_assurance,
    established_session,
    make_test_guard,
    trusted_assurance,
    unverified_assurance,
)


def test_trusted_assurance_is_real_evidence_that_passes_a_step_up_check() -> None:
    assurance = trusted_assurance("alice", age=120, idle=5)

    assert isinstance(assurance, SessionAssurance)
    assert assurance.status is AssuranceStatus.TRUSTED
    assert assurance.subject_identifier == "alice"
    assert assurance.verified_at - assurance.established_at == pytest.approx(120)
    assert StepUpRequirement(max_age=300).check(assurance).passed
    assert not StepUpRequirement(max_age=60).check(assurance).passed


def test_trusted_assurance_accepts_a_fixed_clock_and_custom_binding() -> None:
    assurance = trusted_assurance(
        now=1_000_000.0, binding_factors=("device",), claims_bound=False, session_identifier="s-1"
    )

    assert assurance.verified_at == 1_000_000.0
    assert assurance.binding_factors == ("device",)
    assert assurance.claims_bound is False
    assert assurance.session_identifier == "s-1"


@pytest.mark.parametrize(
    "options",
    [{"age": -1}, {"idle": True}, {"age": 5, "idle": 10}, {"age": 10, "now": 5.0}],
)
def test_trusted_assurance_refuses_impossible_times(options: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        trusted_assurance(**options)  # type: ignore[arg-type]


def test_unverified_assurance_is_what_an_anonymous_request_carries() -> None:
    assurance = unverified_assurance()

    assert assurance.status is AssuranceStatus.UNVERIFIED
    assert assurance.reason == "unauthenticated"
    assert not StepUpRequirement().check(assurance).passed


def test_attach_assurance_lets_a_protected_django_view_be_tested_without_middleware() -> None:
    @require_trusted_session(max_age=300)
    def view(request):
        return HttpResponse(request.session_assurance.subject_identifier)

    request = RequestFactory().post("/transfer/")
    request.user = SimpleNamespace(pk=42, is_authenticated=True)
    attach_assurance(request)
    assert view(request).content == b"42"

    stale = RequestFactory().post("/transfer/")
    attach_assurance(stale, trusted_assurance("42", age=900))
    assert view(stale).status_code == 403


def test_attach_assurance_names_a_default_subject_and_refuses_a_double() -> None:
    request = SimpleNamespace()

    assert attach_assurance(request).subject_identifier == "user-1"
    assert request.session_assurance.status is AssuranceStatus.TRUSTED
    with pytest.raises(TypeError):
        attach_assurance(request, SimpleNamespace(status="trusted"))  # type: ignore[arg-type]


def test_an_established_session_is_accepted_by_the_guard_that_made_it() -> None:
    from session_armor import ClientContext, SessionIdentity

    guard = make_test_guard(idle_timeout=600)
    session = established_session(guard, "alice", claims=("alice@example.com",))

    verdict = guard.evaluate(
        session,
        SessionIdentity("alice", ("alice@example.com",)),
        ClientContext(remote_addr="127.0.0.1", user_agent="test-client"),
        now=time.time(),
    )

    assert verdict.ok
    assert guard.config.idle_timeout == 600
    assert len(TEST_STATE_KEY) >= 32
