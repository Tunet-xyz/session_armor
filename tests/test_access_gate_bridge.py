"""Real SessionArmor evidence through AccessGate's Django resolver and assurance policy."""

from __future__ import annotations

from unittest.mock import patch

import pytest

pytest.importorskip("access_gate.adapters.django")

import access_gate  # noqa: E402
from access_gate import AuthorizationRequest, SessionAssurancePolicy, Subject  # noqa: E402
from access_gate.adapters.django import default_context_resolver  # noqa: E402

from session_armor import ASSURANCE_CONTEXT_KEY, ASSURANCE_SCHEMA  # noqa: E402
from session_armor.adapters.django import SessionSecurityMiddleware  # noqa: E402
from tests.test_session import make_request, ok_response  # noqa: E402

CLOCK = "session_armor.adapters.django.session.time.time"
# The contract constants, the session-age limit and required factors arrived together.
needs_named_contract = pytest.mark.skipif(
    not hasattr(access_gate, "SESSION_ASSURANCE_SCHEMA"),
    reason="the installed AccessGate predates the named evidence contract",
)


def evaluated(*, now, session=None, user_agent="TestAgent/1.0"):
    request = make_request(session=session)
    request.META["HTTP_USER_AGENT"] = user_agent
    with patch(CLOCK, return_value=now):
        SessionSecurityMiddleware(ok_response)(request)
    return request


def assurance_failure(request, *, now, subject="user-123", **requirements):
    decision = SessionAssurancePolicy(
        actions={"records.read"}, clock=lambda: now, **requirements
    ).evaluate(
        AuthorizationRequest(
            subject=Subject(subject),
            action="records.read",
            context=default_context_resolver(request),
        )
    )
    return None if decision is None else decision.metadata["assurance_failure"]


def test_fresh_evidence_passes_the_boundary():
    assert assurance_failure(evaluated(now=1_000.0), now=1_000.0) is None


def test_stale_mismatched_unbound_and_terminated_evidence_is_denied(settings):
    request = evaluated(now=1_000.0)
    assert assurance_failure(request, now=1_031.0) == "stale_verification"
    assert assurance_failure(request, now=1_000.0, subject="someone-else") == "subject_mismatch"

    request = evaluated(now=1_001.0, session=request.session, user_agent="OtherAgent/2.0")
    assert assurance_failure(request, now=1_001.0) == "untrusted"

    settings.SESSION_ARMOR_DETECT_CLAIM_DRIFT = False
    assert assurance_failure(evaluated(now=1_000.0), now=1_000.0) == "claim_binding_required"


def test_state_written_by_an_instance_ahead_within_skew_passes_the_boundary():
    session = evaluated(now=1_020.0).session
    assert assurance_failure(evaluated(now=1_000.0, session=session), now=1_000.0) is None


@needs_named_contract
def test_both_libraries_name_the_same_evidence_contract():
    assert access_gate.SESSION_ASSURANCE_SCHEMA == ASSURANCE_SCHEMA
    assert access_gate.SESSION_ASSURANCE_CONTEXT_KEY == ASSURANCE_CONTEXT_KEY
    context = default_context_resolver(evaluated(now=1_000.0))
    assert context[ASSURANCE_CONTEXT_KEY]["schema"] == ASSURANCE_SCHEMA


@needs_named_contract
def test_a_recent_sign_in_can_be_required_for_a_sensitive_action():
    session = evaluated(now=1_000.0).session
    later = evaluated(now=1_900.0, session=session)
    # Verified this instant, but established 900 seconds ago.
    assert assurance_failure(later, now=1_900.0) is None
    assert assurance_failure(later, now=1_900.0, max_session_age=600) == "session_too_old"
    assert assurance_failure(later, now=1_900.0, max_session_age=900) is None


@needs_named_contract
def test_named_continuity_factors_can_be_required(settings):
    request = evaluated(now=1_000.0)
    assert assurance_failure(request, now=1_000.0, required_binding_factors={"ip"}) is None
    assert (
        assurance_failure(request, now=1_000.0, required_binding_factors={"ip", "mtls"})
        == "binding_factor_required"
    )

    settings.SESSION_ARMOR_BIND_IP = False
    request = evaluated(now=1_000.0)
    assert assurance_failure(request, now=1_000.0) is None
    assert (
        assurance_failure(request, now=1_000.0, required_binding_factors={"ip"})
        == "binding_factor_required"
    )


def test_an_unestablished_session_never_reaches_authorization_as_trusted(settings):
    settings.SESSION_ARMOR_REQUIRE_ESTABLISH = True
    assert assurance_failure(evaluated(now=1_000.0), now=1_000.0) == "untrusted"
