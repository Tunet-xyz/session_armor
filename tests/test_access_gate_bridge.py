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


needs_method_requirements = pytest.mark.skipif(
    not hasattr(access_gate, "session_challenge"),
    reason="the installed AccessGate predates authentication-method requirements",
)


@needs_method_requirements
def test_a_recorded_method_satisfies_the_policy_and_its_absence_is_a_step_up_challenge():
    from access_gate import session_challenge

    middleware = SessionSecurityMiddleware(ok_response)
    request = make_request()
    with patch(CLOCK, return_value=1_000.0):
        middleware.establish(request, authentication_methods=["pwd"])
        middleware(request)
    requirements = {"required_authentication_methods": {"otp"}, "max_authentication_age": 300}

    def decide(now):
        return SessionAssurancePolicy(
            actions={"payout.approve"}, clock=lambda: now, **requirements
        ).evaluate(
            AuthorizationRequest(
                subject=Subject("user-123"),
                action="payout.approve",
                context=default_context_resolver(request),
            )
        )

    challenge = session_challenge(decide(1_000.0))
    assert challenge is not None
    assert challenge.to_dict() == {
        "action": "step_up",
        "reason": "authentication_method_required",
        "methods": ["otp"],
        "max_age": 300,
    }

    # The application verified the code; the same request can now be authorized.
    with patch(CLOCK, return_value=1_010.0):
        middleware.record_authentication(request, ["otp"])
    assert decide(1_010.0) is None

    # Five minutes on, the next request's evidence asks for the code again.
    with patch(CLOCK, return_value=1_311.0):
        middleware(request)
    stale = session_challenge(decide(1_311.0))
    assert stale is not None
    assert (stale.action, stale.reason, stale.methods) == (
        "step_up",
        "recent_authentication_required",
        ("otp",),
    )


@needs_method_requirements
def test_a_session_that_recorded_no_method_never_meets_a_method_requirement():
    request = evaluated(now=1_000.0)

    assert (
        assurance_failure(request, now=1_000.0, required_authentication_methods={"pwd"})
        == "authentication_method_required"
    )
    assert (
        assurance_failure(request, now=1_000.0, max_authentication_age=3_600)
        == "recent_authentication_required"
    )
    assert assurance_failure(request, now=1_000.0) is None


@needs_named_contract
@pytest.mark.django_db
def test_observed_binding_is_not_bound_evidence_for_access_gate(settings) -> None:
    settings.SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"
    request = evaluated(now=1_000.0)

    # Nothing is enforced, so nothing is vouched for: the default policy denies.
    assert assurance_failure(request, now=1_001.0) == "binding_required"
    named = assurance_failure(request, now=1_001.0, required_binding_factors={"ip"})
    assert named in {"binding_required", "binding_factor_required"}
    # The application says so explicitly for as long as it observes.
    assert assurance_failure(request, now=1_001.0, require_binding=False) is None


@pytest.mark.skipif(
    not hasattr(access_gate, "impersonator"),
    reason="the installed AccessGate predates impersonated sessions",
)
def test_access_gate_sees_an_impersonated_session_for_what_it_is(settings, monkeypatch):
    from session_armor.adapters.django import sessions
    from tests.test_session import FakeUser

    settings.SESSION_ARMOR_REQUIRE_ESTABLISH = True
    signing_in = make_request()
    # The actor is in no database: it is found here.
    monkeypatch.setattr(
        SessionSecurityMiddleware, "get_impersonator", lambda self, actor: signing_in.user
    )
    with patch(CLOCK, return_value=1_000.0):
        SessionSecurityMiddleware(ok_response).establish(signing_in)
    staff = evaluated(now=1_000.0, session=signing_in.session)  # the actor's own, as user-123
    customer = FakeUser("user-9", "nine@example.com")
    with (
        patch(CLOCK, return_value=1_010.0),
        sessions.impersonate(staff, customer, reason="ticket 4711"),
    ):
        staff.user = customer
    impersonated = make_request(session=staff.session)
    impersonated.user = customer
    with patch(CLOCK, return_value=1_020.0):
        SessionSecurityMiddleware(ok_response)(impersonated)

    def failure(**requirements):
        return assurance_failure(impersonated, now=1_020.0, subject="user-9", **requirements)

    request = AuthorizationRequest(
        Subject("user-9"), "records.read", context=default_context_resolver(impersonated)
    )
    assert access_gate.impersonator(request) == "user-123"
    # A session of the user, for ordinary actions.
    assert failure() is None
    # Ten seconds old, and still not a recent sign-in of the user.
    assert failure(max_session_age=600) == "impersonation_not_allowed"
    assert failure(required_authentication_methods={"otp"}) == "impersonation_not_allowed"
    assert failure(allow_impersonation=False) == "impersonation_not_allowed"
    assert failure(max_session_age=600, allow_impersonation=True) is None
    # The actor's own evidence names nobody.
    again = make_request()
    with patch(CLOCK, return_value=1_000.0):
        SessionSecurityMiddleware(ok_response).establish(again)
    own = evaluated(now=1_000.0, session=again.session)
    assert (
        access_gate.impersonator(
            AuthorizationRequest(
                Subject("user-123"), "records.read", context=default_context_resolver(own)
            )
        )
        is None
    )
