"""Step-up requirements: a trusted, recently established, suitably bound session."""

from __future__ import annotations

import asyncio
import logging
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from django.http import HttpResponse
from django.test import RequestFactory
from django.utils.decorators import method_decorator
from django.views import View

from session_armor import (
    AssuranceStatus,
    GateDecision,
    SessionAssurance,
    SessionConfigurationError,
    StepUpRequirement,
    step_up,
)
from session_armor.adapters.django import SessionSecurityMiddleware, require_trusted_session

NOW = 1_000_000.0


def evidence(*, established=NOW - 100, factors=("ip", "user_agent"), claims=True):
    return SessionAssurance(
        status=AssuranceStatus.TRUSTED,
        reason="verified",
        subject_identifier="user-1",
        session_identifier="session-1",
        established_at=established,
        last_activity_at=max(established, NOW - 1),
        verified_at=max(established, NOW),
        binding_factors=factors,
        claims_bound=claims,
    )


class TestRequirement:
    def test_trusted_evidence_meets_an_empty_requirement(self) -> None:
        decision = StepUpRequirement().check(evidence())

        assert decision.passed is True
        assert decision.reason == "step_up_satisfied"

    @pytest.mark.parametrize(
        "assurance",
        [
            None,
            SessionAssurance.unverified("unauthenticated"),
            SimpleNamespace(
                trusted=True, established_at=NOW, binding_factors=(), claims_bound=True
            ),
            {"trusted": True},
            "trusted",
        ],
    )
    def test_anything_but_trusted_sessionarmor_evidence_is_rejected(self, assurance) -> None:
        decision = StepUpRequirement(max_age=300).check(assurance, now=NOW)

        assert decision.passed is False
        assert decision.reason == step_up.TRUSTED_SESSION_REQUIRED

    @pytest.mark.parametrize(
        ("established", "passes"),
        [
            (NOW - 299, True),
            (NOW - 300, True),
            (NOW - 300.5, False),
            (NOW - 86_400, False),
            (NOW + 60, True),
            (NOW + 61, False),
        ],
    )
    def test_max_age_counts_from_when_the_session_was_established(
        self, established: float, passes: bool
    ) -> None:
        decision = StepUpRequirement(max_age=300).check(evidence(established=established), now=NOW)

        assert decision.passed is passes
        assert passes or decision.reason == step_up.RECENT_LOGIN_REQUIRED

    def test_the_current_time_is_read_when_none_is_given(self) -> None:
        with patch("session_armor.step_up.time.time", return_value=NOW + 1_000):
            decision = StepUpRequirement(max_age=300).check(evidence())

        assert decision.reason == step_up.RECENT_LOGIN_REQUIRED

    @pytest.mark.parametrize("now", [float("nan"), float("inf"), True, "1000000"])
    def test_an_unusable_clock_reading_fails_closed(self, now) -> None:
        decision = StepUpRequirement(max_age=300).check(evidence(), now=now)

        assert decision.reason == step_up.RECENT_LOGIN_REQUIRED

    def test_a_zero_skew_refuses_any_future_establishment(self) -> None:
        requirement = StepUpRequirement(max_age=300, clock_skew=0)

        assert requirement.check(evidence(established=NOW), now=NOW).passed is True
        assert requirement.check(evidence(established=NOW + 1), now=NOW).passed is False

    def test_required_binding_factors_must_all_be_bound(self) -> None:
        requirement = StepUpRequirement(binding_factors={"ip", "device"})

        assert requirement.check(evidence(factors=("ip", "device", "user_agent"))).passed is True
        missing = requirement.check(evidence(factors=("ip", "user_agent")))
        assert missing.reason == step_up.BINDING_FACTOR_REQUIRED
        assert requirement.check(evidence(factors=())).passed is False

    def test_claims_binding_is_required_only_on_request(self) -> None:
        unbound = evidence(claims=False)

        assert StepUpRequirement().check(unbound).passed is True
        decision = StepUpRequirement(claims_bound=True).check(unbound)
        assert decision.reason == step_up.CLAIMS_BINDING_REQUIRED

    def test_requirements_are_checked_in_a_fixed_order(self) -> None:
        requirement = StepUpRequirement(max_age=300, binding_factors={"device"}, claims_bound=True)
        stale = evidence(established=NOW - 900, factors=(), claims=False)
        fresh = evidence(factors=(), claims=False)

        assert requirement.check(stale, now=NOW).reason == step_up.RECENT_LOGIN_REQUIRED
        assert requirement.check(fresh, now=NOW).reason == step_up.BINDING_FACTOR_REQUIRED

    def test_every_rejection_reason_is_listed(self) -> None:
        assert step_up.STEP_UP_REASONS == {
            "trusted_session_required",
            "recent_login_required",
            "binding_factor_required",
            "claims_binding_required",
            "authentication_method_required",
            "recent_authentication_required",
            "impersonation_not_allowed",
        }

    def test_factors_are_frozen_from_any_collection(self) -> None:
        assert StepUpRequirement(binding_factors=["ip", "ip"]).binding_factors == frozenset({"ip"})  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        ("options", "error"),
        [
            ({"max_age": 0}, ValueError),
            ({"max_age": -1}, ValueError),
            ({"max_age": float("inf")}, ValueError),
            ({"max_age": float("nan")}, ValueError),
            ({"max_age": 366 * 86_400 + 1}, ValueError),
            ({"max_age": True}, TypeError),
            ({"max_age": "300"}, TypeError),
            ({"clock_skew": -1}, ValueError),
            ({"clock_skew": 3_601}, ValueError),
            ({"clock_skew": float("nan")}, ValueError),
            ({"clock_skew": False}, TypeError),
            ({"clock_skew": "60"}, TypeError),
            ({"binding_factors": "ip"}, TypeError),
            ({"binding_factors": 5}, TypeError),
            ({"binding_factors": [""]}, TypeError),
            ({"binding_factors": [5]}, TypeError),
            ({"binding_factors": ["x" * 65]}, TypeError),
            ({"binding_factors": [f"f{index}" for index in range(33)]}, ValueError),
            ({"claims_bound": 1}, TypeError),
        ],
    )
    def test_options_are_validated(self, options, error) -> None:
        with pytest.raises(error):
            StepUpRequirement(**options)

    def test_the_bounds_are_accepted(self) -> None:
        StepUpRequirement(max_age=366 * 86_400, clock_skew=3_600)
        StepUpRequirement(max_age=0.5, clock_skew=0, binding_factors=[f"f{i}" for i in range(32)])  # type: ignore[arg-type]


def request_with(assurance, method="get", path="/billing/export/?year=2026"):
    request = getattr(RequestFactory(), method)(path)
    if assurance is not None:
        request.session_assurance = assurance
    return request


def view(request, *args, **kwargs):
    return HttpResponse(f"ran {args} {sorted(kwargs)}")


@pytest.fixture(autouse=True)
def frozen_clock():
    with patch("session_armor.adapters.django.decorators.time.time", return_value=NOW):
        yield


class TestDecorator:
    def test_a_qualifying_session_reaches_the_view_with_its_arguments(self) -> None:
        guarded = require_trusted_session(max_age=300)(view)

        response = guarded(request_with(evidence()), 7, slug="x")

        assert response.status_code == 200
        assert response.content == b"ran (7,) ['slug']"
        assert guarded.__name__ == "view"

    @pytest.mark.parametrize(
        "assurance",
        [None, SessionAssurance.unverified("unauthenticated"), SimpleNamespace(trusted=True)],
    )
    def test_a_get_without_trusted_evidence_is_sent_to_log_in_and_back(self, assurance) -> None:
        calls: list[object] = []
        guarded = require_trusted_session()(lambda request: calls.append(request))

        response = guarded(request_with(assurance))

        assert calls == []
        assert response.status_code == 302
        assert response["Location"] == "/login/?next=/billing/export/%3Fyear%3D2026"

    def test_a_stale_login_is_sent_to_log_in_again(self, caplog) -> None:
        guarded = require_trusted_session(max_age=300)(view)

        with caplog.at_level(logging.INFO, logger="session_armor.step_up"):
            response = guarded(request_with(evidence(established=NOW - 301)))

        assert response.status_code == 302
        assert [record.getMessage() for record in caplog.records] == [
            "Step-up required: recent_login_required"
        ]

    @pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
    def test_an_unsafe_method_is_refused_instead_of_redirected(self, method: str) -> None:
        guarded = require_trusted_session(max_age=300)(view)

        response = guarded(request_with(evidence(established=NOW - 301), method=method))

        assert response.status_code == 403
        assert response.content == b"Recent sign-in required."
        assert response["Content-Type"].startswith("text/plain")

    def test_head_is_redirected_like_get(self) -> None:
        guarded = require_trusted_session()(view)

        assert guarded(request_with(None, method="head")).status_code == 302

    def test_binding_and_claims_requirements_apply(self) -> None:
        guarded = require_trusted_session(binding_factors=["device"], claims_bound=True)(view)

        assert guarded(request_with(evidence(factors=("ip",)))).status_code == 302
        assert guarded(request_with(evidence(factors=("device",), claims=False))).status_code == 302
        assert guarded(request_with(evidence(factors=("device",)))).status_code == 200

    def test_login_url_and_field_name_can_be_set(self, settings) -> None:
        custom = require_trusted_session(
            login_url="/sso/start/?tenant=a b", redirect_field_name="return_to"
        )(view)
        bare = require_trusted_session(redirect_field_name=None)(view)
        settings.LOGIN_URL = "/elsewhere/"

        assert custom(request_with(None))["Location"] == (
            "/sso/start/?tenant=a%20b&return_to=/billing/export/%3Fyear%3D2026"
        )
        assert bare(request_with(None))["Location"] == "/elsewhere/"

    def test_the_return_address_is_the_request_path_never_a_parameter(self) -> None:
        guarded = require_trusted_session()(view)

        response = guarded(request_with(None, path="/pay/?next=https://evil.example/"))

        assert response["Location"] == "/login/?next=/pay/%3Fnext%3Dhttps%3A//evil.example/"
        assert response["Location"].startswith("/login/?")

    def test_on_fail_replaces_the_default_and_receives_the_decision(self) -> None:
        seen: list[GateDecision] = []

        def on_fail(request, decision):
            seen.append(decision)
            return HttpResponse(status=401)

        guarded = require_trusted_session(max_age=300, on_fail=on_fail)(view)

        assert (
            guarded(request_with(evidence(established=NOW - 900), method="post")).status_code == 401
        )
        assert seen[0].reason == "recent_login_required" and seen[0].passed is False
        assert guarded(request_with(evidence())).status_code == 200
        assert len(seen) == 1

    def test_an_on_fail_that_returns_no_response_never_runs_the_view(self) -> None:
        calls: list[object] = []

        async def awaited(request, decision):
            return HttpResponse()

        for handler in (lambda request, decision: None, lambda request, decision: True, awaited):
            guarded = require_trusted_session(on_fail=handler)(lambda request: calls.append(1))
            with pytest.raises(SessionConfigurationError, match="on_fail must return"):
                guarded(request_with(None))
        assert calls == []

    def test_async_views_are_guarded_and_stay_async(self) -> None:
        async def async_view(request):
            return HttpResponse("async ran")

        guarded = require_trusted_session(max_age=300)(async_view)

        assert asyncio.iscoroutinefunction(guarded)
        assert asyncio.run(guarded(request_with(evidence()))).content == b"async ran"
        assert asyncio.run(guarded(request_with(None))).status_code == 302

    def test_class_based_views_are_guarded_with_method_decorator(self) -> None:
        @method_decorator(require_trusted_session(max_age=300), name="dispatch")
        class Export(View):
            def get(self, request):
                return HttpResponse("exported")

        assert Export.as_view()(request_with(evidence())).content == b"exported"
        assert Export.as_view()(request_with(evidence(established=NOW - 301))).status_code == 302

    @pytest.mark.parametrize(
        "options",
        [
            {"on_fail": "handler"},
            {"login_url": ""},
            {"login_url": 5},
            {"redirect_field_name": ""},
            {"redirect_field_name": 5},
        ],
    )
    def test_decorator_options_are_validated_when_it_is_applied(self, options) -> None:
        with pytest.raises(SessionConfigurationError):
            require_trusted_session(**options)

    def test_requirement_errors_surface_when_the_decorator_is_built(self) -> None:
        with pytest.raises(ValueError, match="max_age"):
            require_trusted_session(max_age=0)
        with pytest.raises(TypeError, match="decorates a view"):
            require_trusted_session()("view")  # type: ignore[arg-type]


class FakeUser:
    is_authenticated = True
    sub = "user-123"
    email = "test@example.com"


class FakeSession(dict):
    def cycle_key(self):
        pass

    def flush(self):
        self.clear()


class TestWithTheMiddleware:
    def call(self, middleware, session, now):
        request = RequestFactory().get("/billing/export/")
        request.user = FakeUser()
        request.session = session
        request.META["REMOTE_ADDR"] = "10.0.0.1"
        request.META["HTTP_USER_AGENT"] = "TestAgent/1.0"
        with (
            patch("session_armor.adapters.django.session.time.time", return_value=now),
            patch("session_armor.adapters.django.decorators.time.time", return_value=now),
        ):
            return request, middleware(request)

    def test_sudo_mode_expires_and_a_new_login_restores_it(self) -> None:
        guarded = require_trusted_session(max_age=300)(lambda request: HttpResponse("exported"))
        middleware = SessionSecurityMiddleware(guarded)
        session = FakeSession()

        _, first = self.call(middleware, session, 1_000.0)
        _, fresh = self.call(middleware, session, 1_200.0)
        _, stale = self.call(middleware, session, 1_400.0)

        assert first.content == b"exported"
        assert fresh.content == b"exported"
        assert stale.status_code == 302 and stale["Location"].startswith("/login/?next=")
        assert "_sa_started_at" in session  # the session itself is still valid

        request = RequestFactory().get("/login/")
        request.user, request.session = FakeUser(), session
        request.META["REMOTE_ADDR"] = "10.0.0.1"
        request.META["HTTP_USER_AGENT"] = "TestAgent/1.0"
        with patch("session_armor.adapters.django.session.time.time", return_value=1_500.0):
            SessionSecurityMiddleware.establish_on_login(request=request, user=request.user)
        _, again = self.call(middleware, session, 1_501.0)

        assert again.content == b"exported"


def test_the_requirement_does_not_need_django() -> None:
    script = (
        "import sys\n"
        "from session_armor import StepUpRequirement\n"
        "assert not StepUpRequirement(max_age=60).check(None).passed\n"
        "assert 'django' not in sys.modules\n"
    )

    subprocess.run([sys.executable, "-c", script], check=True, timeout=60)  # noqa: S603


def test_the_adapter_imports_while_apps_are_still_loading() -> None:
    script = (
        "import sys\n"
        "from django.conf import settings\n"
        "settings.configure(SECRET_KEY='k' * 32)\n"
        "import session_armor.adapters.django\n"
        "assert 'django.contrib.auth.views' not in sys.modules\n"
        "assert 'django.contrib.auth.models' not in sys.modules\n"
    )

    subprocess.run([sys.executable, "-c", script], check=True, timeout=60)  # noqa: S603


# --- impersonated sessions --------------------------------------------------------------------


def test_an_impersonated_session_meets_nothing_about_how_the_user_authenticated() -> None:
    from session_armor.step_up import IMPERSONATION_NOT_ALLOWED, STEP_UP_REASONS
    from session_armor.testing import trusted_assurance

    impersonated = trusted_assurance("alice", age=5, impersonator="staff-7")
    assert impersonated.impersonated and impersonated.authentication == ()
    assert IMPERSONATION_NOT_ALLOWED in STEP_UP_REASONS

    # Nothing asked about the user: an impersonated session is a session.
    assert StepUpRequirement().check(impersonated).passed
    assert (
        StepUpRequirement(binding_factors=frozenset({"ip"}), claims_bound=True)
        .check(impersonated)
        .passed
    )
    for about_the_user in (
        StepUpRequirement(max_age=300),
        StepUpRequirement(authentication_methods=frozenset({"otp"})),
        StepUpRequirement(max_authentication_age=300),
    ):
        assert about_the_user.check(impersonated).reason == IMPERSONATION_NOT_ALLOWED

    # The user's alone, whatever else is asked.
    assert (
        StepUpRequirement(allow_impersonation=False).check(impersonated).reason
        == IMPERSONATION_NOT_ALLOWED
    )
    # Judged like any session: recent, but it still proved no method.
    allowed = StepUpRequirement(max_age=300, allow_impersonation=True)
    assert allowed.check(impersonated).passed
    assert (
        StepUpRequirement(authentication_methods=frozenset({"otp"}), allow_impersonation=True)
        .check(impersonated)
        .reason
        == "authentication_method_required"
    )
    # None of this touches the user's own session.
    own = trusted_assurance("alice", age=5)
    assert StepUpRequirement(max_age=300, allow_impersonation=False).check(own).passed

    for wrong in (1, "no", 0):
        with pytest.raises(TypeError, match="allow_impersonation"):
            StepUpRequirement(allow_impersonation=wrong)  # type: ignore[arg-type]
