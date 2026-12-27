"""Authentication methods a session has proven: the record, its evidence and step-up."""

from __future__ import annotations

import json
import logging
import time
from unittest.mock import patch

import pytest
from django.contrib.sessions.backends.db import SessionStore
from django.http import HttpResponse
from django.test import RequestFactory

from session_armor import (
    AssuranceStatus,
    ClientContext,
    SessionArmorConfig,
    SessionAssurance,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
    StepUpRequirement,
    authentication,
    step_up,
)
from session_armor.adapters.django import SessionSecurityMiddleware, require_trusted_session
from session_armor.testing import established_session, make_test_guard, trusted_assurance

KEY = "k" * 32
NOW = 1_000_000.0
ALICE = SessionIdentity("user-123", ("user-123", "alice@example.com"))
BOB = SessionIdentity("user-456", ("user-456", "bob@example.com"))
CLIENT = ClientContext(remote_addr="10.0.0.1", user_agent="TestAgent/1.0")


def guard(**options: object) -> SessionGuard:
    return SessionGuard(SessionArmorConfig(state_key=KEY, **options))  # type: ignore[arg-type]


def signed_in(engine: SessionGuard, *methods: str, identity: SessionIdentity = ALICE):
    session: dict[str, object] = {}
    engine.establish(session, identity, CLIENT, now=NOW, authentication_methods=methods)
    return session


def audit_events(caplog, logger="security.audit"):
    events = []
    for record in caplog.records:
        if record.name == logger:
            prefix, _, entry = record.getMessage().partition(" ")
            events.append((record.levelno, prefix, json.loads(entry)))
    return events


# --- method names ---------------------------------------------------------------------------


def test_method_names_are_sorted_and_named_once() -> None:
    assert authentication.method_names(["pwd", "otp", "pwd"]) == ("otp", "pwd")
    assert authentication.method_names(iter(["hwk"])) == ("hwk",)
    assert authentication.method_names(()) == ()
    assert authentication.method_names({"urn:x:one-time.code+v2", "a"}) == (
        "a",
        "urn:x:one-time.code+v2",
    )


@pytest.mark.parametrize(
    "methods",
    [[""], ["PWD"], ["one time"], ["-otp"], ["x" * 65], [1], [None], ["otp\n"], ["mfa", "é"]],
)
def test_a_malformed_method_name_is_refused(methods: list[object]) -> None:
    with pytest.raises(ValueError, match="1 to 64 characters"):
        authentication.method_names(methods)


@pytest.mark.parametrize("methods", ["pwd", b"pwd", {"pwd": 1}, 5, None])
def test_methods_must_be_a_collection_of_names(methods: object) -> None:
    with pytest.raises(TypeError, match="collection of names"):
        authentication.method_names(methods)


def test_the_number_of_methods_is_bounded_and_can_be_required() -> None:
    limit = authentication.MAX_AUTHENTICATION_METHODS
    names = [f"m{index}" for index in range(limit + 1)]

    assert len(authentication.method_names(names[:limit])) == limit
    with pytest.raises(ValueError, match="at most 16"):
        authentication.method_names(names)
    with pytest.raises(ValueError, match="at least one"):
        authentication.method_names([], allow_empty=False)
    full = authentication.recorded((), names[:limit], NOW)
    assert authentication.recorded(full, ["m0"], NOW + 5)[0] == ("m0", NOW + 5)
    with pytest.raises(ValueError, match="at most 16"):
        authentication.recorded(full, ["another"], NOW)


# --- evidence -------------------------------------------------------------------------------


def test_evidence_reports_each_method_with_its_time() -> None:
    assurance = trusted_assurance(age=3_600, authentication={"pwd": 3_600, "otp": 30}, now=NOW)

    assert assurance.authentication == (("otp", NOW - 30), ("pwd", NOW - 3_600))
    assert assurance.authentication_methods == ("otp", "pwd")
    assert assurance.authenticated_at == NOW - 30
    assert assurance.authenticated_with("pwd") == NOW - 3_600
    assert assurance.authenticated_with("hwk") is None
    context = assurance.to_authorization_context()
    assert context["authentication"] == {"otp": NOW - 30, "pwd": NOW - 3_600}
    # A copy for this call: changing it changes neither the evidence nor the next copy.
    context["authentication"]["hwk"] = NOW  # type: ignore[index]
    assert assurance.authentication_methods == ("otp", "pwd")
    assert "hwk" not in assurance.to_authorization_context()["authentication"]  # type: ignore[operator]
    # Evidence stays serializable as it was before the record existed.
    for evidence in (assurance, trusted_assurance(now=NOW), SessionAssurance.unverified("x")):
        json.dumps(dict(evidence.to_authorization_context()))


def test_evidence_without_a_record_says_so() -> None:
    assurance = trusted_assurance(now=NOW)

    assert assurance.authentication == () and assurance.authentication_methods == ()
    assert assurance.authenticated_at is None
    assert dict(assurance.to_authorization_context()["authentication"]) == {}  # type: ignore[call-overload]
    assert dict(
        SessionAssurance.unverified("x").to_authorization_context()["authentication"]  # type: ignore[call-overload]
    ) == {}


@pytest.mark.parametrize(
    ("events", "error"),
    [
        ([("pwd", NOW)], TypeError),  # a list, not a tuple
        ((("pwd", NOW, 1),), TypeError),
        ((["pwd", NOW],), TypeError),
        ((("PWD", NOW),), TypeError),
        (((1, NOW),), TypeError),
        ((("pwd", "now"),), TypeError),
        ((("pwd", True),), TypeError),
        ((("pwd", None),), TypeError),
        ((("pwd", float("nan")),), ValueError),
        ((("pwd", -1.0),), ValueError),
        ((("pwd", NOW), ("otp", NOW)), ValueError),  # not sorted
        ((("pwd", NOW), ("pwd", NOW)), ValueError),
        (tuple((f"m{index:02d}", NOW) for index in range(17)), ValueError),
        ((("pwd", NOW - 101),), ValueError),  # before the session was established
        ((("pwd", NOW + 1),), ValueError),  # after the verification that reports it
    ],
)
def test_malformed_or_impossible_authentication_evidence_is_refused(
    events: object, error: type[Exception]
) -> None:
    with pytest.raises(error):
        SessionAssurance(
            status=AssuranceStatus.TRUSTED,
            reason="validated",
            subject_identifier="user-1",
            session_identifier="session-1",
            established_at=NOW - 100,
            last_activity_at=NOW,
            verified_at=NOW,
            authentication=events,  # type: ignore[arg-type]
        )


def test_unverified_evidence_never_carries_methods() -> None:
    with pytest.raises(ValueError, match="only trusted assurance"):
        SessionAssurance(
            status=AssuranceStatus.UNVERIFIED, reason="x", authentication=(("pwd", NOW),)
        )


def test_the_testing_helper_refuses_a_method_older_than_the_session() -> None:
    for wrong in ({"pwd": 11}, {"pwd": -1}, {"pwd": True}, {"pwd": "5"}):
        with pytest.raises(ValueError, match="between 0 and age"):
            trusted_assurance(age=10, authentication=wrong)  # type: ignore[arg-type]


# --- the requirement ------------------------------------------------------------------------


def with_methods(**seconds_ago: float) -> SessionAssurance:
    return trusted_assurance(age=7_200, authentication=seconds_ago, now=NOW)


def test_a_required_method_must_have_been_proven() -> None:
    requirement = StepUpRequirement(authentication_methods=frozenset({"otp", "pwd"}))

    assert requirement.check(with_methods(pwd=7_200, otp=60), now=NOW).passed
    for assurance in (with_methods(pwd=10), with_methods(otp=10), with_methods()):
        decision = requirement.check(assurance, now=NOW)
        assert decision.reason == step_up.AUTHENTICATION_METHOD_REQUIRED
    assert StepUpRequirement(authentication_methods=["otp"]).authentication_methods == {"otp"}  # type: ignore[arg-type]


def test_each_required_method_must_be_recent_enough() -> None:
    requirement = StepUpRequirement(
        authentication_methods=frozenset({"otp"}), max_authentication_age=300
    )

    assert requirement.check(with_methods(pwd=7_200, otp=300), now=NOW).passed
    stale = requirement.check(with_methods(pwd=10, otp=301), now=NOW)
    assert stale.reason == step_up.RECENT_AUTHENTICATION_REQUIRED
    both = StepUpRequirement(
        authentication_methods=frozenset({"otp", "pwd"}), max_authentication_age=300
    )
    assert both.check(with_methods(pwd=301, otp=5), now=NOW).reason == (
        step_up.RECENT_AUTHENTICATION_REQUIRED
    )
    assert both.check(with_methods(pwd=5, otp=5), now=NOW).passed


def test_an_age_without_methods_is_measured_from_the_latest_authentication() -> None:
    requirement = StepUpRequirement(max_authentication_age=300)

    assert requirement.check(with_methods(pwd=7_200, otp=60), now=NOW).passed
    assert requirement.check(with_methods(pwd=301), now=NOW).reason == (
        step_up.RECENT_AUTHENTICATION_REQUIRED
    )
    # Nothing recorded is not "recent": the session's own age is max_age's business.
    assert requirement.check(trusted_assurance(age=1, now=NOW), now=NOW).reason == (
        step_up.RECENT_AUTHENTICATION_REQUIRED
    )


def test_authentication_in_the_future_or_an_unusable_clock_is_not_recent() -> None:
    requirement = StepUpRequirement(authentication_methods=frozenset({"otp"}), max_authentication_age=300)
    assurance = with_methods(otp=0)

    assert requirement.check(assurance, now=NOW - 60).passed  # within the clock skew
    for clock in (NOW - 61, float("nan"), float("inf"), True, "now"):
        assert requirement.check(assurance, now=clock).reason == (  # type: ignore[arg-type]
            step_up.RECENT_AUTHENTICATION_REQUIRED
        )
    assert StepUpRequirement(max_age=10, max_authentication_age=10).check(
        assurance, now=float("nan")
    ).reason == step_up.RECENT_LOGIN_REQUIRED


def test_requirements_are_checked_in_a_fixed_order_and_listed() -> None:
    requirement = StepUpRequirement(
        max_age=100,
        binding_factors=frozenset({"device"}),
        authentication_methods=frozenset({"otp"}),
        max_authentication_age=100,
    )

    assert requirement.check(with_methods(), now=NOW).reason == step_up.RECENT_LOGIN_REQUIRED
    recent = trusted_assurance(age=50, now=NOW)
    assert requirement.check(recent, now=NOW).reason == step_up.BINDING_FACTOR_REQUIRED
    assert requirement.check(object(), now=NOW).reason == step_up.TRUSTED_SESSION_REQUIRED
    assert step_up.STEP_UP_BY_AUTHENTICATION == {
        "authentication_method_required",
        "recent_authentication_required",
    }
    assert step_up.STEP_UP_BY_AUTHENTICATION < step_up.STEP_UP_REASONS


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ({"max_authentication_age": 0}, ValueError),
        ({"max_authentication_age": float("inf")}, ValueError),
        ({"max_authentication_age": 366 * 86_400 + 1}, ValueError),
        ({"max_authentication_age": True}, TypeError),
        ({"max_authentication_age": "300"}, TypeError),
        ({"authentication_methods": "otp"}, TypeError),
        ({"authentication_methods": ["OTP"]}, ValueError),
        ({"authentication_methods": [f"m{index}" for index in range(17)]}, ValueError),
    ],
)
def test_invalid_authentication_requirements_are_refused(
    options: dict[str, object], error: type[Exception]
) -> None:
    with pytest.raises(error):
        StepUpRequirement(**options)  # type: ignore[arg-type]


# --- the engine -----------------------------------------------------------------------------


def test_sign_in_methods_reach_evidence_with_the_time_of_the_sign_in() -> None:
    engine = guard()
    session = signed_in(engine, "pwd")

    assurance = engine.evaluate(session, ALICE, CLIENT, now=NOW + 60).assurance

    assert assurance.authentication == (("pwd", NOW),)
    assert session["_sa_auth"] == [["pwd", NOW]]
    plain = engine.evaluate(signed_in(engine), ALICE, CLIENT, now=NOW + 1)
    assert plain.ok and plain.assurance.authentication == ()


def test_a_later_method_is_added_and_an_earlier_one_renewed(caplog) -> None:
    engine = guard()
    session = signed_in(engine, "pwd")
    engine.evaluate(session, ALICE, CLIENT, now=NOW + 100)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        engine.record_authentication(session, ALICE, CLIENT, ["otp"], now=NOW + 120)
        engine.record_authentication(session, ALICE, CLIENT, iter(["pwd"]), now=NOW + 130)
    verdict = engine.evaluate(session, ALICE, CLIENT, now=NOW + 140)

    assert verdict.ok
    assert verdict.assurance.authentication == (("otp", NOW + 120), ("pwd", NOW + 130))
    assert verdict.assurance.established_at == NOW  # proving a method is not a new session
    identifier = verdict.assurance.session_identifier
    assert audit_events(caplog) == [
        (
            logging.INFO,
            "AUDIT",
            {
                "event": "session.authentication_recorded",
                "uid": "user-123",
                "sid": identifier[:16],  # type: ignore[index]
                "methods": [method],
            },
        )
        for method in ("otp", "pwd")
    ]


def test_the_record_survives_a_serializer_that_turns_tuples_into_lists() -> None:
    engine = guard()
    session = signed_in(engine, "pwd", "otp")

    restored = json.loads(json.dumps(session))
    verdict = engine.evaluate(restored, ALICE, CLIENT, now=NOW + 1)

    assert verdict.ok and verdict.assurance.authentication_methods == ("otp", "pwd")


def tamper_add_method(session, other):
    session["_sa_auth"] = [["hwk", NOW], *session["_sa_auth"]]


def tamper_rename_method(session, other):
    session["_sa_auth"] = [["hwk", NOW]]


def tamper_move_time(session, other):
    session["_sa_auth"] = [["pwd", NOW + 50]]


def tamper_take_record_of_another_session(session, other):
    session["_sa_auth"], session["_sa_auth_mac"] = other["_sa_auth"], other["_sa_auth_mac"]


def tamper_forge_mac(session, other):
    session["_sa_auth"] = [["otp", NOW], ["pwd", NOW]]
    session["_sa_auth_mac"] = "0" * 64


@pytest.mark.parametrize(
    "tamper",
    [
        tamper_add_method,
        tamper_rename_method,
        tamper_move_time,
        tamper_take_record_of_another_session,
        tamper_forge_mac,
    ],
)
def test_an_altered_or_transplanted_record_ends_the_session(tamper, caplog) -> None:
    engine = guard()
    session = signed_in(engine, "pwd")
    # The same user's other session, which did prove a second method.
    stronger = signed_in(engine, "otp", "pwd")
    tamper(session, stronger)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        verdict = engine.evaluate(session, ALICE, CLIENT, now=NOW + 60)

    assert verdict.violation == "state_integrity_failure" and session == {}
    assert not verdict.assurance.trusted and verdict.assurance.authentication == ()
    assert [entry["reason"] for _, _, entry in audit_events(caplog)] == ["state_integrity_failure"]


def test_a_record_cannot_be_moved_to_another_user() -> None:
    engine = guard()
    bobs = signed_in(engine, "pwd", identity=BOB)
    alices = signed_in(engine, "otp", "pwd")
    # Even with Alice's nonce, the record names its user.
    bobs["_sa_auth"], bobs["_sa_auth_mac"] = alices["_sa_auth"], alices["_sa_auth_mac"]

    assert engine.evaluate(bobs, BOB, CLIENT, now=NOW + 1).violation == "state_integrity_failure"


@pytest.mark.parametrize(
    ("change", "violation"),
    [
        (lambda s: s.pop("_sa_auth_mac"), "partial_security_state"),
        (lambda s: s.pop("_sa_auth"), "partial_security_state"),
        (lambda s: s.update(_sa_auth="pwd"), "invalid_security_state"),
        (lambda s: s.update(_sa_auth=[]), "invalid_security_state"),
        (lambda s: s.update(_sa_auth=[["pwd"]]), "invalid_security_state"),
        (lambda s: s.update(_sa_auth=[["pwd", "now"]]), "invalid_security_state"),
        (lambda s: s.update(_sa_auth=[["pwd", True]]), "invalid_security_state"),
        (lambda s: s.update(_sa_auth=[["PWD", NOW]]), "invalid_security_state"),
        (lambda s: s.update(_sa_auth=[[1, NOW]]), "invalid_security_state"),
        (lambda s: s.update(_sa_auth=[["pwd", NOW], ["otp", NOW]]), "invalid_security_state"),
        (lambda s: s.update(_sa_auth=[["pwd", NOW], ["pwd", NOW]]), "invalid_security_state"),
        (lambda s: s.update(_sa_auth=[[f"m{i:02d}", NOW] for i in range(17)]), "invalid_security_state"),
        (lambda s: s.update(_sa_auth_mac=5), "invalid_security_state"),
    ],
)
def test_a_malformed_record_ends_the_session(change, violation: str) -> None:
    engine = guard()
    session = signed_in(engine, "pwd")
    change(session)

    assert engine.evaluate(session, ALICE, CLIENT, now=NOW + 1).violation == violation


def test_a_method_cannot_predate_its_session_or_come_from_the_future() -> None:
    engine = guard(clock_skew=60)
    early = signed_in(engine, "pwd")
    # A correctly signed record whose time the session does not allow.
    engine._store_authentication(early, ALICE, str(early["_sa_nonce"]), (("pwd", NOW - 61),))
    late = signed_in(engine, "pwd")
    engine._store_authentication(late, ALICE, str(late["_sa_nonce"]), (("pwd", NOW + 200),))
    skewed = signed_in(engine, "pwd")
    engine._store_authentication(skewed, ALICE, str(skewed["_sa_nonce"]), (("pwd", NOW - 60),))

    assert engine.evaluate(early, ALICE, CLIENT, now=NOW + 1).violation == "invalid_security_state"
    assert engine.evaluate(late, ALICE, CLIENT, now=NOW + 1).violation == "future_security_state"
    verdict = engine.evaluate(skewed, ALICE, CLIENT, now=NOW + 1)
    # Within the skew the record is kept, and evidence never predates the session.
    assert verdict.ok and verdict.assurance.authentication == (("pwd", NOW),)


def test_integrity_of_the_record_is_checked_before_any_timeout() -> None:
    engine = guard(idle_timeout=60, absolute_timeout=600)
    session = signed_in(engine, "pwd")
    tamper_add_method(session, None)

    assert engine.evaluate(session, ALICE, CLIENT, now=NOW + 5_000).violation == (
        "state_integrity_failure"
    )


def test_the_record_follows_a_key_rotation() -> None:
    old = guard()
    session = signed_in(old, "pwd")
    rotated = SessionGuard(SessionArmorConfig(state_key="n" * 32, state_key_fallbacks=(KEY,)))
    before = session["_sa_auth_mac"]

    verdict = rotated.evaluate(session, ALICE, CLIENT, now=NOW + 1)

    assert verdict.ok and verdict.assurance.authentication == (("pwd", NOW),)
    assert session["_sa_auth_mac"] != before
    # Re-signed: the retired key is no longer needed.
    alone = SessionGuard(SessionArmorConfig(state_key="n" * 32))
    assert alone.evaluate(session, ALICE, CLIENT, now=NOW + 2).ok
    rotated.record_authentication(signed_in(old, "pwd"), ALICE, CLIENT, ["otp"], now=NOW + 3)


def test_establishing_again_or_signing_out_drops_the_record() -> None:
    engine = guard()
    session = signed_in(engine, "pwd", "otp")

    engine.establish(session, ALICE, CLIENT, now=NOW + 10)
    assert "_sa_auth" not in session and "_sa_auth_mac" not in session
    assert engine.evaluate(session, ALICE, CLIENT, now=NOW + 11).assurance.authentication == ()

    again = signed_in(engine, "pwd")
    engine.sign_out(again, ALICE)
    assert not SessionGuard.has_state(again)


def test_nothing_is_recorded_on_state_that_does_not_verify() -> None:
    engine = guard()
    unbound: dict[str, object] = {}
    other_key = SessionGuard(SessionArmorConfig(state_key="x" * 32))
    foreign = signed_in(other_key, "pwd")
    altered = signed_in(engine, "pwd")
    altered["_sa_started_at"] = NOW + 1
    bad_record = signed_in(engine, "pwd")
    tamper_add_method(bad_record, None)
    half = signed_in(engine, "pwd")
    del half["_sa_auth_mac"]

    for session, identity in (
        (unbound, ALICE),
        (foreign, ALICE),
        (altered, ALICE),
        (signed_in(engine, "pwd"), BOB),
        (bad_record, ALICE),
        (half, ALICE),
    ):
        before = dict(session)
        with pytest.raises(PermissionError, match="verifies"):
            engine.record_authentication(session, identity, CLIENT, ["otp"], now=NOW + 5)
        assert session == before


def test_recording_validates_its_arguments() -> None:
    engine = guard()
    session = signed_in(engine, "pwd")

    with pytest.raises(ValueError, match="at least one"):
        engine.record_authentication(session, ALICE, CLIENT, [], now=NOW)
    with pytest.raises(TypeError):
        engine.record_authentication(session, ALICE, CLIENT, "otp", now=NOW)
    with pytest.raises(TypeError, match="SessionIdentity"):
        engine.record_authentication(session, "user-123", CLIENT, ["otp"], now=NOW)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="ClientContext"):
        engine.record_authentication(session, ALICE, None, ["otp"], now=NOW)  # type: ignore[arg-type]
    for clock in (float("nan"), float("inf"), -1.0, True, "now"):
        with pytest.raises(ValueError, match="finite"):
            engine.record_authentication(session, ALICE, CLIENT, ["otp"], now=clock)  # type: ignore[arg-type]
    assert session["_sa_auth"] == [["pwd", NOW]]
    with pytest.raises(ValueError, match="1 to 64"):
        engine.establish({}, ALICE, CLIENT, now=NOW, authentication_methods=["PWD"])
    full = signed_in(engine, *[f"m{index}" for index in range(16)])
    with pytest.raises(ValueError, match="at most 16"):
        engine.record_authentication(full, ALICE, CLIENT, ["one-more"], now=NOW + 1)
    assert engine.evaluate(full, ALICE, CLIENT, now=NOW + 2).ok


def test_the_record_does_not_change_the_session_identifier_or_its_registry_record() -> None:
    from session_armor import InMemorySessionRegistry

    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True),
        registry=InMemorySessionRegistry(),
    )
    session = signed_in(engine, "pwd")
    before = engine.session_identifier(session, ALICE)

    engine.record_authentication(session, ALICE, CLIENT, ["otp"], now=NOW + 5)

    assert engine.session_identifier(session, ALICE) == before
    assert [record.session_identifier for record in engine.sessions("user-123", now=NOW + 6)] == [
        before
    ]
    assert engine.evaluate(session, ALICE, CLIENT, now=NOW + 6).ok


def test_the_testing_helpers_establish_with_methods() -> None:
    engine = make_test_guard()
    session = established_session(engine, authentication_methods=["pwd"], now=NOW)

    verdict = engine.evaluate(
        session,
        SessionIdentity("user-1"),
        ClientContext(remote_addr="127.0.0.1", user_agent="test-client"),
        now=NOW + 1,
    )

    assert verdict.assurance.authentication == (("pwd", NOW),)


# --- Django ---------------------------------------------------------------------------------


class User:
    is_authenticated = True

    def __init__(self, sub="user-123", email="test@example.com"):
        self.sub = sub
        self.email = email


def ok_response(_request):
    return HttpResponse("OK")


def django_request(session=None, *, method="get", path="/pay/"):
    request = getattr(RequestFactory(), method)(path)
    request.user = User()
    request.session = SessionStore() if session is None else session
    request.META["REMOTE_ADDR"] = "10.0.0.1"
    request.META["HTTP_USER_AGENT"] = "TestAgent/1.0"
    return request


def at(moment: float):
    return patch("session_armor.adapters.django.session.time.time", return_value=moment)


def django_sign_in(middleware, *methods: str):
    login = django_request()
    with at(NOW):
        middleware.establish(login, authentication_methods=methods)
    login.session.save()
    return login.session.session_key


def verified_request(middleware, key: str, moment: float, **options):
    request = django_request(SessionStore(session_key=key), **options)
    with at(moment):
        response = middleware(request)
    return request, response


@pytest.mark.django_db
def test_django_records_the_methods_of_a_sign_in() -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    key = django_sign_in(middleware, "pwd")

    request, response = verified_request(middleware, key, NOW + 30)

    assert response.status_code == 200
    assert request.session_assurance.authentication == (("pwd", NOW),)


@pytest.mark.django_db
def test_django_asks_the_hook_when_establish_is_not_told() -> None:
    class Hooked(SessionSecurityMiddleware):
        def get_authentication_methods(self, request, user):
            return ["pwd", "otp"] if user.email.startswith("test") else []

    middleware = Hooked(ok_response)
    login = django_request()
    with at(NOW):
        Hooked.establish_on_login(request=login, user=login.user)
    login.session.save()
    explicit = django_request()
    with at(NOW):
        middleware.establish(explicit, authentication_methods=["hwk"])
    explicit.session.save()

    hooked, _ = verified_request(middleware, login.session.session_key, NOW + 1)
    told, _ = verified_request(middleware, explicit.session.session_key, NOW + 1)
    first_use, _ = verified_request(middleware, SessionStore().session_key or "", NOW + 1)

    assert hooked.session_assurance.authentication_methods == ("otp", "pwd")
    assert told.session_assurance.authentication_methods == ("hwk",)
    # A session bound on its first request was never told how the user signed in.
    assert first_use.session_assurance.authentication == ()
    with pytest.raises(ValueError, match="1 to 64"):
        middleware.establish(django_request(), authentication_methods=["PWD"])


@pytest.mark.django_db
def test_django_step_up_records_cycles_the_key_and_reissues_evidence(caplog) -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    key = django_sign_in(middleware, "pwd")
    request, _ = verified_request(middleware, key, NOW + 100)
    identifier = request.session_assurance.session_identifier

    with caplog.at_level(logging.INFO, logger="security.audit"), at(NOW + 101):
        evidence = middleware.record_authentication(request, ["otp"])
    request.session.save()

    assert evidence is request.session_assurance and evidence.trusted
    assert evidence.reason == "authentication_recorded"
    assert evidence.authentication == (("otp", NOW + 101), ("pwd", NOW))
    assert evidence.session_identifier == identifier
    # A session that gained privileges gets a new key; the old one is gone.
    assert request.session.session_key != key
    assert not SessionStore(session_key=key).exists(key)
    assert audit_events(caplog) == [
        (
            logging.INFO,
            "AUDIT",
            {
                "event": "session.authentication_recorded",
                "uid": "user-123",
                "sid": identifier[:16],
                "methods": ["otp"],
            },
        )
    ]
    later, response = verified_request(middleware, request.session.session_key, NOW + 200)
    assert response.status_code == 200
    assert later.session_assurance.authentication == (("otp", NOW + 101), ("pwd", NOW))


@pytest.mark.django_db
def test_django_records_nothing_for_a_request_that_is_not_verified() -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    key = django_sign_in(middleware, "pwd")
    unevaluated = django_request(SessionStore(session_key=key))
    request, _ = verified_request(middleware, key, NOW + 1)
    request.META["HTTP_USER_AGENT"] = "Other/2.0"  # no longer the bound client

    for candidate in (unevaluated, request):
        before = dict(candidate.session.items())
        with pytest.raises(PermissionError, match="verified session"), at(NOW + 2):
            middleware.record_authentication(candidate, ["otp"])
        assert dict(candidate.session.items()) == before
    assert not request.session_assurance.trusted
    with pytest.raises(ValueError, match="at least one"):
        middleware.record_authentication(request, [])


@pytest.mark.django_db
def test_django_ends_a_session_whose_record_was_altered() -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    key = django_sign_in(middleware, "pwd")
    store = SessionStore(session_key=key)
    store["_sa_auth"] = [["otp", NOW], ["pwd", NOW]]
    store.save()

    request, response = verified_request(middleware, key, NOW + 1)

    assert response.status_code == 302
    assert request.session_assurance.reason == "state_integrity_failure"
    partial = django_sign_in(middleware, "pwd")
    store = SessionStore(session_key=partial)
    del store["_sa_auth_mac"]
    store.save()
    assert verified_request(middleware, partial, NOW + 1)[0].session_assurance.reason == (
        "partial_security_state"
    )


@pytest.mark.django_db
def test_django_record_follows_a_key_rotation(settings) -> None:
    settings.SESSION_ARMOR_STATE_KEY = "retired-state-key-0123456789"
    middleware = SessionSecurityMiddleware(ok_response)
    key = django_sign_in(middleware, "pwd")
    settings.SESSION_ARMOR_STATE_KEY_FALLBACKS = ["retired-state-key-0123456789"]
    settings.SESSION_ARMOR_STATE_KEY = "current-state-key-0123456789"

    request, response = verified_request(middleware, key, NOW + 1)
    request.session.save()
    settings.SESSION_ARMOR_STATE_KEY_FALLBACKS = []
    again, _ = verified_request(middleware, key, NOW + 2)

    assert response.status_code == 200
    assert request.session_assurance.authentication == (("pwd", NOW),)
    assert again.session_assurance.trusted


@require_trusted_session(
    authentication_methods=["otp"], max_authentication_age=300, step_up_url="/verify/"
)
def pay(request):
    return HttpResponse("paid")


@pytest.mark.django_db
def test_the_django_decorator_sends_a_signed_in_user_to_the_step_up_page() -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    key = django_sign_in(middleware, "pwd")
    request, _ = verified_request(middleware, key, NOW + 10, path="/pay/?amount=5")

    with patch("session_armor.adapters.django.decorators.time.time", return_value=NOW + 10):
        redirected = pay(request)
        posted, _ = verified_request(middleware, key, NOW + 10, method="post")
        refused = pay(posted)

    assert redirected.status_code == 302
    assert redirected["Location"] == "/verify/?next=/pay/%3Famount%3D5"
    assert refused.status_code == 403
    assert refused.content == b"Additional authentication required."

    with at(NOW + 20):
        middleware.record_authentication(request, ["otp"])
    with patch("session_armor.adapters.django.decorators.time.time", return_value=NOW + 21):
        assert pay(request).content == b"paid"
    # The method ages; the session does not have to end for it to be asked again.
    request.session.save()
    later, _ = verified_request(middleware, request.session.session_key, NOW + 400)
    with patch("session_armor.adapters.django.decorators.time.time", return_value=NOW + 400):
        assert pay(later)["Location"] == "/verify/?next=/pay/"


@pytest.mark.django_db
def test_without_a_step_up_page_the_login_page_is_used_and_other_reasons_keep_it() -> None:
    @require_trusted_session(authentication_methods=["otp"])
    def no_page(request):
        return HttpResponse("ok")

    @require_trusted_session(max_age=5, authentication_methods=["otp"], step_up_url="/verify/")
    def recent(request):
        return HttpResponse("ok")

    middleware = SessionSecurityMiddleware(ok_response)
    request, _ = verified_request(middleware, django_sign_in(middleware, "pwd"), NOW + 60)

    with patch("session_armor.adapters.django.decorators.time.time", return_value=NOW + 60):
        assert no_page(request)["Location"].startswith("/login/?next=")
        # Too old a sign-in is cleared by signing in, not by the step-up page.
        assert recent(request)["Location"].startswith("/login/?next=")
    for wrong in ("", 5):
        with pytest.raises(SessionConfigurationError, match="step_up_url"):
            require_trusted_session(step_up_url=wrong)  # type: ignore[arg-type]


def test_the_django_test_helper_signs_in_with_methods(client, django_user_model) -> None:
    from session_armor.adapters.django.testing import force_login

    user = django_user_model.objects.create_user("alice", password="x")
    force_login(client, user, authentication_methods=["pwd", "otp"])

    stored = client.session["_sa_auth"]

    assert [name for name, _when in stored] == ["otp", "pwd"]
    assert abs(stored[0][1] - time.time()) < 60


@pytest.mark.django_db
def test_django_refuses_a_record_whose_time_the_session_does_not_allow() -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    key = django_sign_in(middleware, "pwd")
    forged = django_request(SessionStore(session_key=key))
    # Correctly signed, as only a holder of the state key could, but in the future.
    middleware._store_authentication(
        forged, forged.user, forged.session["_sa_nonce"], (("pwd", NOW + 500),)
    )
    forged.session.save()

    request, response = verified_request(middleware, key, NOW + 1)

    assert response.status_code == 302
    assert request.session_assurance.reason == "future_security_state"


@pytest.mark.django_db
def test_the_django_helper_records_for_the_signed_in_user() -> None:
    from session_armor.adapters.django import sessions

    middleware = SessionSecurityMiddleware(ok_response)
    request, _ = verified_request(middleware, django_sign_in(middleware, "pwd"), NOW + 1)

    with at(NOW + 2):
        evidence = sessions.record_authentication(request, ["otp"])

    assert evidence.authentication_methods == ("otp", "pwd")
    with pytest.raises(TypeError, match="SessionSecurityMiddleware"):
        sessions.record_authentication(request, ["otp"], middleware=object)  # type: ignore[arg-type]


@pytest.mark.django_db
def test_a_failing_audit_log_is_reported_and_does_not_undo_the_record(caplog) -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    request, _ = verified_request(middleware, django_sign_in(middleware, "pwd"), NOW + 1)

    with (
        caplog.at_level(logging.INFO, logger="security.audit"),
        patch(
            "session_armor.adapters.django.session.sanitize_for_log",
            side_effect=ValueError("x"),
        ),
        at(NOW + 2),
    ):
        evidence = middleware.record_authentication(request, ["otp"])

    assert evidence.authentication_methods == ("otp", "pwd")
    assert [record.levelno for record in caplog.records] == [logging.CRITICAL]
    assert "recording an authentication" in caplog.records[0].getMessage()


@pytest.mark.django_db
def test_evidence_that_cannot_be_reissued_after_recording_is_not_returned_as_trusted() -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    request, _ = verified_request(middleware, django_sign_in(middleware, "pwd"), NOW + 1)
    real = middleware._reissue_assurance
    calls = []

    def second_fails(*args, **kwargs):
        calls.append(args)
        return real(*args, **kwargs) if len(calls) == 1 else None

    with patch.object(middleware, "_reissue_assurance", side_effect=second_fails), at(NOW + 2):
        with pytest.raises(PermissionError, match="verified session"):
            middleware.record_authentication(request, ["otp"])


@pytest.mark.django_db
def test_a_recorded_authentication_is_sealed_when_a_signing_key_is_set(caplog, settings) -> None:
    from session_armor import verify_audit_log
    from session_armor.adapters.django import utils as armor_utils

    settings.SESSION_ARMOR_AUDIT_SIGNING_KEY = b"s" * 32
    armor_utils._sealer_for.cache_clear()
    try:
        middleware = SessionSecurityMiddleware(ok_response)
        request, _ = verified_request(middleware, django_sign_in(middleware, "pwd"), NOW + 1)
        # Dropped by the logger's level: it must not use an event number.
        with caplog.at_level(logging.WARNING, logger="security.audit"), at(NOW + 2):
            middleware.record_authentication(request, ["sms"])
        with caplog.at_level(logging.INFO, logger="security.audit"), at(NOW + 3):
            middleware.record_authentication(request, ["otp"])
        lines = [record.getMessage() for record in caplog.records if record.name == "security.audit"]

        assert len(lines) == 1
        (_level, _prefix, entry) = audit_events(caplog)[0]
        assert (entry["seq"], entry["methods"]) == (1, ["otp"])
        assert verify_audit_log(lines, b"s" * 32, chains_start_at_one=True).ok
        assert not verify_audit_log([lines[0].replace('"otp"', '"hwk"')], b"s" * 32).ok
    finally:
        armor_utils._sealer_for.cache_clear()


@pytest.mark.django_db
def test_django_signing_in_again_starts_a_new_record() -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    request, _ = verified_request(middleware, django_sign_in(middleware, "pwd", "otp"), NOW + 1)

    with at(NOW + 10):
        middleware.establish(request)
        assert "_sa_auth" not in request.session and "_sa_auth_mac" not in request.session
        middleware.establish(request, authentication_methods=["hwk"])
    request.session.save()
    again, response = verified_request(middleware, request.session.session_key, NOW + 11)

    assert response.status_code == 200
    assert again.session_assurance.authentication == (("hwk", NOW + 10),)


@pytest.mark.parametrize(
    "spoil",
    [
        lambda engine, session: NOW + 30_000,  # past the absolute timeout
        lambda engine, session: NOW + 2_000,  # past the idle timeout
    ],
)
def test_the_engine_records_nothing_on_a_session_that_timed_out(spoil, caplog) -> None:
    engine = guard()
    session = signed_in(engine, "pwd")
    before = dict(session)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        with pytest.raises(PermissionError, match="verifies"):
            engine.record_authentication(
                session, ALICE, CLIENT, ["otp"], now=spoil(engine, session)
            )

    assert session == before and audit_events(caplog) == []


def test_the_engine_records_nothing_for_another_client_changed_claims_or_a_revoked_session() -> None:
    from session_armor import InMemorySessionRegistry

    engine = guard()
    session = signed_in(engine, "pwd")
    elsewhere = ClientContext(remote_addr="203.0.113.9", user_agent="TestAgent/1.0")
    renamed = SessionIdentity("user-123", ("user-123", "mallory@example.com"))
    revoking = SessionGuard(
        SessionArmorConfig(state_key=KEY), sessions_valid_after=lambda _identity: NOW + 1
    )
    failing = SessionGuard(
        SessionArmorConfig(state_key=KEY), sessions_valid_after=lambda _identity: 1 / 0
    )
    registered = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True),
        registry=InMemorySessionRegistry(),
    )
    ended = signed_in(registered, "pwd")
    registered.end_all_sessions("user-123")

    for engine_, session_, identity, client in (
        (engine, session, ALICE, elsewhere),
        (engine, session, renamed, CLIENT),
        (revoking, session, ALICE, CLIENT),
        (failing, session, ALICE, CLIENT),
        (registered, ended, ALICE, CLIENT),
    ):
        before = dict(session_)
        with pytest.raises(PermissionError, match="verifies"):
            engine_.record_authentication(session_, identity, client, ["otp"], now=NOW + 5)
        assert session_ == before


@pytest.mark.django_db
def test_django_puts_the_record_back_when_the_session_stops_verifying_meanwhile(caplog) -> None:
    revoked_after: list[float] = []

    class Revocable(SessionSecurityMiddleware):
        def get_sessions_valid_after(self, user):
            return revoked_after[0] if revoked_after else None

    middleware = Revocable(ok_response)
    request, _ = verified_request(middleware, django_sign_in(middleware, "pwd"), NOW + 1)
    key = request.session.session_key
    real = middleware._store_authentication

    def store_then_revoke(*args, **kwargs):
        real(*args, **kwargs)
        revoked_after.append(NOW + 2)  # every session of the user is revoked now

    with (
        caplog.at_level(logging.INFO, logger="security.audit"),
        patch.object(middleware, "_store_authentication", side_effect=store_then_revoke),
        at(NOW + 2),
        pytest.raises(PermissionError, match="verified session"),
    ):
        middleware.record_authentication(request, ["otp"])

    assert request.session["_sa_auth"] == [["pwd", NOW]]
    assert request.session.session_key == key  # nothing was gained, so no new key
    assert audit_events(caplog) == []
    assert not request.session_assurance.trusted

    fresh = Revocable(ok_response)
    revoked_after.clear()
    plain, _ = verified_request(fresh, django_sign_in(fresh), NOW + 1)
    with (
        patch.object(fresh, "_store_authentication", side_effect=store_then_revoke_for(fresh, revoked_after)),
        at(NOW + 2),
        pytest.raises(PermissionError),
    ):
        fresh.record_authentication(plain, ["otp"])
    assert "_sa_auth" not in plain.session and "_sa_auth_mac" not in plain.session


def store_then_revoke_for(middleware, revoked_after):
    real = middleware._store_authentication

    def store(*args, **kwargs):
        real(*args, **kwargs)
        revoked_after.append(NOW + 2)

    return store


@pytest.mark.django_db
def test_django_rebaseline_keeps_the_record_unless_the_subject_changed() -> None:
    middleware = SessionSecurityMiddleware(ok_response)
    request, _ = verified_request(middleware, django_sign_in(middleware, "pwd"), NOW + 1)

    request.user.email = "new@example.com"  # a critical claim, not the subject
    middleware.rebaseline_claims(request)
    with at(NOW + 2):
        assert middleware(request).status_code == 200
    assert request.session_assurance.authentication_methods == ("pwd",)

    request.user = User(sub="user-999", email="new@example.com")
    middleware.rebaseline_claims(request)
    assert "_sa_auth" not in request.session and "_sa_auth_mac" not in request.session
    with at(NOW + 3):
        assert middleware(request).status_code == 200
    # The record named the old subject: the methods are proven again.
    assert request.session_assurance.trusted
    assert request.session_assurance.authentication == ()

    plain, _ = verified_request(middleware, django_sign_in(middleware), NOW + 1)
    middleware.rebaseline_claims(plain)
    half = django_request(SessionStore(session_key=django_sign_in(middleware, "pwd")))
    del half.session["_sa_auth_mac"]
    middleware.rebaseline_claims(half)
    assert "_sa_auth" not in half.session


def test_a_string_is_not_split_into_one_letter_methods() -> None:
    from session_armor.adapters.flask import FlaskSessionArmor
    from session_armor.adapters.starlette import require_trusted_session as starlette_require

    armor = FlaskSessionArmor(guard(), identity_resolver=lambda: None)
    for build in (
        lambda: require_trusted_session(authentication_methods="otp"),  # type: ignore[arg-type]
        lambda: starlette_require(authentication_methods="otp"),  # type: ignore[arg-type]
        lambda: armor.require_trusted_session(authentication_methods="otp"),  # type: ignore[arg-type]
    ):
        with pytest.raises(TypeError, match="collection of names"):
            build()
