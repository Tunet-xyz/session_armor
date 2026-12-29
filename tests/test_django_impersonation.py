"""Impersonation in the Django adapter."""

from __future__ import annotations

import json
import logging
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in
from django.http import HttpResponse
from django.test import Client, RequestFactory, override_settings

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor import impersonation as grants
from session_armor.adapters.django import SessionSecurityMiddleware, checks, sessions
from session_armor.adapters.django.decorators import require_trusted_session
from session_armor.adapters.django.session import _session_book
from session_armor.adapters.django.testing import force_login
from session_armor.registry import InMemorySessionRegistry

KEY = "k" * 32
NOW = 1_000_000.0
DESK = {"ip": "10.0.0.9", "agent": "Desk/1.0"}


class FakeUser:
    is_authenticated = True

    def __init__(self, sub: str) -> None:
        self.sub = sub
        self.email = f"{sub}@example.com"


class FakeSession(dict):
    flushed = 0

    def cycle_key(self) -> None:
        self["_cycled"] = self.get("_cycled", 0) + 1

    def flush(self) -> None:
        self.clear()
        self.flushed += 1


STAFF, ALICE, BOB = FakeUser("staff-7"), FakeUser("alice"), FakeUser("bob")


@pytest.fixture(autouse=True)
def _directory(monkeypatch):
    """The fake users are in no database: they are found here, anyone else as usual."""

    people = {user.sub: user for user in (STAFF, ALICE, BOB)}
    default = SessionSecurityMiddleware.get_impersonator

    def lookup(self, actor):
        return people.get(actor) or default(self, actor)

    monkeypatch.setattr(SessionSecurityMiddleware, "get_impersonator", lookup)


@pytest.fixture(autouse=True)
def _settings():
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY, SESSION_ARMOR_REQUIRE_ESTABLISH=True):
        yield


@pytest.fixture
def registry():
    store = InMemorySessionRegistry()
    with override_settings(SESSION_ARMOR_REGISTRY=store):
        yield store


def ok(_request):
    return HttpResponse("OK")


def at(now: float):
    return patch("session_armor.adapters.django.session.time.time", return_value=now)


def request_for(user, session, *, ip: str = "10.0.0.9", agent: str = "Desk/1.0"):
    request = RequestFactory().get("/")
    request.user = user
    request.session = session
    request.META["REMOTE_ADDR"] = ip
    request.META["HTTP_USER_AGENT"] = agent
    return request


def sign_in(user, *, now: float = NOW, methods=("otp", "pwd"), **client) -> FakeSession:
    request = request_for(user, FakeSession(), **client)
    with at(now):
        SessionSecurityMiddleware(ok).establish(request, authentication_methods=methods)
    return request.session


def visit(user, session, *, now: float, **client):
    """One request through the middleware: the request, with its evidence, and the response."""

    request = request_for(user, session, **client)
    with at(now):
        response = SessionSecurityMiddleware(ok)(request)
    return request, response


def impersonating(*, now: float = NOW + 10, **options) -> FakeSession:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=now)
    with at(now), sessions.impersonate(request, ALICE, reason="ticket 4711", **options):
        request.user = ALICE  # what login() does
    return session


def audit(caplog) -> list[dict]:
    return [
        json.loads(record.getMessage().split(" ", 1)[1])
        for record in caplog.records
        if record.name == "security.audit"
    ]


# --- what an impersonated session is ----------------------------------------------------------


def test_the_session_becomes_the_users_and_names_the_actor(caplog) -> None:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 10)
    cycled = session.get("_cycled", 0)

    with (
        caplog.at_level(logging.INFO, logger="security.audit"),
        at(NOW + 10),
        sessions.impersonate(request, ALICE, reason="ticket 4711"),
    ):
        request.user = ALICE

    # Already in this request, for whatever runs after the switch.
    now = request.session_assurance
    assert (now.subject_identifier, now.impersonator, now.reason) == (
        "alice",
        "staff-7",
        "impersonation_started",
    )
    assert sessions.impersonator(request) == "staff-7"
    assert session["_cycled"] == cycled + 1
    (event,) = audit(caplog)
    assert (event["event"], event["uid"], event["actor"], event["why"]) == (
        "session.impersonation_started",
        "alice",
        "staff-7",
        "ticket 4711",
    )
    assert event["expires_at"] == int(NOW + 910) and event["ip_hash"]

    later, response = visit(ALICE, session, now=NOW + 20)
    assert response.status_code == 200
    evidence = later.session_assurance
    assert evidence.trusted and evidence.impersonator == "staff-7"
    assert evidence.impersonation_expires_at == NOW + 910
    assert evidence.authentication == () and evidence.established_at == NOW + 10
    # It is not the actor's session any more.
    assert visit(STAFF, dict_copy(session), now=NOW + 20)[1].status_code == 302


def dict_copy(session: FakeSession) -> FakeSession:
    return FakeSession(session)


def test_the_helper_reads_none_without_impersonation() -> None:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 1)

    assert sessions.impersonator(request) is None
    assert sessions.impersonator(RequestFactory().get("/")) is None


def test_it_expires_and_the_termination_names_the_actor(caplog) -> None:
    session = impersonating()

    assert visit(ALICE, session, now=NOW + 909)[1].status_code == 200
    with caplog.at_level(logging.INFO, logger="security.audit"):
        request, response = visit(ALICE, session, now=NOW + 910)

    assert response.status_code == 302 and session == {}
    assert request.session_assurance.reason == "impersonation_expired"
    (event,) = audit(caplog)
    assert (event["event"], event["reason"], event["uid"], event["actor"]) == (
        "session.terminated",
        "impersonation_expired",
        "alice",
        "staff-7",
    )


def test_the_lifetime_comes_from_the_setting_and_can_only_be_shortened() -> None:
    with override_settings(SESSION_ARMOR_IMPERSONATION_LIFETIME=600):
        session = impersonating(lifetime=60)
        assert visit(ALICE, session, now=NOW + 69)[1].status_code == 200
        assert visit(ALICE, session, now=NOW + 70)[1].status_code == 302

        staff = sign_in(STAFF)
        request, _ = visit(STAFF, staff, now=NOW + 10)
        with (
            pytest.raises(ValueError, match="lifetime"),
            sessions.impersonate(request, ALICE, reason="x", lifetime=601),
        ):
            raise AssertionError("the block must not run")
        assert visit(STAFF, staff, now=NOW + 11)[1].status_code == 200

    with override_settings(SESSION_ARMOR_IMPERSONATION_LIFETIME=0):
        errors = [m for m in checks.check_configuration() if m.id == "session_armor.E001"]
        assert len(errors) == 1 and "SESSION_ARMOR_IMPERSONATION_LIFETIME" in str(errors[0].msg)


def test_no_authentication_is_recorded_while_impersonating() -> None:
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)

    with at(NOW + 21), pytest.raises(PermissionError, match="records no authentication"):
        sessions.record_authentication(request, ["otp"])
    assert visit(ALICE, session, now=NOW + 22)[0].session_assurance.authentication == ()


def test_a_login_inside_the_block_establishes_nothing_of_its_own(registry) -> None:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 10)

    with at(NOW + 10), sessions.impersonate(request, ALICE, reason="ticket 4711"):
        request.user = ALICE
        # What user_logged_in would trigger with establish_on_login connected.
        SessionSecurityMiddleware.establish_on_login(request=request, user=ALICE)

    assert visit(ALICE, session, now=NOW + 20)[0].session_assurance.impersonator == "staff-7"
    # No session was registered for the user.
    assert list(registry.records("alice")) == []


# --- ending it --------------------------------------------------------------------------------


def test_ending_it_returns_the_actors_session_as_it_was(caplog) -> None:
    session = sign_in(STAFF)
    before, _ = visit(STAFF, session, now=NOW + 5)
    with at(NOW + 10), sessions.impersonate(before, ALICE, reason="ticket 4711"):
        before.user = ALICE
    request, _ = visit(ALICE, session, now=NOW + 100)

    with (
        caplog.at_level(logging.INFO, logger="security.audit"),
        at(NOW + 100),
        sessions.end_impersonation(request, STAFF),
    ):
        request.user = STAFF

    back = request.session_assurance
    assert (back.subject_identifier, back.impersonator, back.reason) == (
        "staff-7",
        None,
        "impersonation_ended",
    )
    assert back.established_at == NOW
    assert back.authentication == (("otp", NOW), ("pwd", NOW))
    (event,) = audit(caplog)
    assert (event["event"], event["uid"], event["actor"]) == (
        "session.impersonation_ended",
        "alice",
        "staff-7",
    )
    assert visit(STAFF, session, now=NOW + 101)[1].status_code == 200
    assert grants.STATE_KEY not in session


def test_the_actor_does_not_come_back_to_a_session_that_is_over(caplog) -> None:
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)
    # The same person, but a claim their own session was bound to has changed.
    moved = FakeUser("staff-7")
    moved.email = "staff-7@elsewhere.example"

    with (
        caplog.at_level(logging.INFO, logger="security.audit"),
        at(NOW + 30),
        pytest.raises(PermissionError, match="sign in again"),
        sessions.end_impersonation(request, moved),
    ):
        request.user = moved

    assert session == {} and request.session_assurance.reason == "claim_drift"
    assert [(event["event"], event.get("reason")) for event in audit(caplog)] == [
        ("session.impersonation_ended", None),
        ("session.terminated", "claim_drift"),
    ]


def test_an_expired_impersonation_cannot_be_ended_into_the_actors_session() -> None:
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)

    with (
        at(NOW + 5_000),
        pytest.raises(PermissionError),
        sessions.end_impersonation(request, STAFF),
    ):
        raise AssertionError("the block must not run")
    assert not request.session_assurance.trusted


def test_only_the_named_actor_ends_it_and_only_an_impersonated_session_has_an_end() -> None:
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)
    kept = dict(session)

    with at(NOW + 21), pytest.raises(PermissionError), sessions.end_impersonation(request, BOB):
        raise AssertionError("the block must not run")
    assert dict(session) == kept

    own = sign_in(STAFF)
    plain, _ = visit(STAFF, own, now=NOW + 20)
    with at(NOW + 21), pytest.raises(PermissionError), sessions.end_impersonation(plain, STAFF):
        raise AssertionError("the block must not run")


# --- starting it ------------------------------------------------------------------------------


def test_it_starts_only_from_the_actors_own_verified_session() -> None:
    # A request the middleware did not verify.
    unverified = request_for(STAFF, sign_in(STAFF))
    with pytest.raises(PermissionError), sessions.impersonate(unverified, ALICE, reason="x"):
        raise AssertionError("the block must not run")

    # An impersonated session cannot impersonate.
    session = impersonating()
    nested, _ = visit(ALICE, session, now=NOW + 20)
    with (
        at(NOW + 21),
        pytest.raises(PermissionError),
        sessions.impersonate(nested, BOB, reason="deeper"),
    ):
        raise AssertionError("the block must not run")
    assert visit(ALICE, session, now=NOW + 22)[0].session_assurance.impersonator == "staff-7"


def test_nobody_impersonates_themselves_and_a_reason_is_required() -> None:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 1)

    with (
        pytest.raises(ValueError, match="themselves"),
        sessions.impersonate(request, FakeUser("staff-7"), reason="x"),
    ):
        raise AssertionError("the block must not run")
    for wrong in ("", "  ", "x" * 201, "two\nlines"):
        with (
            pytest.raises(ValueError, match="reason"),
            sessions.impersonate(request, ALICE, reason=wrong),
        ):
            raise AssertionError("the block must not run")
    assert visit(STAFF, session, now=NOW + 2)[1].status_code == 200


def test_a_block_that_fails_ends_the_session(registry) -> None:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 10)

    with pytest.raises(RuntimeError, match="the login failed"), at(NOW + 10):
        with sessions.impersonate(request, ALICE, reason="x"):
            request.user = ALICE
            raise RuntimeError("the login failed")

    # Neither the actor's session nor a session of the user that nobody marked.
    assert session == {} and session.flushed == 1
    assert request.session_assurance.reason == "impersonation_failed"
    assert list(registry.records("staff-7")) == []


def test_a_block_that_signs_in_nobody_or_someone_else_ends_the_session() -> None:
    for after in (STAFF, BOB):
        session = sign_in(STAFF)
        request, _ = visit(STAFF, session, now=NOW + 10)

        with (
            pytest.raises(SessionConfigurationError, match="must sign the session in"),
            at(NOW + 10),
        ):
            with sessions.impersonate(request, ALICE, reason="x"):
                request.user = after

        assert session == {}


# --- step-up and the registry -----------------------------------------------------------------


def test_a_recent_login_requirement_is_not_met_by_a_fresh_impersonation() -> None:
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)

    @require_trusted_session(max_age=300)
    def change_password(_request):
        return HttpResponse("changed")

    @require_trusted_session()
    def profile(_request):
        return HttpResponse("profile")

    @require_trusted_session(allow_impersonation=False)
    def delete_account(_request):
        return HttpResponse("deleted")

    @require_trusted_session(max_age=300, allow_impersonation=True)
    def support_tool(_request):
        return HttpResponse("tool")

    with patch("session_armor.adapters.django.decorators.time.time", return_value=NOW + 20):
        refused = change_password(request)
        assert refused.status_code == 403
        assert refused.content == b"Not available while impersonating."
        assert profile(request).content == b"profile"
        assert delete_account(request).status_code == 403
        assert support_tool(request).content == b"tool"


def test_with_a_registry_it_lives_on_the_actors_record(registry) -> None:
    with override_settings(SESSION_ARMOR_MAX_SESSIONS=1):
        users = sign_in(ALICE, ip="10.0.0.1", agent="Laptop/1.0")
        session = impersonating()

        # The user's one allowed session is untouched.
        assert (
            visit(ALICE, users, now=NOW + 20, ip="10.0.0.1", agent="Laptop/1.0")[1].status_code
            == 200
        )
        assert len(registry.records("alice")) == 1 and len(registry.records("staff-7")) == 1
        assert visit(ALICE, session, now=NOW + 20)[1].status_code == 200

        # Left alone only when asked: see the tests of ending a user's sessions.
        assert sessions.end_all_sessions(ALICE, end_impersonations=False) == 1
        assert visit(ALICE, session, now=NOW + 30)[1].status_code == 200
        assert sessions.end_all_sessions(STAFF) == 1
        request, response = visit(ALICE, session, now=NOW + 40)
        assert response.status_code == 302
        assert request.session_assurance.reason == "session_ended"


def test_with_a_registry_the_actor_returns_to_one_record(registry) -> None:
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)

    with at(NOW + 30), sessions.end_impersonation(request, STAFF):
        request.user = STAFF

    assert len(registry.records("staff-7")) == 1
    assert visit(STAFF, session, now=NOW + 40)[1].status_code == 200


def test_expiry_removes_the_actors_record(registry) -> None:
    session = impersonating()

    assert visit(ALICE, session, now=NOW + 5_000)[1].status_code == 302
    assert list(registry.records("staff-7")) == []


def test_the_engine_reads_what_the_middleware_wrote_and_the_other_way_round() -> None:
    session = impersonating()
    engine = SessionGuard(SessionArmorConfig(state_key=KEY, require_establish=True))
    alice = SessionIdentity("alice", ("alice", "alice@example.com"))
    staff = SessionIdentity("staff-7", ("staff-7", "staff-7@example.com"))
    desk = ClientContext(remote_addr="10.0.0.9", user_agent="Desk/1.0")

    verdict = engine.evaluate(dict(session), alice, desk, now=NOW + 20)
    assert verdict.ok and verdict.assurance.impersonator == "staff-7"

    state: dict = {}
    engine.establish(state, staff, desk, now=NOW, authentication_methods=["pwd"])
    engine.impersonate(state, staff, alice, desk, reason="from the engine", now=NOW + 10)
    request, response = visit(ALICE, FakeSession(state), now=NOW + 20)
    assert response.status_code == 200
    assert request.session_assurance.impersonator == "staff-7"
    with at(NOW + 30), sessions.end_impersonation(request, STAFF):
        request.user = STAFF
    assert request.session_assurance.authentication == (("pwd", NOW),)


def test_removing_the_grant_does_not_make_an_ordinary_session() -> None:
    session = impersonating()
    del session[grants.STATE_KEY], session[grants.MAC_KEY]

    request, response = visit(ALICE, session, now=NOW + 20)

    assert response.status_code == 302
    assert request.session_assurance.reason == "state_integrity_failure"


# --- Django's own login, a real session store ---------------------------------------------------

MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
]


@pytest.fixture
def site(settings, db):
    settings.ROOT_URLCONF = "tests.impersonation_urls"
    settings.MIDDLEWARE = MIDDLEWARE
    settings.SESSION_ARMOR_REGISTRY = InMemorySessionRegistry()
    user_logged_in.connect(
        SessionSecurityMiddleware.establish_on_login, dispatch_uid="test.impersonation"
    )
    users = get_user_model().objects
    staff = users.create_user("staff", password="x", is_staff=True)
    customer = users.create_user("customer", password="x")
    yield staff, customer
    user_logged_in.disconnect(dispatch_uid="test.impersonation")


def test_through_djangos_own_login_and_back(site) -> None:
    staff, customer = site
    http = Client(HTTP_USER_AGENT="Desk/1.0", REMOTE_ADDR="10.0.0.9")
    force_login(http, staff, remote_addr="10.0.0.9", user_agent="Desk/1.0")
    own = http.get("/evidence/").json()
    assert (own["user"], own["status"], own["impersonator"]) == ("staff", "trusted", None)

    assert http.post("/login-as/customer/", {"reason": "ticket 4711"}).content == b"as customer"

    during = http.get("/evidence/").json()
    assert (during["user"], during["status"], during["impersonator"]) == (
        "customer",
        "trusted",
        str(staff.pk),
    )
    # A sudo-mode view stays closed to the impersonator.
    assert http.get("/change-password/").status_code == 403
    # The customer gained no session of their own.
    registry = site_registry()
    assert list(registry.records(str(customer.pk))) == []

    assert http.post("/back/").content == b"back"

    after = http.get("/evidence/").json()
    assert (after["user"], after["status"], after["impersonator"]) == ("staff", "trusted", None)
    assert after["established_at"] == own["established_at"]
    assert len(registry.records(str(staff.pk))) == 1


def site_registry():
    from django.conf import settings

    return settings.SESSION_ARMOR_REGISTRY


def test_a_customer_cannot_start_one(site) -> None:
    _staff, customer = site
    http = Client(HTTP_USER_AGENT="Phone/1.0", REMOTE_ADDR="10.0.0.2")
    force_login(http, customer, remote_addr="10.0.0.2", user_agent="Phone/1.0")

    assert http.post("/login-as/staff/", {"reason": "curious"}).status_code == 403
    assert http.get("/evidence/").json()["user"] == "customer"


# --- found in review: what must not turn it into an ordinary session --------------------------


def test_establishing_an_impersonated_session_is_refused_and_changes_nothing(registry) -> None:
    session = impersonating()
    before = dict(session)
    request, _ = visit(ALICE, session, now=NOW + 20)
    seen = dict(session)

    with pytest.raises(PermissionError, match="cannot be established"), at(NOW + 30):
        SessionSecurityMiddleware(ok).establish(request, authentication_methods=["otp"])
    assert session == seen and before["_sa_nonce"] == session["_sa_nonce"]

    # Django's login() of the same user reaches the receiver: it leaves the session as it is.
    with at(NOW + 30):
        SessionSecurityMiddleware.establish_on_login(request=request, user=ALICE)
    assert session == seen

    again, response = visit(ALICE, session, now=NOW + 40)
    assert response.status_code == 200 and again.session_assurance.impersonator == "staff-7"
    assert len(registry.records("staff-7")) == 1 and list(registry.records("alice")) == []
    assert visit(ALICE, session, now=NOW + 10 + 901)[0].session_assurance.reason == grants.EXPIRED


def test_signing_the_user_in_again_keeps_the_session_impersonated(site) -> None:
    staff, customer = site
    http = Client(HTTP_USER_AGENT="Desk/1.0", REMOTE_ADDR="10.0.0.9")
    force_login(http, staff, remote_addr="10.0.0.9", user_agent="Desk/1.0")
    http.post("/login-as/customer/", {"reason": "ticket 4711"})

    assert http.post("/relogin/").content == b"signed in again"

    after = http.get("/evidence/").json()
    assert (after["user"], after["status"], after["impersonator"]) == (
        "customer",
        "trusted",
        str(staff.pk),
    )
    assert after["methods"] == []
    assert http.get("/change-password/").status_code == 403
    registry = site_registry()
    assert list(registry.records(str(customer.pk))) == []
    assert len(registry.records(str(staff.pk))) == 1


def test_impersonating_needs_sessions_that_are_only_bound_at_sign_in() -> None:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 10)
    before = dict(session)
    ran = []

    with override_settings(SESSION_ARMOR_REQUIRE_ESTABLISH=False):
        with pytest.raises(SessionConfigurationError, match="REQUIRE_ESTABLISH = True"):
            with sessions.impersonate(request, ALICE, reason="x"):
                ran.append(True)

    assert ran == [] and session == before


def test_a_failure_before_the_block_changes_nothing() -> None:
    class Claims(SessionSecurityMiddleware):
        def get_critical_claims(self, user):
            if user is ALICE:
                raise RuntimeError("the profile service timed out")
            return super().get_critical_claims(user)

    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 10)
    before = dict(session)
    ran = []

    with pytest.raises(RuntimeError, match="timed out"), at(NOW + 10):
        with sessions.impersonate(request, ALICE, reason="x", middleware=Claims):
            ran.append(True)

    assert ran == [] and session == before and request.user is STAFF
    assert visit(STAFF, session, now=NOW + 20)[1].status_code == 200


class FailingKeySession(FakeSession):
    fail = False

    def cycle_key(self) -> None:
        if self.fail:
            raise RuntimeError("connection reset")
        super().cycle_key()


def _staff_on(session_class):
    request = request_for(STAFF, session_class())
    with at(NOW):
        SessionSecurityMiddleware(ok).establish(request, authentication_methods=["pwd"])
    return request.session


def test_a_failure_after_the_block_ends_the_session_and_is_audited(registry, caplog) -> None:
    session = _staff_on(FailingKeySession)
    request, _ = visit(STAFF, session, now=NOW + 10)
    session.fail = True

    with caplog.at_level(logging.INFO, logger="security.audit"):
        with pytest.raises(RuntimeError, match="connection reset"), at(NOW + 10):
            with sessions.impersonate(request, ALICE, reason="ticket 4711"):
                request.user = ALICE  # login() has made the session the user's

    # Not a session of the user that nobody marked: no session at all.
    assert session == {} and session.flushed == 1
    assert request.user.is_authenticated is False
    assert request.session_assurance.reason == "impersonation_failed"
    assert list(registry.records("staff-7")) == [] and list(registry.records("alice")) == []
    (failed,) = [e for e in audit(caplog) if e["event"] == "session.impersonation_failed"]
    assert (failed["uid"], failed["actor"], failed["why"]) == ("alice", "staff-7", "ticket 4711")
    record = next(r for r in caplog.records if "impersonation_failed" in r.getMessage())
    assert record.levelno == logging.WARNING and record.getMessage().startswith("AUDIT_DENIED ")


def test_a_failure_while_returning_does_not_give_the_actor_a_new_session(registry) -> None:
    session = _staff_on(FailingKeySession)
    request, _ = visit(STAFF, session, now=NOW + 10)
    with at(NOW + 10), sessions.impersonate(request, ALICE, reason="x"):
        request.user = ALICE
    request, _ = visit(ALICE, session, now=NOW + 20)
    session.fail = True

    with pytest.raises(RuntimeError, match="connection reset"), at(NOW + 30):
        with sessions.end_impersonation(request, STAFF):
            request.user = STAFF

    assert session == {} and request.user.is_authenticated is False
    assert list(registry.records("staff-7")) == []
    # The next request holds nothing to bind: the actor signs in again.
    again, response = visit(STAFF, session, now=NOW + 40)
    assert response.status_code == 302
    assert again.session_assurance.reason == "session_not_established"


def test_a_block_that_fails_is_audited_and_signs_the_request_out(caplog) -> None:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 10)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        with pytest.raises(RuntimeError), at(NOW + 10):
            with sessions.impersonate(request, ALICE, reason="ticket 4711"):
                request.user = ALICE
                raise RuntimeError("the login failed")

    assert request.user.is_authenticated is False
    assert sessions.impersonator(request) is None
    (failed,) = [e for e in audit(caplog) if e["event"] == "session.impersonation_failed"]
    assert (failed["uid"], failed["actor"]) == ("alice", "staff-7")


def test_a_view_that_catches_the_failure_answers_as_nobody(site) -> None:
    staff, customer = site
    http = Client(HTTP_USER_AGENT="Desk/1.0", REMOTE_ADDR="10.0.0.9")
    force_login(http, staff, remote_addr="10.0.0.9", user_agent="Desk/1.0")

    with patch.object(
        SessionSecurityMiddleware, "_factor_digests", side_effect=RuntimeError("store down")
    ):
        answer = http.post("/login-as-caught/customer/").json()

    assert answer == {
        "error": "RuntimeError",
        "authenticated": False,
        "assurance": "impersonation_failed",
    }
    # And the next request is nobody's: not the customer's, not the staff member's.
    after = http.get("/evidence/").json()
    assert (after["user"], after["status"], after["reason"]) == (
        "",
        "unverified",
        "unauthenticated",
    )
    registry = site_registry()
    assert list(registry.records(str(staff.pk))) == []
    assert list(registry.records(str(customer.pk))) == []


def test_a_logout_inside_the_block_keeps_the_actors_record(site) -> None:
    from django.contrib.auth.signals import user_logged_out

    staff, customer = site
    user_logged_out.connect(
        SessionSecurityMiddleware.forget_on_logout, dispatch_uid="test.impersonation.out"
    )
    try:
        http = Client(HTTP_USER_AGENT="Desk/1.0", REMOTE_ADDR="10.0.0.9")
        force_login(http, staff, remote_addr="10.0.0.9", user_agent="Desk/1.0")

        assert http.post("/login-as-after-logout/customer/").content == b"as customer"

        during = http.get("/evidence/").json()
        assert (during["user"], during["impersonator"]) == ("customer", str(staff.pk))
        assert len(site_registry().records(str(staff.pk))) == 1
    finally:
        user_logged_out.disconnect(dispatch_uid="test.impersonation.out")


def test_its_identifier_is_the_one_of_the_actors_record(registry, caplog) -> None:
    with caplog.at_level(logging.INFO, logger="security.audit"):
        session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)
    (record,) = registry.records("staff-7")

    assert request.session_assurance.session_identifier == record.session_identifier
    assert sessions.current_session_identifier(request) == record.session_identifier
    (started,) = [e for e in audit(caplog) if e["event"] == "session.impersonation_started"]
    assert started["sid"] == record.session_identifier[:16]

    # An operator can end this one impersonation from its audit line or its evidence.
    middleware = SessionSecurityMiddleware(ok)
    assert middleware.end_session(ALICE, record.session_identifier) is False
    assert middleware.end_session(STAFF, record.session_identifier) is True
    assert visit(ALICE, session, now=NOW + 30)[0].session_assurance.reason == "session_ended"


class Wrapped:
    """A request a framework wraps, as Django REST framework does."""

    def __init__(self, request) -> None:
        self._request = request

    def __getattr__(self, name):
        return getattr(self._request, name)


def test_a_login_given_the_wrapped_request_is_still_inside_the_block(registry) -> None:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 10)
    wrapper = Wrapped(request)

    with at(NOW + 10), sessions.impersonate(wrapper, ALICE, reason="x"):
        request.user = ALICE
        # What the user_logged_in receiver does, with the request login() was given.
        SessionSecurityMiddleware.establish_on_login(request=request, user=ALICE)
        SessionSecurityMiddleware.establish_on_login(request=wrapper, user=ALICE)

    assert visit(ALICE, session, now=NOW + 20)[0].session_assurance.impersonator == "staff-7"
    assert list(registry.records("alice")) == [] and len(registry.records("staff-7")) == 1


# --- found in a second review -------------------------------------------------------------------


def started(site) -> tuple[Client, object, object]:
    staff, customer = site
    http = Client(HTTP_USER_AGENT="Desk/1.0", REMOTE_ADDR="10.0.0.9")
    force_login(http, staff, remote_addr="10.0.0.9", user_agent="Desk/1.0")
    assert http.post("/login-as/customer/", {"reason": "ticket 4711"}).status_code == 200
    assert http.get("/evidence/").json()["impersonator"] == str(staff.pk)
    return http, staff, customer


def test_a_login_that_flushes_the_session_does_not_make_it_an_ordinary_one(site, caplog) -> None:
    # Django's login() flushes the session when the password hash changed, and
    # the markers with it. What the request arrived with still decides.
    http, staff, customer = started(site)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        assert http.post("/change-password-and-relogin/").content == b"changed"

    # Not a session of the customer without an actor: an unbound one, which is refused.
    after = http.get("/evidence/")
    assert after.status_code == 302
    assert http.get("/evidence/").json()["status"] == "unverified"
    registry = site_registry()
    assert list(registry.records(str(customer.pk))) == []
    assert list(registry.records(str(staff.pk))) == []
    ended = [event for event in audit(caplog) if event["event"] == "session.impersonation_ended"]
    assert [(event["uid"], event["actor"]) for event in ended] == [
        (str(customer.pk), str(staff.pk))
    ]


def test_a_login_as_someone_else_does_not_come_out_of_an_impersonation(site) -> None:
    http, staff, customer = started(site)

    assert http.post("/login-someone-else/staff/").status_code == 200

    # To come back, end_impersonation(); to sign in afresh, sign out first.
    assert http.get("/evidence/").status_code == 302
    registry = site_registry()
    assert list(registry.records(str(staff.pk))) == []
    assert list(registry.records(str(customer.pk))) == []


def test_signing_out_ends_the_impersonation_and_says_so(site, caplog) -> None:
    http, staff, customer = started(site)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        assert http.post("/sign-out/").content == b"signed out"

    assert http.get("/evidence/").json()["status"] == "unverified"
    # The record was the actor's; no logout receiver is connected in this test.
    assert list(site_registry().records(str(staff.pk))) == []
    events = [event["event"] for event in audit(caplog)]
    assert events.count("session.impersonation_ended") == 1


def test_ending_it_properly_is_audited_once(site, caplog) -> None:
    http, staff, _customer = started(site)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        assert http.post("/back/").content == b"back"

    assert http.get("/evidence/").json()["user"] == "staff"
    events = [event["event"] for event in audit(caplog)]
    assert events.count("session.impersonation_ended") == 1
    assert len(site_registry().records(str(staff.pk))) == 1


@pytest.mark.parametrize("what", ["deactivated", "deleted"])
def test_it_ends_when_the_actor_no_longer_stands(site, caplog, what: str) -> None:
    http, staff, customer = started(site)
    actor = str(staff.pk)

    if what == "deactivated":
        staff.is_active = False
        staff.save()
    else:
        staff.delete()
    with caplog.at_level(logging.INFO, logger="security.audit"):
        response = http.get("/evidence/")

    assert response.status_code == 302
    (terminated,) = [e for e in audit(caplog) if e["event"] == "session.terminated"]
    assert terminated["reason"] == "session_revoked"
    assert (terminated["uid"], terminated["actor"]) == (str(customer.pk), actor)


def test_it_ends_when_the_actors_sessions_are_revoked(registry) -> None:
    revoked: dict[str, float] = {}

    class Revocable(SessionSecurityMiddleware):
        def get_sessions_valid_after(self, user):
            return revoked.get(user.sub)

    session = impersonating()

    def visit_at(now: float):
        request = request_for(ALICE, session)
        with at(now):
            return request, Revocable(ok)(request)

    assert visit_at(NOW + 20)[1].status_code == 200
    # The user's own sessions were revoked before this one began: it is not among them.
    revoked["alice"] = NOW + 5
    assert visit_at(NOW + 30)[1].status_code == 200
    # The actor signed in at NOW; revoking those sessions ends what they started.
    revoked["staff-7"] = NOW + 1
    request, response = visit_at(NOW + 40)
    assert response.status_code == 302
    assert request.session_assurance.reason == "session_revoked"
    assert list(registry.records("staff-7")) == []


def test_an_actor_who_cannot_be_found_ends_the_session(db, monkeypatch, caplog) -> None:
    session = impersonating()
    monkeypatch.undo()  # the default lookup: by primary key, which "staff-7" is not

    with override_settings(SESSION_ARMOR_STATE_KEY=KEY, SESSION_ARMOR_REQUIRE_ESTABLISH=True):
        with caplog.at_level(logging.WARNING, logger="session_armor.session"):
            request, response = visit(ALICE, session, now=NOW + 20)

    assert response.status_code == 302
    assert request.session_assurance.reason == "session_revoked"
    assert "override get_impersonator()" in caplog.text


@pytest.mark.parametrize("lifetime", [86_401, 31_536_000])
def test_an_impersonation_is_never_configured_for_longer_than_a_day(lifetime: int) -> None:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 10)

    with override_settings(SESSION_ARMOR_IMPERSONATION_LIFETIME=lifetime):
        with pytest.raises(SessionConfigurationError, match="no greater than one day"):
            with at(NOW + 10), sessions.impersonate(request, ALICE, reason="ticket 4711"):
                request.user = ALICE
        assert "session_armor.E001" in [message.id for message in checks.check_configuration()]
    with pytest.raises(SessionConfigurationError, match="no greater than one day"):
        SessionArmorConfig(state_key=KEY, impersonation_lifetime=lifetime)
    with override_settings(SESSION_ARMOR_IMPERSONATION_LIFETIME=86_400):
        with at(NOW + 10), sessions.impersonate(request, ALICE, reason="ticket 4711"):
            request.user = ALICE


# --- found in review: ending the user's sessions ends an impersonation of the user -------------


def link_subject(target: str) -> str:
    """The subject impersonations of ``target`` keep their links under."""

    return _session_book().link_subject(target)


def link_records(registry, user) -> int:
    return len(registry.records(link_subject(user.sub)))


def test_the_link_has_an_identifier_of_its_own(registry) -> None:
    # A registry may require identifiers to be unique across subjects.
    impersonating()

    (record,) = registry.records("staff-7")
    (link,) = registry.records(link_subject("alice"))
    assert link.session_identifier != record.session_identifier
    assert link.client_label == "link of an impersonated session" and link.ip_hash is None


def test_ending_the_users_sessions_ends_an_impersonation_of_the_user(registry, caplog) -> None:
    users = sign_in(ALICE, ip="10.0.0.1", agent="Laptop/1.0")
    session = impersonating()
    assert visit(ALICE, session, now=NOW + 20)[1].status_code == 200
    assert link_records(registry, ALICE) == 1

    with caplog.at_level(logging.INFO, logger="security.audit"), at(NOW + 25):
        # The number is of the user's own sessions.
        assert sessions.end_all_sessions(ALICE) == 1
    (ended,) = [entry for entry in audit(caplog) if entry["event"] == "session.ended"]
    assert (ended["uid"], ended["count"], ended["impersonations"]) == ("alice", 1, 1)

    request, response = visit(ALICE, session, now=NOW + 30)
    assert response.status_code == 302
    assert request.session_assurance.reason == "session_ended"
    assert visit(ALICE, users, now=NOW + 30, ip="10.0.0.1", agent="Laptop/1.0")[1].status_code == (
        302
    )
    # The actor's record of the session went with it.
    assert list(registry.records("staff-7")) == [] and link_records(registry, ALICE) == 0


def test_a_changed_password_signs_the_impersonator_out(registry, caplog) -> None:
    users = sign_in(ALICE, ip="10.0.0.1", agent="Laptop/1.0")
    session = impersonating()
    request, _ = visit(ALICE, users, now=NOW + 20, ip="10.0.0.1", agent="Laptop/1.0")

    with at(NOW + 20), caplog.at_level(logging.INFO, logger="security.audit"):
        assert sessions.credential_changed(request) == 0

    (ended,) = [entry for entry in audit(caplog) if entry["event"] == "session.ended"]
    assert (ended["reason"], ended["count"], ended["impersonations"]) == (
        "credential_changed",
        0,
        1,
    )
    assert visit(ALICE, users, now=NOW + 30, ip="10.0.0.1", agent="Laptop/1.0")[1].status_code == (
        200
    )
    assert visit(ALICE, session, now=NOW + 30)[0].session_assurance.reason == "session_ended"


def test_the_user_ending_their_other_sessions_ends_it_too(registry) -> None:
    users = sign_in(ALICE, ip="10.0.0.1", agent="Laptop/1.0")
    session = impersonating()
    request, _ = visit(ALICE, users, now=NOW + 20, ip="10.0.0.1", agent="Laptop/1.0")

    assert sessions.end_other_sessions(request) == 0

    assert visit(ALICE, session, now=NOW + 30)[0].session_assurance.reason == "session_ended"


def test_an_impersonated_session_that_changes_the_password_is_kept(registry) -> None:
    # Support resets the password while impersonating: the user's own
    # sessions end, and so does any other impersonation, but not this one.
    users = sign_in(ALICE, ip="10.0.0.1", agent="Laptop/1.0")
    session = impersonating()
    other = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)

    with at(NOW + 20):
        assert sessions.credential_changed(request) == 1

    assert visit(ALICE, session, now=NOW + 30)[1].status_code == 200
    assert visit(ALICE, other, now=NOW + 30)[0].session_assurance.reason == "session_ended"
    assert visit(ALICE, users, now=NOW + 30, ip="10.0.0.1", agent="Laptop/1.0")[1].status_code == (
        302
    )


def test_impersonations_are_left_when_asked_and_others_are_never_touched(registry) -> None:
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)

    assert sessions.end_all_sessions(BOB) == 0
    assert sessions.end_all_sessions(ALICE, end_impersonations=False) == 0
    with at(NOW + 20):
        assert sessions.credential_changed(request, end_impersonations=False) == 0

    assert visit(ALICE, session, now=NOW + 30)[1].status_code == 200


def test_the_link_goes_when_the_impersonation_does(registry) -> None:
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)
    assert link_records(registry, ALICE) == 1
    with at(NOW + 30), sessions.end_impersonation(request, STAFF):
        request.user = STAFF
    assert link_records(registry, ALICE) == 0
    # Ending the user's sessions afterwards does not reach the actor's own.
    assert sessions.end_all_sessions(ALICE) == 0
    assert visit(STAFF, session, now=NOW + 40)[1].status_code == 200

    session = impersonating()
    assert visit(ALICE, session, now=NOW + 5_000)[1].status_code == 302
    assert link_records(registry, ALICE) == 0


def test_a_block_that_fails_leaves_no_link(registry) -> None:
    session = sign_in(STAFF)
    request, _ = visit(STAFF, session, now=NOW + 10)

    with pytest.raises(SessionConfigurationError):
        with at(NOW + 10), sessions.impersonate(request, ALICE, reason="x"):
            request.user = BOB

    assert link_records(registry, ALICE) == 0 and list(registry.records("staff-7")) == []


def test_a_rotated_state_key_keeps_the_link_and_it_still_ends(registry) -> None:
    session = impersonating()
    old = link_subject("alice")

    with override_settings(
        SESSION_ARMOR_STATE_KEY="n" * 32, SESSION_ARMOR_STATE_KEY_FALLBACKS=[KEY]
    ):
        assert visit(ALICE, session, now=NOW + 20)[1].status_code == 200
        # It keeps the name the retired key gave it.
        assert link_records(registry, ALICE) == 0 and len(registry.records(old)) == 1
        assert sessions.end_all_sessions(ALICE) == 0
        assert visit(ALICE, session, now=NOW + 30)[0].session_assurance.reason == "session_ended"


def test_a_link_stored_with_a_retired_key_is_ended_too(registry) -> None:
    session = impersonating()

    with override_settings(
        SESSION_ARMOR_STATE_KEY="n" * 32, SESSION_ARMOR_STATE_KEY_FALLBACKS=[KEY]
    ):
        assert sessions.end_all_sessions(ALICE) == 0
        assert visit(ALICE, session, now=NOW + 20)[0].session_assurance.reason == "session_ended"


def test_a_real_password_change_ends_a_support_session(site) -> None:
    http, staff, customer = started(site)
    registry = site_registry()
    assert len(registry.records(link_subject(str(customer.pk)))) == 1

    # The customer changes their password elsewhere, from no kept session.
    assert sessions.end_all_sessions(customer) == 0

    assert http.get("/evidence/").status_code == 302
    assert list(registry.records(str(staff.pk))) == []


def test_with_the_database_registry_a_password_change_ends_a_support_session(
    site, settings
) -> None:
    from session_armor.adapters.django.registry.models import SessionEntry

    settings.SESSION_ARMOR_REGISTRY = (
        "session_armor.adapters.django.registry.store.DatabaseSessionRegistry"
    )
    http, staff, customer = started(site)
    # The staff member's record and the link, which no user's list shows.
    assert SessionEntry.objects.count() == 2
    listed = SessionSecurityMiddleware(ok).list_sessions
    assert listed(customer) == () and len(listed(staff)) == 1

    assert sessions.end_all_sessions(customer) == 0

    assert http.get("/evidence/").status_code == 302
    assert SessionEntry.objects.count() == 0


# --- found in a second review: links left behind, who asked, the actor on request events -------


def _ended(caplog) -> list[dict]:
    return [entry for entry in audit(caplog) if entry["event"] == "session.ended"]


def test_an_impersonation_that_is_over_is_not_counted_as_ended(registry, caplog) -> None:
    over = NOW + 10 + grants.DEFAULT_LIFETIME
    for now, running in ((over - 1, 1), (over, 0), (over + 30, 0)):
        impersonating()
        assert link_records(registry, ALICE) == 1
        caplog.clear()
        with at(now), caplog.at_level(logging.INFO, logger="security.audit"):
            assert sessions.end_all_sessions(ALICE) == 0
        assert [entry["impersonations"] for entry in _ended(caplog)] == [1] * running
        assert link_records(registry, ALICE) == 0


def test_a_session_that_finds_itself_ended_takes_its_link_with_it(registry, caplog) -> None:
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)

    # The documented way to end one impersonation: as a session of the actor.
    middleware = SessionSecurityMiddleware(ok)
    assert middleware.end_session(STAFF, middleware.session_identifier(request))
    assert link_records(registry, ALICE) == 1
    assert visit(ALICE, session, now=NOW + 30)[0].session_assurance.reason == "session_ended"
    assert link_records(registry, ALICE) == 0

    with at(NOW + 40), caplog.at_level(logging.INFO, logger="security.audit"):
        assert sessions.end_all_sessions(ALICE) == 0
    assert _ended(caplog) == []


def test_asked_from_an_impersonated_session_the_event_names_the_actor(registry, caplog) -> None:
    sign_in(ALICE, ip="10.0.0.1", agent="Laptop/1.0")
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)

    with at(NOW + 20), caplog.at_level(logging.INFO, logger="security.audit"):
        assert sessions.end_other_sessions(request) == 1
        assert sessions.credential_changed(request) == 0
        assert sessions.end_all_sessions(ALICE, end_impersonations=False, actor="staff-7") == 0
    (ended,) = _ended(caplog)
    assert (ended["uid"], ended["actor"], ended["count"]) == ("alice", "staff-7", 1)


def test_a_user_asking_for_themselves_is_named_as_no_actor(registry, caplog) -> None:
    sign_in(ALICE, ip="10.0.0.1", agent="Laptop/1.0")
    session = sign_in(ALICE)
    request, _ = visit(ALICE, session, now=NOW + 20)

    with at(NOW + 20), caplog.at_level(logging.INFO, logger="security.audit"):
        assert sessions.end_other_sessions(request) == 1
    assert "actor" not in _ended(caplog)[0]


def test_refreshing_the_evidence_of_an_ended_impersonation_writes_nothing(registry) -> None:
    session = impersonating()
    request, _ = visit(ALICE, session, now=NOW + 20)
    with at(NOW + 25):
        assert sessions.end_all_sessions(ALICE) == 0
        evidence = SessionSecurityMiddleware(ok).refresh_assurance(request)

    assert evidence is not None and evidence.reason == "session_ended"
    # The actor's record is removed when the session is terminated, not by a look.
    assert len(registry.records("staff-7")) == 1
    assert visit(ALICE, session, now=NOW + 30)[1].status_code == 302
    assert list(registry.records("staff-7")) == []


@pytest.mark.django_db
def test_deleting_a_link_in_the_admin_is_audited_as_an_impersonation(registry, caplog) -> None:
    from django.conf import settings

    impersonating()
    (link,) = registry.records(link_subject("alice"))
    assert link.subject.startswith("session-armor:impersonated:")

    installed = [*settings.INSTALLED_APPS, "django.contrib.messages", "django.contrib.admin"]
    with override_settings(INSTALLED_APPS=installed):
        from session_armor.adapters.django.registry import admin

        with caplog.at_level(logging.INFO, logger="security.audit"):
            admin._audit(None, link.subject, link.session_identifier)
            admin._audit(None, "staff-7", "s" * 64)
    link_event, own = _ended(caplog)
    # The link's subject names nobody, so the event does not pretend to.
    assert (link_event["uid"], link_event["count"], link_event["impersonations"]) == (None, 0, 1)
    assert (own["uid"], own["count"]) == ("staff-7", 1) and "impersonations" not in own


def test_no_user_can_have_a_subject_kept_for_links(registry) -> None:
    impersonating()
    squatter = FakeUser(link_subject("alice"))

    with pytest.raises(ValueError, match="reserved"):
        sessions.end_all_sessions(squatter)
    assert link_records(registry, ALICE) == 1


def test_such_a_user_gets_no_session_and_cannot_be_impersonated(registry, caplog) -> None:
    squatter = FakeUser(link_subject("alice"))
    session = FakeSession()

    with pytest.raises(ValueError, match="reserved"):
        SessionSecurityMiddleware(ok).establish(request_for(squatter, session))
    assert session == {}

    staff = sign_in(STAFF)
    request, _ = visit(STAFF, staff, now=NOW + 10)
    with pytest.raises(ValueError, match="reserved"):
        with at(NOW + 10), sessions.impersonate(request, squatter, reason="x"):
            raise AssertionError("the block must not run")
    assert visit(STAFF, staff, now=NOW + 11)[1].status_code == 200

    # A session bound on first use is no way in either.
    with override_settings(SESSION_ARMOR_REQUIRE_ESTABLISH=False, SESSION_ARMOR_REGISTRY=None):
        request, response = visit(squatter, FakeSession(), now=NOW + 10)
    assert response.status_code == 302 and not request.session_assurance.trusted
    assert list(registry.records(squatter.sub)) == []


def test_a_session_from_before_that_rule_is_refused(caplog) -> None:
    # The state verifies: it is the subject that is not accepted.
    from session_armor.adapters.django import session as adapter

    squatter = FakeUser(link_subject_without_a_registry("alice"))
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(adapter, "refuse_reserved", lambda subject: subject)
        session = sign_in(squatter)
        assert visit(squatter, session, now=NOW + 1)[1].status_code == 200

    request, response = visit(squatter, session, now=NOW + 2)
    assert response.status_code == 302
    assert request.session_assurance.reason == "session_evaluation_error"


def link_subject_without_a_registry(target: str) -> str:
    with override_settings(SESSION_ARMOR_REGISTRY=InMemorySessionRegistry()):
        return link_subject(target)


def test_on_an_exempt_path_the_event_still_names_who_asked(registry, caplog) -> None:
    sign_in(ALICE, ip="10.0.0.1", agent="Laptop/1.0")
    session = impersonating()
    request = request_for(ALICE, session)
    request.path = request.path_info = "/open/"

    with at(NOW + 20), caplog.at_level(logging.INFO, logger="security.audit"):
        _Exempting(lambda inner: ok(sessions.end_other_sessions(inner)))(request)
    (ended,) = _ended(caplog)
    assert (ended["uid"], ended["actor"], ended["count"]) == ("alice", "staff-7", 1)


@pytest.mark.parametrize("actor", ["", 7, b"staff-7", ["staff-7"]])
def test_an_actor_that_names_nobody_ends_nothing(registry, caplog, actor) -> None:
    session = sign_in(ALICE)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        with pytest.raises(ValueError, match="actor"):
            sessions.end_all_sessions(ALICE, actor=actor)

    assert _ended(caplog) == []
    assert visit(ALICE, session, now=NOW + 1)[1].status_code == 200


@pytest.mark.parametrize("how", ["end_impersonation", "sign out", "a block that fails"])
def test_every_event_names_the_session_alike_after_a_key_rotation(registry, caplog, how) -> None:
    with caplog.at_level(logging.INFO, logger="security.audit"):
        session = impersonating()
    (started,) = [e for e in audit(caplog) if e["event"] == "session.impersonation_started"]
    caplog.clear()

    with (
        override_settings(
            SESSION_ARMOR_STATE_KEY="n" * 32, SESSION_ARMOR_STATE_KEY_FALLBACKS=[KEY]
        ),
        caplog.at_level(logging.INFO, logger="security.audit"),
    ):
        request, _ = visit(ALICE, session, now=NOW + 20)
        assert request.session_assurance.session_identifier.startswith(started["sid"])
        assert sessions.current_session_identifier(request).startswith(started["sid"])
        if how == "end_impersonation":
            with at(NOW + 30), sessions.end_impersonation(request, STAFF):
                request.user = STAFF
        elif how == "sign out":

            def view(inner):
                inner.session.flush()
                return ok(inner)

            with at(NOW + 30):
                SessionSecurityMiddleware(view)(request_for(ALICE, session))
        else:
            with pytest.raises(RuntimeError), at(NOW + 30):
                with sessions.end_impersonation(request, STAFF):
                    raise RuntimeError("the login failed")

    (over,) = [e for e in audit(caplog) if e["event"].startswith("session.impersonation_")]
    assert over["event"] == (
        "session.impersonation_failed"
        if how == "a block that fails"
        else "session.impersonation_ended"
    )
    assert over["sid"] == started["sid"]
    assert link_records(registry, ALICE) == 0
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY):
        assert link_records(registry, ALICE) == 0
    assert len(registry.records("staff-7")) == (1 if how == "end_impersonation" else 0)


def _request_line(caplog) -> dict:
    (line,) = [entry for entry in audit(caplog) if entry["event"].startswith("request.")]
    return line


def _audited(stack, user, session, *, now: float, path: str = "/", caplog) -> dict:
    request = request_for(user, session)
    request.path = request.path_info = path
    with at(now), caplog.at_level(logging.DEBUG, logger="security.audit"):
        stack(request)
    return _request_line(caplog)


class _Exempting(SessionSecurityMiddleware):
    exempt_paths = ("/open/",)


@pytest.mark.parametrize("audit_outside", [True, False])
def test_a_request_on_an_exempt_path_still_names_the_actor(caplog, audit_outside) -> None:
    from session_armor.adapters.django import AuditMiddleware

    session = impersonating()
    stack = AuditMiddleware(_Exempting(ok)) if audit_outside else _Exempting(AuditMiddleware(ok))

    line = _audited(stack, ALICE, session, now=NOW + 20, path="/open/", caplog=caplog)
    assert (line["uid"], line["actor"]) == ("alice", "staff-7")
    caplog.clear()
    # An ordinary session there names nobody, and neither does a grant that does not verify.
    line = _audited(stack, ALICE, sign_in(ALICE), now=NOW + 20, path="/open/", caplog=caplog)
    assert "actor" not in line
    caplog.clear()
    forged = dict_copy(session)
    forged[grants.STATE_KEY] = ["someone-else", *forged[grants.STATE_KEY][1:]]
    line = _audited(stack, ALICE, forged, now=NOW + 20, path="/open/", caplog=caplog)
    assert "actor" not in line


def test_a_refused_request_of_an_impersonated_session_names_the_actor(caplog) -> None:
    from session_armor.adapters.django import AuditMiddleware

    session = impersonating()
    over = NOW + 10 + grants.DEFAULT_LIFETIME + 60 + 1

    # The audit middleware outside: it writes after the session was refused.
    line = _audited(
        AuditMiddleware(SessionSecurityMiddleware(ok)), ALICE, session, now=over, caplog=caplog
    )
    assert (line["status"], line["actor"]) == (302, "staff-7")


def test_a_session_that_ends_in_the_middle_of_a_request_still_names_the_actor(
    registry, caplog
) -> None:
    from session_armor.adapters.django import AuditMiddleware

    session = impersonating()

    def view(request):
        sessions.end_all_sessions(ALICE)
        evidence = SessionSecurityMiddleware(ok).refresh_assurance(request)
        assert evidence is not None and evidence.impersonator is None
        return HttpResponse("OK")

    stack = AuditMiddleware(SessionSecurityMiddleware(view))
    line = _audited(stack, ALICE, session, now=NOW + 20, caplog=caplog)
    assert line["actor"] == "staff-7"


def test_the_request_that_ends_an_impersonation_is_the_actors_own(caplog) -> None:
    from session_armor.adapters.django import AuditMiddleware

    session = impersonating()

    def view(request):
        with sessions.end_impersonation(request, STAFF):
            request.user = STAFF  # what login() does
        return HttpResponse("OK")

    line = _audited(
        AuditMiddleware(SessionSecurityMiddleware(view)),
        ALICE,
        session,
        now=NOW + 20,
        caplog=caplog,
    )
    assert line["uid"] == "staff-7" and "actor" not in line
