"""What two operations on one user's sessions do to each other, in every order."""

from __future__ import annotations

import copy
from unittest.mock import patch

import pytest
from django.http import HttpResponse
from django.test import RequestFactory, override_settings

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionGuard,
    SessionIdentity,
)
from session_armor.adapters.django import SessionSecurityMiddleware, sessions
from session_armor.impersonation import LINK_SUBJECT_PREFIX

from .interleaving import SteppedRegistry, every_order

NOW = 1_000_000.0
OLD, NEW = "o" * 32, "n" * 32
ALICE, STAFF = SessionIdentity("alice"), SessionIdentity("staff-7")
DESK = ClientContext(remote_addr="10.0.0.9", user_agent="Desk/1.0")


def engine(registry, key: str = OLD, fallbacks=()) -> SessionGuard:
    config = SessionArmorConfig(
        state_key=key, state_key_fallbacks=fallbacks, require_establish=True
    )
    return SessionGuard(config, registry=registry)


def signed_in(guard: SessionGuard, identity: SessionIdentity) -> dict[str, object]:
    session: dict[str, object] = {}
    guard.establish(session, identity, DESK, now=NOW)
    return session


def impersonating(guard: SessionGuard) -> dict[str, object]:
    """A session of Alice that the staff member is using."""

    session = signed_in(guard, STAFF)
    guard.impersonate(session, STAFF, ALICE, DESK, reason="ticket 4711", now=NOW + 1)
    return session


def alices(guard: SessionGuard, *, impersonated: bool) -> dict[str, object]:
    return impersonating(guard) if impersonated else signed_in(guard, ALICE)


def alive(guard: SessionGuard, session, identity, *, at: float = 60) -> bool:
    return guard.evaluate(copy.deepcopy(session), identity, DESK, now=NOW + at).ok


# --- a state key is rotated ---------------------------------------------------------------------


@pytest.mark.parametrize("impersonated", [False, True])
@pytest.mark.parametrize("servers_disagree", [False, True])
def test_no_session_outlives_the_end_of_all_sessions_at_a_key_rotation(
    impersonated: bool, servers_disagree: bool
) -> None:
    def scenario(registry: SteppedRegistry):
        session = alices(engine(registry), impersonated=impersonated)
        # A rolling rotation: one server signs with the new key, the other not yet.
        new, old = engine(registry, NEW, [OLD]), engine(registry, OLD, [NEW])
        serving = new
        if servers_disagree:
            assert new.evaluate(session, ALICE, DESK, now=NOW + 5).ok
            serving = old

        def check(results) -> None:
            assert not isinstance(results[1], Exception), results[1]
            for server in (new, old):
                assert not alive(server, session, ALICE), "the session outlived it"

        return [
            lambda: serving.evaluate(copy.deepcopy(session), ALICE, DESK, now=NOW + 10),
            lambda: new.credential_changed("alice", now=NOW + 10),
        ], check

    assert every_order(scenario) > 20


@pytest.mark.parametrize("impersonated", [False, True])
def test_two_requests_of_one_session_at_a_key_rotation_are_both_served(
    impersonated: bool,
) -> None:
    def scenario(registry: SteppedRegistry):
        session = alices(engine(registry), impersonated=impersonated)
        new = engine(registry, NEW, [OLD])

        def request():
            return new.evaluate(copy.deepcopy(session), ALICE, DESK, now=NOW + 10).violation

        def check(results) -> None:
            assert results == [None, None]
            assert alive(new, session, ALICE)

        return [request, request], check

    assert every_order(scenario) > 1


# --- an impersonation starts or ends ------------------------------------------------------------


def _switch(guard: SessionGuard, session, results: list, *, start: bool):
    """Start or end an impersonation on a copy of the session, which ``results`` receives."""

    def operation():
        mine = copy.deepcopy(session)
        results.append(mine)
        if start:
            return guard.impersonate(mine, STAFF, ALICE, DESK, reason="x", now=NOW + 10)
        return guard.end_impersonation(mine, ALICE, STAFF, DESK, now=NOW + 10)

    return operation


@pytest.mark.parametrize("start", [True, False])
def test_the_end_of_the_actors_sessions_reaches_one_that_is_being_switched(start: bool) -> None:
    def scenario(registry: SteppedRegistry):
        guard = engine(registry)
        session = signed_in(guard, STAFF) if start else impersonating(guard)
        switched: list[dict] = []

        def check(results) -> None:
            assert not isinstance(results[1], Exception), results[1]
            for state in (session, *switched):
                for identity in (ALICE, STAFF):
                    assert not alive(guard, state, identity), "a session of the actor outlived it"
            assert registry.records("staff-7") == (), "a record was left behind"

        return [
            _switch(guard, session, switched, start=start),
            lambda: guard.end_all_sessions("staff-7", now=NOW + 10),
        ], check

    assert every_order(scenario) > 20


def test_the_users_changed_password_reaches_an_impersonation_that_is_ending() -> None:
    def scenario(registry: SteppedRegistry):
        guard = engine(registry)
        session = impersonating(guard)

        def check(results) -> None:
            assert not isinstance(results[1], Exception), results[1]
            assert not alive(guard, session, ALICE), "the impersonated session outlived it"
            links = [s for s in registry._records if s.startswith(LINK_SUBJECT_PREFIX)]
            assert not links, "a link was left behind"

        return [
            _switch(guard, session, [], start=False),
            lambda: guard.credential_changed("alice", now=NOW + 10),
        ], check

    assert every_order(scenario) > 20


@pytest.mark.parametrize("start", [True, False])
def test_a_request_beside_a_switch_does_not_end_the_switched_session(start: bool) -> None:
    def scenario(registry: SteppedRegistry):
        guard = engine(registry)
        session = signed_in(guard, STAFF) if start else impersonating(guard)
        before, after = (STAFF, ALICE) if start else (ALICE, STAFF)
        switched: list[dict] = []

        def check(results) -> None:
            assert not isinstance(results[0], Exception), results[0]
            assert alive(guard, switched[0], after)
            assert len(registry.records("staff-7")) == 1
            # The state that was replaced stopped working.
            assert not alive(guard, session, before)

        return [
            _switch(guard, session, switched, start=start),
            lambda: guard.evaluate(copy.deepcopy(session), before, DESK, now=NOW + 10),
        ], check

    assert every_order(scenario) > 1


def test_one_session_never_becomes_two_impersonations() -> None:
    def scenario(registry: SteppedRegistry):
        guard = engine(registry)
        session = signed_in(guard, STAFF)
        switched: list[dict] = []

        def check(results) -> None:
            living = [state for state in switched if alive(guard, state, ALICE)]
            assert len(living) == 1, f"{len(living)} sessions"
            assert len(registry.records("staff-7")) == 1

        return [
            _switch(guard, session, switched, start=True),
            _switch(guard, session, switched, start=True),
        ], check

    assert every_order(scenario) > 20


# --- the Django adapter makes the same calls ----------------------------------------------------


class _User:
    is_authenticated = True

    def __init__(self, sub: str) -> None:
        self.sub = sub
        self.email = f"{sub}@example.com"


class _Session(dict):
    def cycle_key(self) -> None:
        return None

    def flush(self) -> None:
        self.clear()


class _Middleware(SessionSecurityMiddleware):
    def get_impersonator(self, actor):
        return _User(actor)


def _request(user, session):
    request = RequestFactory().get("/")
    request.user, request.session = user, session
    request.META.update(REMOTE_ADDR="10.0.0.9", HTTP_USER_AGENT="Desk/1.0")
    return request


def _visit(user, session):
    request = _request(user, session)
    _Middleware(lambda _request: HttpResponse("OK"))(request)
    return request


def _switch_request(request, *, start: bool) -> None:
    other = _User("alice" if start else "staff-7")
    middleware = _Middleware(lambda _request: HttpResponse("OK"))
    with (
        middleware.impersonate(request, other, reason="ticket 4711")
        if start
        else middleware.end_impersonation(request, other)
    ):
        request.user = other


@pytest.fixture
def django_settings():
    """Settings a scenario can change: the registry, and the keys as they are rotated."""

    fixed = {"SESSION_ARMOR_REQUIRE_ESTABLISH": True, "SESSION_ARMOR_AUDIT_PEPPER": "p" * 32}
    applied: list[override_settings] = []

    def use(**changed) -> None:
        while applied:
            applied.pop().disable()
        applied.append(override_settings(**fixed, **changed))
        applied[-1].enable()

    with patch("session_armor.adapters.django.session.time.time", return_value=NOW + 10):
        yield use
        while applied:
            applied.pop().disable()


@pytest.mark.parametrize("operation", ["request", "start", "end"])
def test_in_django_no_session_outlives_the_end_of_all_sessions_either(
    operation: str, django_settings
) -> None:
    alice, staff = _User("alice"), _User("staff-7")

    def scenario(registry: SteppedRegistry):
        django_settings(SESSION_ARMOR_REGISTRY=registry, SESSION_ARMOR_STATE_KEY=OLD)
        request = _request(staff, _Session())
        _Middleware(lambda _request: HttpResponse("OK")).establish(request)
        request = _visit(staff, request.session)
        if operation != "start":
            _switch_request(request, start=True)
            request = _visit(alice, request.session)
        if operation == "request":
            django_settings(
                SESSION_ARMOR_REGISTRY=registry,
                SESSION_ARMOR_STATE_KEY=NEW,
                SESSION_ARMOR_STATE_KEY_FALLBACKS=[OLD],
            )
        before = copy.deepcopy(dict(request.session))

        def act() -> None:
            if operation == "request":
                _visit(alice, request.session)
            else:
                _switch_request(request, start=operation == "start")

        def check(results) -> None:
            assert not isinstance(results[1], Exception), results[1]
            for state in (before, dict(request.session)):
                for who in (alice, staff):
                    evidence = _visit(who, _Session(copy.deepcopy(state))).session_assurance
                    assert not evidence.trusted, "a session of the actor outlived it"

        # Without the links of anyone impersonating the actor: there are none.
        return [
            act,
            lambda: sessions.end_all_sessions(staff, end_impersonations=False),
        ], check

    assert every_order(scenario) > 20
