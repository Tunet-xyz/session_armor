"""A sign-in and the signal that ends it at the same moment, in every order."""

from __future__ import annotations

import copy
from unittest.mock import patch

import pytest
from django.http import HttpResponse
from django.test import RequestFactory, override_settings

from session_armor import ClientContext, SessionArmorConfig, SessionGuard, SessionIdentity
from session_armor.adapters.django import SessionSecurityMiddleware, sessions
from session_armor.identity_provider import ProviderSession, ProviderSessionEnded

from .interleaving import SteppedRegistry, every_order

NOW = 1_000_000.0
ISSUER, SUB, SID = "https://idp.example.com", "00u1", "the provider's session"
ALICE, STAFF = SessionIdentity("alice"), SessionIdentity("staff-7")
DESK = ClientContext(remote_addr="10.0.0.9", user_agent="Desk/1.0")

NAMED = {
    "session": {"session_id": SID},
    "user there": {"subject": SUB},
    "user here": {"users": ["alice"]},
}


def engine(registry, key: str = "k" * 32, fallbacks=()) -> SessionGuard:
    config = SessionArmorConfig(
        state_key=key, state_key_fallbacks=fallbacks, require_establish=True
    )
    return SessionGuard(config, registry=registry)


def alive(guard: SessionGuard, session, *identities: SessionIdentity) -> bool:
    return any(
        guard.evaluate(copy.deepcopy(session), identity, DESK, now=NOW + 60).ok
        for identity in identities or (ALICE,)
    )


def signing_in(guard: SessionGuard, session, *, issued: float = -5, session_id=SID):
    provider = ProviderSession(ISSUER, SUB, NOW + issued, session_id)
    return lambda: guard.establish(session, ALICE, DESK, now=NOW, provider=provider)


def signal(guard: SessionGuard, *, issued: float = 0, **named):
    return lambda: guard.end_provider_sessions(
        ISSUER, issued_at=NOW + issued, now=NOW, **named
    )


@pytest.mark.parametrize("named", NAMED.values(), ids=NAMED)
def test_no_sign_in_outlives_the_signal_that_ends_it(named) -> None:
    outcomes = set()

    def scenario(registry: SteppedRegistry):
        guard = engine(registry)
        session: dict[str, object] = {}

        def check(results) -> None:
            refused, ended = results
            assert refused is None or isinstance(refused, ProviderSessionEnded), refused
            assert ended in (0, 1), ended
            assert not session or not alive(guard, session), "the sign-in outlived the signal"
            assert registry.records("alice") == (), "a record was left behind"
            outcomes.add((refused is None, ended))

        return [signing_in(guard, session), signal(guard, **named)], check

    assert every_order(scenario) > 20
    # Refused where the signal came first, and ended where the sign-in did.
    assert (False, 0) in outcomes and (True, 1) in outcomes


def test_nor_does_one_that_does_not_say_which_session_it_came_from() -> None:
    def scenario(registry: SteppedRegistry):
        guard = engine(registry)
        session: dict[str, object] = {}

        def check(results) -> None:
            assert not isinstance(results[1], Exception), results[1]
            assert not session or not alive(guard, session), "the sign-in outlived the signal"

        return [
            signing_in(guard, session, session_id=None),
            signal(guard, subject=SUB, session_id=SID),
        ], check

    assert every_order(scenario) > 100


@pytest.mark.parametrize("named", NAMED.values(), ids=NAMED)
def test_a_signal_from_before_a_sign_in_never_ends_it(named) -> None:
    def scenario(registry: SteppedRegistry):
        guard = engine(registry)
        session: dict[str, object] = {}

        def check(results) -> None:
            assert results == [None, 0]
            assert alive(guard, session)

        # Delivered late: the user has signed in at the provider again since.
        return [signing_in(guard, session), signal(guard, issued=-600, **named)], check

    assert every_order(scenario) > 10


@pytest.mark.parametrize("start", [True, False], ids=["started", "ended"])
@pytest.mark.parametrize("named", [NAMED["session"], NAMED["user there"]], ids=["session", "user"])
def test_a_signal_reaches_a_session_whose_impersonation_is_being(start: bool, named) -> None:
    def scenario(registry: SteppedRegistry):
        guard = engine(registry)
        session: dict[str, object] = {}
        provider = ProviderSession(ISSUER, SUB, NOW - 5, SID)
        guard.establish(session, STAFF, DESK, now=NOW, provider=provider)
        if not start:
            guard.impersonate(session, STAFF, ALICE, DESK, reason="ticket 4711", now=NOW)
        switched = copy.deepcopy(session)

        def switch() -> None:
            if start:
                guard.impersonate(switched, STAFF, ALICE, DESK, reason="x", now=NOW)
            else:
                guard.end_impersonation(switched, ALICE, STAFF, DESK, now=NOW)

        def check(results) -> None:
            assert not isinstance(results[1], Exception), results[1]
            for state in (session, switched):
                assert not alive(guard, state, ALICE, STAFF), "a session outlived the signal"
            assert registry.records("staff-7") == (), "a record was left behind"

        return [switch, signal(guard, **named)], check

    assert every_order(scenario) > 20


def test_a_signal_delivered_twice_at_once_ends_each_session_once() -> None:
    def scenario(registry: SteppedRegistry):
        guard = engine(registry)
        session: dict[str, object] = {}
        signing_in(guard, session)()

        def check(results) -> None:
            assert sum(results) == 1, results
            assert not alive(guard, session)

        return [signal(guard, **NAMED["session"]), signal(guard, **NAMED["session"])], check

    assert every_order(scenario) > 20


def test_a_request_of_a_session_beside_the_signal_does_not_keep_it() -> None:
    def scenario(registry: SteppedRegistry):
        session: dict[str, object] = {}
        signing_in(engine(registry, "o" * 32), session)()
        # With a new state key, so that the request writes its state again.
        guard = engine(registry, "n" * 32, ["o" * 32])
        mine = copy.deepcopy(session)

        def check(results) -> None:
            assert results[1] == 1, results[1]
            assert not alive(guard, session) and not alive(guard, mine)

        return [
            lambda: guard.evaluate(mine, ALICE, DESK, now=NOW + 1800 - 1),
            signal(guard, **NAMED["user there"]),
        ], check

    assert every_order(scenario) > 5


# --- the Django adapter makes the same calls ----------------------------------------------------


class _User:
    is_authenticated = True
    sub = "alice"
    email = "alice@example.com"


class _Session(dict):
    def cycle_key(self) -> None:
        return None

    def flush(self) -> None:
        self.clear()


def _middleware() -> SessionSecurityMiddleware:
    return SessionSecurityMiddleware(lambda _request: HttpResponse("OK"))


def _request(session):
    request = RequestFactory().get("/")
    request.user, request.session = _User(), session
    request.META.update(REMOTE_ADDR="10.0.0.9", HTTP_USER_AGENT="Desk/1.0")
    return request


@pytest.mark.parametrize("named", NAMED.values(), ids=NAMED)
def test_in_django_no_sign_in_outlives_the_signal_either(named) -> None:
    def scenario(registry: SteppedRegistry):
        settings = override_settings(
            SESSION_ARMOR_REQUIRE_ESTABLISH=True, SESSION_ARMOR_REGISTRY=registry
        )
        settings.enable()
        request = _request(_Session())
        provider = ProviderSession(ISSUER, SUB, NOW - 5, SID)

        def check(results) -> None:
            refused, ended = results
            assert refused is None or isinstance(refused, ProviderSessionEnded), refused
            assert ended in (0, 1), ended
            again = _request(request.session)
            _middleware()(again)
            settings.disable()
            assert not again.session_assurance.trusted, "the sign-in outlived the signal"
            assert registry.records("alice") == ()

        return [
            lambda: _middleware().establish(request, provider=provider),
            lambda: sessions.end_provider_sessions(ISSUER, issued_at=NOW, now=NOW, **named),
        ], check

    with patch("session_armor.adapters.django.session.time.time", return_value=NOW):
        assert every_order(scenario) > 20
