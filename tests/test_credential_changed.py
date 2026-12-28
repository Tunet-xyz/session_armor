"""A changed password or second factor ends the user's other sessions."""

from __future__ import annotations

import json
import logging
from unittest.mock import patch

import pytest
from django.http import HttpResponse
from django.test import RequestFactory, override_settings

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor.adapters.django import SessionSecurityMiddleware, sessions
from session_armor.registry import InMemorySessionRegistry

KEY = "k" * 32
NOW = 1_000_000.0
ALICE = SessionIdentity("alice")
LAPTOP = ClientContext(remote_addr="10.0.0.1", user_agent="Laptop/1.0")
PHONE = ClientContext(remote_addr="10.0.0.2", user_agent="Phone/1.0")


def ended_events(caplog) -> list[dict]:
    events = [
        json.loads(record.getMessage().split(" ", 1)[1])
        for record in caplog.records
        if record.name == "security.audit"
    ]
    return [event for event in events if event.get("event") == "session.ended"]


# --- the engine --------------------------------------------------------------------------------


def engine() -> SessionGuard:
    return SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True),
        registry=InMemorySessionRegistry(),
    )


def engine_sign_in(guard: SessionGuard, client: ClientContext) -> dict:
    session: dict = {}
    guard.establish(session, ALICE, client, now=NOW)
    return session


def test_the_engine_ends_every_session_but_the_one_that_made_the_change(caplog) -> None:
    guard = engine()
    laptop, phone = engine_sign_in(guard, LAPTOP), engine_sign_in(guard, PHONE)
    keep = guard.session_identifier(laptop, ALICE)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        assert guard.credential_changed("alice", keep=keep, credential="password") == 1

    assert guard.evaluate(laptop, ALICE, LAPTOP, now=NOW + 1).ok
    assert guard.evaluate(phone, ALICE, PHONE, now=NOW + 1).violation == "session_ended"
    (event,) = ended_events(caplog)
    assert (event["reason"], event["credential"], event["count"], event["uid"]) == (
        "credential_changed",
        "password",
        1,
        "alice",
    )


def test_without_a_session_to_keep_the_engine_ends_them_all(caplog) -> None:
    guard = engine()
    laptop, phone = engine_sign_in(guard, LAPTOP), engine_sign_in(guard, PHONE)

    assert guard.credential_changed("alice", credential="mfa_removed") == 2

    assert guard.evaluate(laptop, ALICE, LAPTOP, now=NOW + 1).violation == "session_ended"
    assert guard.evaluate(phone, ALICE, PHONE, now=NOW + 1).violation == "session_ended"
    # Nothing left to end is not an event.
    with caplog.at_level(logging.INFO, logger="security.audit"):
        assert guard.credential_changed("alice") == 0
    assert ended_events(caplog) == []


def test_another_users_change_ends_nothing_of_mine() -> None:
    guard = engine()
    laptop = engine_sign_in(guard, LAPTOP)

    assert guard.credential_changed("bob") == 0
    assert guard.evaluate(laptop, ALICE, LAPTOP, now=NOW + 1).ok


@pytest.mark.parametrize("credential", ["", "Password", "a b", "x" * 65, "1st", None, 5, "pass\n"])
def test_the_credential_is_a_short_name(credential: object) -> None:
    guard = engine()
    laptop = engine_sign_in(guard, LAPTOP)

    with pytest.raises(ValueError, match="credential"):
        guard.credential_changed("alice", credential=credential)  # type: ignore[arg-type]
    # A refused call ends nothing.
    assert guard.evaluate(laptop, ALICE, LAPTOP, now=NOW + 1).ok
    for keep in ("", 5):
        with pytest.raises(ValueError, match="keep"):
            guard.credential_changed("alice", keep=keep)  # type: ignore[arg-type]


def test_the_engine_needs_a_registry() -> None:
    guard = SessionGuard(SessionArmorConfig(state_key=KEY))

    with pytest.raises(SessionConfigurationError):
        guard.credential_changed("alice")


# --- Django ------------------------------------------------------------------------------------


class FakeUser:
    is_authenticated = True

    def __init__(self, sub: str = "alice") -> None:
        self.sub = sub
        self.email = f"{sub}@example.com"


class FakeSession(dict):
    def cycle_key(self) -> None:
        self["_cycled"] = self.get("_cycled", 0) + 1

    def flush(self) -> None:
        self.clear()


def ok(_request):
    return HttpResponse("OK")


def request_for(user, *, session=None, ip: str = "10.0.0.1", agent: str = "Laptop/1.0"):
    request = RequestFactory().get("/")
    request.user = user
    request.session = FakeSession() if session is None else session
    request.META["REMOTE_ADDR"] = ip
    request.META["HTTP_USER_AGENT"] = agent
    return request


def at(now: float):
    return patch("session_armor.adapters.django.session.time.time", return_value=now)


def sign_in(user, **client):
    request = request_for(user, **client)
    with at(NOW):
        SessionSecurityMiddleware(ok).establish(request)
    return request.session


def status(user, session, **client) -> int:
    with at(NOW + 1):
        return SessionSecurityMiddleware(ok)(
            request_for(user, session=session, **client)
        ).status_code


PHONE_CLIENT = {"ip": "10.0.0.2", "agent": "Phone/1.0"}


@pytest.fixture
def registry():
    store = InMemorySessionRegistry()
    with override_settings(
        SESSION_ARMOR_REGISTRY=store,
        SESSION_ARMOR_STATE_KEY=KEY,
        SESSION_ARMOR_REQUIRE_ESTABLISH=True,
    ):
        yield store


def test_django_keeps_the_session_that_made_the_change_with_a_new_key(registry, caplog) -> None:
    alice = FakeUser()
    laptop, phone = sign_in(alice), sign_in(alice, **PHONE_CLIENT)
    cycled = laptop.get("_cycled", 0)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        count = sessions.credential_changed(request_for(alice, session=laptop))

    assert count == 1
    assert laptop["_cycled"] == cycled + 1
    assert status(alice, laptop) == 200
    assert status(alice, phone, **PHONE_CLIENT) == 302
    (event,) = ended_events(caplog)
    assert (event["reason"], event["credential"], event["count"]) == (
        "credential_changed",
        "password",
        1,
    )


def test_a_change_from_a_signed_out_browser_ends_every_session(registry) -> None:
    alice = FakeUser()
    laptop, phone = sign_in(alice), sign_in(alice, **PHONE_CLIENT)
    reset = request_for(alice)  # the browser that followed the reset link

    assert sessions.credential_changed(reset, credential="password_reset") == 2

    assert "_cycled" not in reset.session
    assert status(alice, laptop) == 302
    assert status(alice, phone, **PHONE_CLIENT) == 302


def test_an_administrators_change_ends_the_users_sessions_and_not_their_own(registry) -> None:
    alice, admin = FakeUser(), FakeUser("admin")
    laptop = sign_in(alice)
    desk = sign_in(admin, ip="10.0.0.9", agent="Desk/1.0")
    request = request_for(admin, session=desk, ip="10.0.0.9", agent="Desk/1.0")

    assert sessions.credential_changed(request, alice) == 1

    assert status(alice, laptop) == 302
    assert status(admin, desk, ip="10.0.0.9", agent="Desk/1.0") == 200


def test_keep_current_can_be_turned_off(registry) -> None:
    alice = FakeUser()
    laptop, phone = sign_in(alice), sign_in(alice, **PHONE_CLIENT)

    count = sessions.credential_changed(
        request_for(alice, session=laptop), credential="mfa_removed", keep_current=False
    )

    assert count == 2
    assert status(alice, laptop) == 302
    assert status(alice, phone, **PHONE_CLIENT) == 302


def test_django_refuses_a_credential_that_is_not_a_name(registry) -> None:
    alice = FakeUser()
    laptop = sign_in(alice)

    with pytest.raises(ValueError, match="credential"):
        sessions.credential_changed(request_for(alice, session=laptop), credential="My Password")
    assert status(alice, laptop) == 200


def test_the_receiver_ends_the_other_sessions(registry) -> None:
    alice = FakeUser()
    laptop, phone = sign_in(alice), sign_in(alice, **PHONE_CLIENT)

    SessionSecurityMiddleware.end_sessions_on_credential_change(
        sender=FakeUser,
        request=request_for(alice, session=laptop),
        user=alice,
        credential="mfa_added",
    )

    assert status(alice, laptop) == 200
    assert status(alice, phone, **PHONE_CLIENT) == 302


def test_the_receiver_never_fails_the_change_that_was_saved(registry, caplog) -> None:
    alice = FakeUser()
    laptop = sign_in(alice)
    receive = SessionSecurityMiddleware.end_sessions_on_credential_change

    # Nothing to act on.
    receive(sender=FakeUser, request=None, user=alice)
    receive(sender=FakeUser, request=request_for(alice), user=None)
    receive(sender=FakeUser, request=object(), user=alice)
    assert status(alice, laptop) == 200

    with (
        patch.object(registry, "records", side_effect=RuntimeError("the registry is down")),
        caplog.at_level(logging.ERROR, logger="session_armor.session"),
    ):
        receive(sender=FakeUser, request=request_for(alice, session=laptop), user=alice)
    assert "could not end the other sessions after a credential changed" in caplog.text


def test_without_a_registry_the_receiver_does_nothing_and_the_call_says_why() -> None:
    alice = FakeUser()
    with override_settings(SESSION_ARMOR_STATE_KEY=KEY):
        request = request_for(alice)
        SessionSecurityMiddleware.end_sessions_on_credential_change(
            sender=FakeUser, request=request, user=alice
        )
        with pytest.raises(SessionConfigurationError, match="SESSION_ARMOR_REGISTRY"):
            sessions.credential_changed(request)
