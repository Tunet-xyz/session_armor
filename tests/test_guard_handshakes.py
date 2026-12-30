"""The engine's answer to a signed-in user who asks for a WebSocket."""

from __future__ import annotations

import copy
import json
import logging
from collections.abc import Callable

import pytest

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
    SessionVerdict,
    _handshakes,
)
from session_armor.registry import InMemorySessionRegistry

KEY = "k" * 32
OLD_KEY = "o" * 32
NOW = 1_000_000.0
IDLE = 1_800
ABSOLUTE = 28_800
ALICE = SessionIdentity("alice", ("alice", "staff"))
STAFF = SessionIdentity("staff", ("staff",))
LAPTOP = ClientContext(remote_addr="10.0.0.1", user_agent="Laptop/1.0")
PHONE = ClientContext(remote_addr="10.0.0.2", user_agent="Phone/1.0")
EVIL = "https://evil.example"

Session = dict[str, object]
Audit = Callable[[], list[dict[str, object]]]


def guard(
    registry: InMemorySessionRegistry | None = None,
    *,
    key: str = KEY,
    sessions_valid_after=None,
    **options: object,
) -> SessionGuard:
    settings: dict[str, object] = {
        "idle_timeout": IDLE,
        "absolute_timeout": ABSOLUTE,
        "registry_touch_interval": 60,
        "require_establish": registry is not None,
    }
    return SessionGuard(
        SessionArmorConfig(state_key=key, **{**settings, **options}),  # type: ignore[arg-type]
        registry=registry,
        sessions_valid_after=sessions_valid_after,
    )


def signed_in(engine: SessionGuard, now: float = NOW) -> Session:
    session: Session = {"user": "alice"}
    engine.establish(session, ALICE, LAPTOP, now=now)
    return session


def ask(
    engine: SessionGuard,
    session: Session,
    client: ClientContext = LAPTOP,
    now: float = NOW,
    identity: SessionIdentity = ALICE,
    origin: str | None = None,
) -> SessionVerdict:
    before = copy.deepcopy(session)
    verdict = engine.evaluate_handshake(session, identity, client, foreign_origin=origin, now=now)
    assert session == before
    assert verdict.ok == verdict.assurance.trusted
    assert verdict.violation == (None if verdict.ok else verdict.assurance.reason)
    return verdict


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Audit:
    """Returns the events since it was last called."""

    caplog.set_level(logging.DEBUG)

    def events() -> list[dict[str, object]]:
        found = [
            {"level": each.levelname, **json.loads(each.getMessage().split(" ", 1)[1])}
            for each in caplog.records
            if each.name == "security.audit"
        ]
        caplog.clear()
        return found

    return events


# -- who gets one -------------------------------------------------------------


@pytest.mark.parametrize("registered", [True, False])
def test_a_session_that_would_be_served_gets_one(registered: bool, audit: Audit) -> None:
    registry = InMemorySessionRegistry() if registered else None
    engine = guard(registry)
    session = signed_in(engine)
    kept = registry.records("alice") if registry is not None else ()
    audit()

    verdict = ask(engine, session, now=NOW + 700)

    assert verdict == SessionVerdict(verdict.assurance)
    assert verdict.assurance.verified_at == NOW + 700
    assert verdict.assurance.last_activity_at == NOW
    assert verdict.assurance.binding_factors == ("ip", "user_agent")
    assert audit() == []
    # It is no activity of the user. A request says the same of the session.
    if registry is not None:
        assert registry.records("alice") == kept
    served = engine.evaluate(session, ALICE, LAPTOP, now=NOW + 700)
    assert served.assurance.session_identifier == verdict.assurance.session_identifier


def test_the_time_is_now_if_nobody_says_otherwise() -> None:
    engine = guard()
    session: Session = {}
    engine.establish(session, ALICE, LAPTOP)
    assert engine.evaluate_handshake(session, ALICE, LAPTOP).ok
    assert ask(engine, session).violation == "future_security_state"


def test_a_session_signed_with_an_old_key_gets_one_and_stays_as_it_is() -> None:
    session = signed_in(guard(key=OLD_KEY))
    assert ask(guard(state_key_fallbacks=[OLD_KEY]), session).ok
    assert ask(guard(), session).violation == "state_integrity_failure"


# -- who does not -------------------------------------------------------------


def moved(session: Session) -> None:
    session["_sa_started_at"] = NOW - 1


@pytest.mark.parametrize(
    ("change", "reason", "named"),
    [
        (dict.clear, "session_not_established", False),
        (lambda session: session.pop("_sa_version"), "partial_security_state", False),
        (lambda session: session.pop("_sa_nonce"), "partial_security_state", False),
        (lambda session: session.update(_sa_nonce=["x"]), "invalid_security_state", False),
        (moved, "state_integrity_failure", False),
    ],
)
def test_a_state_that_proves_nothing_gets_none(
    change: Callable[[Session], object], reason: str, named: bool, audit: Audit
) -> None:
    """Also where the first request may bind a session: a handshake cannot."""

    engine = guard()
    session = signed_in(engine)
    audit()
    change(session)

    assert ask(engine, session).violation == reason
    [event] = audit()
    assert (event["event"], event["reason"]) == ("session.connection_refused", reason)
    assert (event["uid"], event["connection"]) == ("alice", "websocket")
    assert event["level"] == "WARNING" and ("sid" in event) is named


@pytest.mark.parametrize(
    ("options", "asked", "reason", "level"),
    [
        ({}, {"now": NOW + IDLE + 1}, "idle_timeout", "INFO"),
        ({}, {"now": NOW + ABSOLUTE + 1}, "absolute_timeout", "INFO"),
        ({}, {"client": PHONE}, "fingerprint_mismatch", "WARNING"),
        ({}, {"identity": SessionIdentity("alice", ("alice",))}, "claim_drift", "WARNING"),
        ({"sessions_valid_after": lambda _who: NOW + 1}, {}, "session_revoked", "WARNING"),
        ({"sessions_valid_after": lambda _who: "x"}, {}, "session_evaluation_error", "WARNING"),
    ],
)
def test_a_session_that_would_be_ended_gets_none_and_goes_on(
    options: dict[str, object], asked: dict[str, object], reason: str, level: str, audit: Audit
) -> None:
    registry = InMemorySessionRegistry()
    session = signed_in(guard(registry))
    kept = registry.records("alice")
    [began] = audit()
    engine = guard(registry, **options)

    assert ask(engine, session, **asked).violation == reason  # type: ignore[arg-type]

    [event] = audit()
    assert (event["event"], event["reason"]) == ("session.connection_refused", reason)
    assert (event["level"], event["sid"]) == (level, began["sid"])
    assert event.get("factors") == (
        ["ip", "user_agent"] if reason == "fingerprint_mismatch" else None
    )
    # Ending it is for a request, whose answer can take the cookie away.
    assert registry.records("alice") == kept
    assert ask(guard(registry), session).ok


def test_a_session_that_was_ended_gets_none(audit: Audit) -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    session = signed_in(engine)
    engine.end_all_sessions("alice")
    audit()

    assert ask(engine, session).violation == "session_ended"
    assert [event["reason"] for event in audit()] == ["session_ended"]


def test_an_old_copy_of_a_session_that_goes_on_gets_none() -> None:
    """The record says that the session is in use. This copy is not."""

    engine = guard(InMemorySessionRegistry())
    session = signed_in(engine)
    copy_of_it = copy.deepcopy(session)
    for minutes in range(5, 45, 5):
        assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + 60 * minutes).ok

    assert ask(engine, session, now=NOW + 2_400).ok
    assert ask(engine, copy_of_it, now=NOW + 2_400).violation == "idle_timeout"
    # A connection that has been open since then is another matter.
    assert engine.recheck(copy_of_it, ALICE, LAPTOP, now=NOW + 2_400).ok


def test_an_error_in_the_configuration_is_no_refusal() -> None:
    def valid_after(_who: SessionIdentity) -> float:
        raise SessionConfigurationError("no such table")

    session = signed_in(guard())
    with pytest.raises(SessionConfigurationError, match="no such table"):
        ask(guard(sessions_valid_after=valid_after), session)
    with pytest.raises(TypeError, match="SessionIdentity"):
        guard().evaluate_handshake(session, "alice", LAPTOP)  # type: ignore[arg-type]


# -- pages of other sites -----------------------------------------------------


@pytest.mark.parametrize("trouble", [None, "timed out", "another client", "nothing", "broken"])
def test_a_page_of_another_site_gets_none_whatever_the_session_is_like(
    trouble: str | None, audit: Audit
) -> None:
    def fail(_who: SessionIdentity) -> float:
        raise ConnectionError("the database is down")

    engine = guard(sessions_valid_after=fail if trouble == "broken" else None)
    session = signed_in(engine)
    [began] = audit()
    if trouble == "nothing":
        session = {"user": "alice"}

    verdict = ask(
        engine,
        session,
        PHONE if trouble == "another client" else LAPTOP,
        NOW + (IDLE + 1 if trouble == "timed out" else 0),
        origin=EVIL,
    )

    assert verdict.violation == "foreign_origin"
    [event] = audit()
    assert event == {
        "level": "WARNING",
        "event": "session.connection_refused",
        "reason": "foreign_origin",
        "connection": "websocket",
        "origin": EVIL,
        "uid": "alice",
        "ip_hash": event["ip_hash"],
        **({} if trouble == "nothing" else {"sid": began["sid"]}),
    }


def test_the_event_says_who_was_using_the_session(audit: Audit) -> None:
    engine = guard(require_establish=True)
    session: Session = {}
    engine.establish(session, STAFF, LAPTOP, now=NOW)
    engine.impersonate(session, STAFF, ALICE, LAPTOP, reason="ticket 7", now=NOW)
    audit()

    assert ask(engine, session).assurance.impersonator == "staff"
    assert not ask(engine, session, origin=EVIL).ok
    assert not ask(engine, session, PHONE).ok

    assert [(event["reason"], event["actor"]) for event in audit()] == [
        ("foreign_origin", "staff"),
        ("fingerprint_mismatch", "staff"),
    ]


# -- what is said how often ---------------------------------------------------


def test_a_page_that_tries_again_and_again_is_one_event(
    audit: Audit, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = guard()
    session, other = signed_in(engine), signed_in(engine)
    audit()
    nearby = ClientContext(remote_addr="10.0.0.9", user_agent="Laptop/1.0")

    def refused(*args: object, **how: object) -> int:
        assert not ask(engine, *args, **how).ok  # type: ignore[arg-type]
        return len(audit())

    late = NOW + IDLE + 1
    assert [refused(session, now=late + each) for each in range(4)] == [1, 0, 0, 0]
    # Each of these is something else.
    assert refused(other, now=late) == 1
    assert refused(session, PHONE) == 1
    assert refused(session, nearby) == 1
    assert refused(session, origin=EVIL) == 1
    assert refused(session, origin="https://other.example") == 1
    assert refused(session, now=NOW + ABSOLUTE + 1) == 1
    assert refused(session, origin=EVIL) == refused(session, now=late) == 0

    # Time goes by.
    since = _handshakes.time.monotonic()
    monkeypatch.setattr(_handshakes.time, "monotonic", lambda: since + 601)
    assert refused(session, now=late) == 1


def test_a_change_that_is_only_observed_is_reported_once(
    audit: Audit, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = guard(binding_enforcement="observe")
    session = signed_in(engine)
    [began] = audit()
    both = ("ip", "user_agent")

    first, again = ask(engine, session, PHONE), ask(engine, session, PHONE)

    assert (first.binding_changed, first.changed_factors) == (True, both)
    assert (again.binding_changed, again.changed_factors) == (False, ())
    assert first.assurance == again.assurance
    assert first.assurance.trusted and first.assurance.binding_factors == ()
    [event] = audit()
    assert (event["event"], event["level"]) == ("session.binding_changed", "WARNING")
    assert (event["sid"], event["factors"]) == (began["sid"], list(both))

    # The client the session is bound to is no news, and neither is a refusal.
    assert not ask(engine, session).binding_changed
    assert ask(engine, session, PHONE, now=NOW + IDLE + 1).violation == "idle_timeout"
    assert [event["event"] for event in audit()] == ["session.connection_refused"]
    # The next request binds the session to the other client.
    assert engine.evaluate(session, ALICE, PHONE, now=NOW).binding_changed
    audit()
    assert ask(engine, session, PHONE) == SessionVerdict(ask(engine, session, PHONE).assurance)
    assert audit() == []
