"""Requests that a page sends by itself keep no session alive."""

from __future__ import annotations

import copy
import json
import logging
import random
from collections.abc import Callable
from typing import Any

import pytest

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionAssurance,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
    TimeLeft,
)
from session_armor._activity import (
    check_passive_paths,
    check_status_path,
    got_events,
    is_passive,
    opens_events,
    page_status,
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


class World:
    """An engine and a session of alice's, which began ``NOW``."""

    def __init__(self, *, registered: bool = True, valid_after=None, **options: Any) -> None:
        self.registry = InMemorySessionRegistry() if registered else None
        settings = {"state_key": KEY, "require_establish": True, "idle_timeout": IDLE, **options}
        self.guard = SessionGuard(
            SessionArmorConfig(**settings),  # type: ignore[arg-type]
            registry=self.registry,
            sessions_valid_after=valid_after,
        )
        self.session: dict[str, object] = {}
        self.guard.establish(self.session, ALICE, LAPTOP, now=NOW)

    def ask(self, after: float, client: ClientContext = LAPTOP, *, passive: bool = True, **more):
        return self.guard.evaluate(
            self.session, more.get("identity", ALICE), client, now=NOW + after, passive=passive
        )

    @property
    def seen(self) -> list[float]:
        """When the registry says that alice's sessions were used."""

        assert self.registry is not None
        return [record.last_seen_at for record in self.registry.records("alice")]


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Callable[[], list[dict[str, Any]]]:
    """The audit events since it was last called."""

    caplog.set_level(logging.INFO, "security.audit")

    def events() -> list[dict[str, Any]]:
        found = [
            json.loads(each.getMessage().partition(" ")[2])
            for each in caplog.records
            if each.name == "security.audit"
        ]
        caplog.clear()
        return found

    return events


# -- the engine ---------------------------------------------------------------


def test_a_passive_request_is_verified_and_changes_nothing() -> None:
    world = World()
    before = copy.deepcopy(world.session)

    verdict = world.ask(700)

    assert verdict.ok and verdict.assurance.trusted
    assert verdict.assurance.verified_at == NOW + 700
    # It says when the user was active, which was not now.
    assert verdict.assurance.last_activity_at == NOW
    assert world.session == before
    assert world.seen == [NOW]


@pytest.mark.parametrize("registered", [True, False])
def test_a_page_that_goes_on_asking_does_not_keep_its_session(registered: bool) -> None:
    left_open = World(registered=registered)
    in_use = World(registered=registered)

    for after in range(60, IDLE + 1, 60):
        assert left_open.ask(after).ok
        assert in_use.ask(after, passive=False).ok

    assert left_open.ask(IDLE + 1).violation == "idle_timeout"
    assert left_open.session == {}
    assert in_use.ask(IDLE + 1, passive=False).ok


def test_the_idle_timeout_runs_from_what_the_user_did_last() -> None:
    world = World()
    assert world.ask(900).ok
    assert world.ask(1_000, passive=False).ok
    assert world.seen == [NOW + 1_000]
    assert world.ask(1_000 + IDLE).assurance.last_activity_at == NOW + 1_000

    assert world.ask(1_000 + IDLE + 1).violation == "idle_timeout"


def test_any_order_of_requests_times_out_from_the_last_that_counts() -> None:
    for seed in range(60):
        chance = random.Random(seed)
        world = World(registered=chance.random() < 0.5, absolute_timeout=ABSOLUTE)
        after = last = 0.0
        while True:
            after += chance.choice([1, 59, 60, 61, 600, IDLE - 1, IDLE, IDLE + 1])
            passive = chance.random() < 0.7
            expected = (
                "absolute_timeout"
                if after > ABSOLUTE
                else "idle_timeout"
                if after - last > IDLE
                else None
            )
            assert world.ask(after, passive=passive).violation == expected, (seed, after)
            if expected is not None:
                break
            if not passive:
                last = after


def _other_client(world: World) -> dict[str, Any]:
    return {"client": PHONE}


def _ended(world: World) -> dict[str, Any]:
    assert world.guard.end_all_sessions("alice") == 1
    return {}


def _other_claims(world: World) -> dict[str, Any]:
    return {"identity": SessionIdentity("alice", ("alice", "admin"))}


def _altered(world: World) -> dict[str, Any]:
    world.session["_sa_seen_at"] = NOW + 1
    return {}


def _never_established(world: World) -> dict[str, Any]:
    world.guard.discard_state(world.session)
    return {}


def _over(world: World) -> dict[str, Any]:
    return {"after": ABSOLUTE + 1}


@pytest.mark.parametrize(
    ("happens", "reason"),
    [
        (_other_client, "fingerprint_mismatch"),
        (_ended, "session_ended"),
        (_other_claims, "claim_drift"),
        (_altered, "state_integrity_failure"),
        (_never_established, "session_not_established"),
        (_over, "absolute_timeout"),
    ],
)
def test_it_is_refused_like_any_other_request(happens, reason: str, audit) -> None:
    outcomes = []
    for passive in (True, False):
        world = World()
        found = {"after": 700, **happens(world)}
        audit()

        verdict = world.ask(**found, passive=passive)

        assert verdict.violation == reason
        assert not verdict.assurance.trusted
        [event] = audit()
        assert event["event"] == "session.terminated"
        event.pop("sid", None)
        outcomes.append((event, world.session, world.seen))
    assert outcomes[0] == outcomes[1]


def test_it_is_refused_when_the_sessions_of_the_user_were_revoked() -> None:
    world = World(valid_after=lambda _identity: NOW + 1)

    assert world.ask(5).violation == "session_revoked"
    assert world.session == {}


def test_the_first_request_of_a_session_binds_it_whoever_sent_it() -> None:
    engine = SessionGuard(SessionArmorConfig(state_key=KEY, idle_timeout=IDLE))
    session: dict[str, object] = {}

    first = engine.evaluate(session, ALICE, LAPTOP, now=NOW, passive=True)

    assert first.ok and first.assurance.established_at == NOW
    # So nobody else can be the first.
    stolen = engine.evaluate(dict(session), ALICE, PHONE, now=NOW + 1, passive=True)
    assert stolen.violation == "fingerprint_mismatch"
    late = engine.evaluate(session, ALICE, LAPTOP, now=NOW + IDLE + 1, passive=True)
    assert late.violation == "idle_timeout"


def test_a_changed_client_that_is_only_observed_is_reported_once(audit) -> None:
    world = World(binding_enforcement="observe")
    audit()

    first = world.ask(60, PHONE)
    second = world.ask(120, PHONE)

    assert first.binding_changed and first.changed_factors == ("ip", "user_agent")
    assert second.ok and not second.binding_changed
    assert [event["event"] for event in audit()] == ["session.binding_changed"]
    # It is bound to this client, and was still not used.
    assert second.assurance.last_activity_at == NOW


def test_a_state_of_a_retired_key_is_signed_again_and_not_used() -> None:
    registry = InMemorySessionRegistry()
    old = SessionGuard(
        SessionArmorConfig(state_key=OLD_KEY, require_establish=True), registry=registry
    )
    session: dict[str, object] = {}
    old.establish(session, ALICE, LAPTOP, now=NOW)
    both = SessionGuard(
        SessionArmorConfig(state_key=KEY, state_key_fallbacks=(OLD_KEY,), require_establish=True),
        registry=registry,
    )

    assert both.evaluate(session, ALICE, LAPTOP, now=NOW + 700, passive=True).ok

    [record] = registry.records("alice")
    assert record.last_seen_at == NOW
    assert session["_sa_seen_at"] == NOW
    new = SessionGuard(SessionArmorConfig(state_key=KEY))
    assert new.evaluate(session, ALICE, LAPTOP, now=NOW + 701, passive=True).ok


def test_an_impersonated_session_is_not_used_either() -> None:
    registry = InMemorySessionRegistry()
    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True), registry=registry
    )
    session: dict[str, object] = {}
    engine.establish(session, STAFF, LAPTOP, now=NOW)
    engine.impersonate(session, STAFF, ALICE, LAPTOP, reason="ticket 4711", now=NOW + 10)
    records = registry.records("staff")

    verdict = engine.evaluate(session, ALICE, LAPTOP, now=NOW + 700, passive=True)

    assert verdict.assurance.impersonator == "staff"
    assert verdict.assurance.last_activity_at == NOW + 10
    assert registry.records("staff") == records != ()
    late = engine.evaluate(session, ALICE, LAPTOP, now=NOW + 911, passive=True)
    assert late.violation == "impersonation_expired"


# -- how long a session still lasts -------------------------------------------


def test_the_time_that_is_left() -> None:
    world = World(absolute_timeout=ABSOLUTE)
    evidence = world.ask(700).assurance

    assert world.guard.time_left(evidence, now=NOW + 700) == TimeLeft(IDLE - 700, ABSOLUTE - 700)
    left = world.guard.time_left(evidence, now=NOW + IDLE + 5)
    assert left == TimeLeft(idle=0, absolute=ABSOLUTE - IDLE - 5)
    assert world.guard.time_left(evidence, now=NOW + 2 * ABSOLUTE) == (0, 0)
    # Activity starts the first one again, and not the other.
    evidence = world.ask(1_000, passive=False).assurance
    assert world.guard.time_left(evidence, now=NOW + 1_000) == (IDLE, ABSOLUTE - 1_000)


def test_it_is_counted_from_now_unless_a_time_is_given(monkeypatch: pytest.MonkeyPatch) -> None:
    world = World(absolute_timeout=ABSOLUTE)
    evidence = world.ask(700).assurance
    monkeypatch.setattr("session_armor.guard.time.time", lambda: NOW + 750)

    assert world.guard.time_left(evidence) == (IDLE - 750, ABSOLUTE - 750)


def test_an_impersonation_ends_the_session_before_its_own_time_is_up() -> None:
    engine = SessionGuard(SessionArmorConfig(state_key=KEY, require_establish=True))
    session: dict[str, object] = {}
    engine.establish(session, STAFF, LAPTOP, now=NOW)
    engine.impersonate(
        session, STAFF, ALICE, LAPTOP, reason="ticket 4711", lifetime=300, now=NOW + 10
    )
    evidence = engine.evaluate(session, ALICE, LAPTOP, now=NOW + 20).assurance

    assert engine.time_left(evidence, now=NOW + 20) == (IDLE, 290)


def test_a_session_that_was_not_verified_has_no_time_left_to_tell() -> None:
    world = World()

    assert world.guard.time_left(SessionAssurance.unverified("unauthenticated")) is None


@pytest.mark.parametrize(
    ("left", "told"),
    [
        (None, {"signed_in": False}),
        (
            TimeLeft(1_650.0, 27_000.0),
            {"signed_in": True, "idle_timeout_in": 1_650, "absolute_timeout_in": 27_000},
        ),
        # Rather too few seconds than too many.
        (
            TimeLeft(0.99, 1.99),
            {"signed_in": True, "idle_timeout_in": 0, "absolute_timeout_in": 1},
        ),
    ],
)
def test_what_a_page_is_told(left: TimeLeft | None, told: dict[str, object]) -> None:
    assert page_status(left) == told
    assert json.loads(json.dumps(page_status(left))) == told


# -- which requests they are --------------------------------------------------


@pytest.mark.parametrize(
    ("method", "accept", "expected"),
    [
        # Of an EventSource, in every browser.
        ("GET", "text/event-stream", True),
        ("GET", " Text/Event-Stream; q=1", True),
        # A user who asks a question, and is answered in an event stream.
        ("POST", "text/event-stream", False),
        ("HEAD", "text/event-stream", False),
        # A script that takes other answers as well.
        ("GET", "text/event-stream, application/json", False),
        ("GET", "application/json, text/event-stream", False),
        ("GET", "*/*", False),
        ("GET", "text/html,application/xhtml+xml", False),
        ("GET", "", False),
    ],
)
def test_the_requests_of_an_event_source(method: str, accept: str, expected: bool) -> None:
    assert opens_events(method, accept) is expected


@pytest.mark.parametrize(
    ("status", "content_type", "expected"),
    [
        (200, "text/event-stream", True),
        (200, " Text/Event-Stream; charset=utf-8", True),
        # There is nothing, and the browser does not ask again.
        (204, "", True),
        (204, "text/html", True),
        # Not now, not here, or not for this user.
        (199, "text/html", True),
        (300, "text/html", True),
        (303, "text/html", True),
        (401, "application/json", True),
        (503, "text/html", True),
        # Whoever is given this was not a page that waits for events.
        (200, "text/html; charset=utf-8", False),
        (200, "application/json", False),
        (200, "text/event-stream-of-another-kind", False),
        (200, "", False),
        (201, "text/html", False),
        (299, "text/html", False),
    ],
)
def test_what_an_event_source_is_given(status: int, content_type: str, expected: bool) -> None:
    assert got_events(status, content_type) is expected


def test_passive_paths_are_matched_like_exempt_ones() -> None:
    paths = check_passive_paths(["/unread", "/feed/", "/"])

    assert paths == ("/unread", "/feed/", "/")
    for path in ("/unread", "/unread/count", "/feed/", "/feed/1", "/"):
        assert is_passive(path, paths)
    for path in ("/unread-mail", "/feed", "/settings", "/feed/../settings", ""):
        assert not is_passive(path, paths)
    assert not is_passive("/unread", ())


@pytest.mark.parametrize(
    "value",
    ["/unread", None, 5, ("unread",), ("/unread?all=1",), ("/unread#now",), (b"/unread",), (None,)],
)
def test_passive_paths_that_could_not_match_are_refused(value: Any) -> None:
    with pytest.raises(SessionConfigurationError, match="passive_paths"):
        check_passive_paths(value)


@pytest.mark.parametrize("value", ["session", "/", "", "/session?x", "/session#x", 5, b"/session"])
def test_a_status_path_that_is_none_is_refused(value: Any) -> None:
    with pytest.raises(SessionConfigurationError, match="status_path"):
        check_status_path(value)


def test_the_status_path_is_optional() -> None:
    assert check_status_path(None) is None
    assert check_status_path("/session") == "/session"
