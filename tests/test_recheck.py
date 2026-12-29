"""Looking again at the session of a connection that stays open."""

from __future__ import annotations

import copy
import json
import logging
import threading

import pytest

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
    _connections,
)
from session_armor._connections import Opened
from session_armor.identity_provider import ProviderSession
from session_armor.registry import InMemorySessionRegistry, SessionRecord

KEY = "k" * 32
OLD_KEY = "o" * 32
NOW = 1_000_000.0
IDLE = 1_800
ABSOLUTE = 28_800
TOUCH = 60
ALICE = SessionIdentity("alice", ("alice", "staff"))
BOB = SessionIdentity("bob", ("bob",))
LAPTOP = ClientContext(remote_addr="10.0.0.1", user_agent="Laptop/1.0")
PHONE = ClientContext(remote_addr="10.0.0.2", user_agent="Phone/1.0")


class Recording(InMemorySessionRegistry):
    """Says which of its methods that change something were called."""

    def __init__(self) -> None:
        super().__init__()
        self.changes: list[str] = []

    def add(self, record: SessionRecord) -> None:
        self.changes.append("add")
        super().add(record)

    def touch(self, subject: str, session_identifier: str, seen_at: float) -> None:
        self.changes.append("touch")
        super().touch(subject, session_identifier, seen_at)

    def remove(self, subject: str, session_identifier: str) -> bool:
        self.changes.append("remove")
        return super().remove(subject, session_identifier)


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
        "registry_touch_interval": TOUCH,
        "require_establish": True,
    }
    return SessionGuard(
        SessionArmorConfig(state_key=key, **{**settings, **options}),  # type: ignore[arg-type]
        registry=registry,
        sessions_valid_after=sessions_valid_after,
    )


def sign_in(
    engine: SessionGuard,
    client: ClientContext = LAPTOP,
    identity: SessionIdentity = ALICE,
    now: float = NOW,
) -> dict[str, object]:
    session: dict[str, object] = {}
    engine.establish(session, identity, client, now=now)
    return session


def reason(engine: SessionGuard, session: dict[str, object], now: float) -> str | None:
    """Why the session is over for a connection that was opened with it."""

    before = copy.deepcopy(session)
    verdict = engine.recheck(session, ALICE, LAPTOP, now=now)
    assert session == before
    assert verdict.ok == verdict.assurance.trusted
    assert verdict.violation == (None if verdict.ok else verdict.assurance.reason)
    return verdict.violation


# -- what it says -------------------------------------------------------------


def test_a_good_session_gives_evidence_of_this_moment() -> None:
    registry = Recording()
    engine = guard(registry)
    session = sign_in(engine)
    evaluated = engine.evaluate(session, ALICE, LAPTOP, now=NOW + 5)

    looked = engine.recheck(session, ALICE, LAPTOP, now=NOW + 700)

    assert looked.ok
    assert looked.assurance.verified_at == NOW + 700
    assert looked.assurance.session_identifier == evaluated.assurance.session_identifier
    assert looked.assurance.binding_factors == evaluated.assurance.binding_factors
    assert looked.assurance.claims_bound
    # The connection is no activity.
    assert looked.assurance.last_activity_at == evaluated.assurance.last_activity_at


@pytest.mark.parametrize("registered", [True, False])
def test_it_changes_and_says_nothing(registered: bool, caplog: pytest.LogCaptureFixture) -> None:
    registry = Recording()
    engine = guard(registry if registered else None)
    session = sign_in(engine)
    registry.changes.clear()
    records = registry.records("alice")
    caplog.clear()

    with caplog.at_level(logging.DEBUG):
        assert reason(engine, session, NOW + 700) is None
        assert reason(engine, session, NOW + ABSOLUTE + 1) == "absolute_timeout"

    assert registry.changes == []
    assert registry.records("alice") == records
    assert caplog.records == []


@pytest.mark.parametrize(
    "end",
    [
        lambda engine, sid: engine.end_session("alice", sid),
        lambda engine, sid: engine.end_all_sessions("alice"),
        lambda engine, sid: engine.credential_changed("alice"),
    ],
)
def test_a_session_ended_elsewhere_is_over(end) -> None:
    engine = guard(InMemorySessionRegistry())
    session = sign_in(engine)
    sid = engine.evaluate(session, ALICE, LAPTOP, now=NOW).assurance.session_identifier

    end(engine, sid)

    assert reason(engine, session, NOW + 1) == "session_ended"


def test_a_session_revoked_through_its_time_is_over() -> None:
    valid_after: list[float | None] = [None]
    engine = guard(sessions_valid_after=lambda _identity: valid_after[0])
    session = sign_in(engine)
    assert reason(engine, session, NOW + 1) is None

    valid_after[0] = NOW + 2

    assert reason(engine, session, NOW + 3) == "session_revoked"


def test_changed_claims_end_it() -> None:
    engine = guard()
    session = sign_in(engine)

    verdict = engine.recheck(
        session, SessionIdentity("alice", ("alice", "nobody")), LAPTOP, now=NOW + 1
    )

    assert verdict.violation == "claim_drift"
    assert not verdict.assurance.trusted


def test_another_client_is_not_the_one_it_was_opened_with() -> None:
    engine = guard()
    session = sign_in(engine)

    assert engine.recheck(session, ALICE, PHONE, now=NOW + 1).violation == "fingerprint_mismatch"


def test_a_session_that_the_application_cleared_or_damaged_is_over() -> None:
    engine = guard()
    session = sign_in(engine)

    partial = dict(session)
    del partial["_sa_version"]
    altered = {**session, "_sa_seen_at": NOW + 100}

    assert reason(engine, {}, NOW + 1) == "session_not_established"
    assert reason(engine, {"user": "alice"}, NOW + 1) == "session_not_established"
    assert reason(engine, partial, NOW + 1) == "partial_security_state"
    assert reason(engine, altered, NOW + 1) == "state_integrity_failure"


def test_a_connection_never_establishes_a_session() -> None:
    engine = guard(require_establish=False)

    assert reason(engine, {"user": "alice"}, NOW) == "session_not_established"


# -- timeouts -----------------------------------------------------------------


def test_without_a_registry_it_times_out_from_the_request_that_opened_it() -> None:
    engine = guard()
    session = sign_in(engine)

    assert reason(engine, session, NOW + IDLE) is None
    assert reason(engine, session, NOW + IDLE + 1) == "idle_timeout"


def test_with_a_registry_what_the_user_does_elsewhere_counts() -> None:
    engine = guard(InMemorySessionRegistry())
    opened_with = sign_in(engine)
    elsewhere = dict(opened_with)
    used = NOW + 1_000
    assert engine.evaluate(elsewhere, ALICE, LAPTOP, now=used).ok

    # Nothing is known of the time until the record is next refreshed.
    assert reason(engine, opened_with, used + TOUCH + IDLE) is None
    looked = engine.recheck(opened_with, ALICE, LAPTOP, now=used + 5)
    assert looked.assurance.last_activity_at == used
    assert reason(engine, opened_with, used + TOUCH + IDLE + 1) == "idle_timeout"


def test_a_session_in_use_is_never_given_up_because_its_record_trails() -> None:
    engine = guard(InMemorySessionRegistry())
    opened_with = sign_in(engine)
    elsewhere = dict(opened_with)
    # The record is refreshed at the first of these and not at the second.
    for used in (NOW + TOUCH, NOW + 2 * TOUCH - 1):
        assert engine.evaluate(elsewhere, ALICE, LAPTOP, now=used).ok

    last = NOW + 2 * TOUCH - 1 + IDLE
    assert reason(engine, opened_with, last) is None
    assert engine.evaluate(elsewhere, ALICE, LAPTOP, now=last).ok


def test_the_absolute_timeout_does_not_wait_for_a_request() -> None:
    engine = guard(InMemorySessionRegistry())
    opened_with = sign_in(engine)
    elsewhere = dict(opened_with)
    for used in range(int(NOW) + 900, int(NOW) + ABSOLUTE, 900):
        assert engine.evaluate(elsewhere, ALICE, LAPTOP, now=used).ok

    assert reason(engine, opened_with, NOW + ABSOLUTE) is None
    assert reason(engine, opened_with, NOW + ABSOLUTE + 1) == "absolute_timeout"


@pytest.mark.parametrize("registered", [True, False])
@pytest.mark.parametrize("opened", [NOW, NOW + ABSOLUTE - 900])
def test_it_is_known_when_it_times_out(registered: bool, opened: float) -> None:
    engine = guard(InMemorySessionRegistry() if registered else None, idle_timeout=ABSOLUTE)
    session = sign_in(engine)
    verdict = engine.evaluate(session, ALICE, LAPTOP, now=opened)
    expected = NOW + ABSOLUTE

    assert engine._times_out(verdict.assurance) == expected
    looked, until = engine._recheck(session, ALICE, LAPTOP, opened)
    assert looked.ok and until == expected
    over, nothing = engine._recheck(session, ALICE, LAPTOP, expected + 0.001)
    assert over.violation == "absolute_timeout" and nothing is None


def test_the_idle_timeout_is_known_as_well() -> None:
    plain, registered = guard(), guard(InMemorySessionRegistry())
    for engine, trails in ((plain, 0), (registered, TOUCH)):
        session = sign_in(engine)
        looked, until = engine._recheck(session, ALICE, LAPTOP, NOW + 10)
        assert looked.ok and until == NOW + IDLE + trails
        assert engine._recheck(session, ALICE, LAPTOP, until)[0].ok
        assert engine._recheck(session, ALICE, LAPTOP, until + 0.001)[0].violation == "idle_timeout"

    nobody = plain.recheck({}, ALICE, LAPTOP).assurance
    assert plain._times_out(nobody) is None


# -- impersonation ------------------------------------------------------------


def impersonated(engine: SessionGuard, *, expires_in: int = 900) -> dict[str, object]:
    session = sign_in(engine, identity=BOB)
    engine.impersonate(
        session, BOB, ALICE, LAPTOP, reason="ticket 4711", lifetime=expires_in, now=NOW
    )
    return session


def test_an_impersonated_session_is_looked_at_as_one() -> None:
    registry = Recording()
    engine = guard(registry)
    session = impersonated(engine)
    registry.changes.clear()

    looked, until = engine._recheck(session, ALICE, LAPTOP, NOW + 800)

    assert looked.ok
    assert looked.assurance.impersonator == "bob"
    assert until == NOW + 900
    assert registry.changes == []
    assert reason(engine, session, NOW + 899) is None
    assert reason(engine, session, NOW + 900) == "impersonation_expired"


@pytest.mark.parametrize("whose", ["alice", "bob"])
def test_an_impersonated_session_ends_with_either_users_sessions(whose: str) -> None:
    engine = guard(InMemorySessionRegistry())
    session = impersonated(engine)

    engine.end_all_sessions(whose, end_impersonations=True)

    assert reason(engine, session, NOW + 1) == "session_ended"


# -- retired keys -------------------------------------------------------------


def test_a_session_of_a_retired_key_is_found_and_left_as_it_is() -> None:
    registry = Recording()
    session = sign_in(guard(registry, key=OLD_KEY))
    engine = guard(registry, state_key_fallbacks=(OLD_KEY,))
    registry.changes.clear()

    assert reason(engine, session, NOW + 1) is None
    assert registry.changes == []

    assert engine.end_all_sessions("alice") == 1
    assert reason(engine, session, NOW + 1) == "session_ended"


# -- when the check fails -----------------------------------------------------


def test_a_check_that_fails_is_no_evidence(caplog: pytest.LogCaptureFixture) -> None:
    class Down(InMemorySessionRegistry):
        down = False

        def get(self, subject: str, session_identifier: str) -> SessionRecord | None:
            if self.down:
                raise ConnectionError("the database is being restarted")
            return super().get(subject, session_identifier)

    registry = Down()
    engine = guard(registry)
    session = sign_in(engine)
    registry.down = True

    assert reason(engine, session, NOW + 1) == "session_evaluation_error"
    assert "the database is being restarted" in caplog.text

    registry.down = False
    assert reason(engine, session, NOW + 1) is None


def test_a_wrong_configuration_is_raised_and_a_wrong_identity_too() -> None:
    engine = guard(bind_ip=False, bind_user_agent=False)
    device = ClientContext(factors={"device": "d1"})
    session = sign_in(engine, device)
    assert engine.recheck(session, ALICE, device, now=NOW).ok

    with pytest.raises(SessionConfigurationError):
        engine.recheck(session, ALICE, ClientContext(), now=NOW)
    with pytest.raises(TypeError):
        engine.recheck(session, "alice", device)  # type: ignore[arg-type]


# -- having connections looked at ---------------------------------------------


@pytest.fixture
def connections():
    """Opens connections for subjects, and closes them after the test."""

    opened: list[Opened] = []

    def open_for(*subjects: str) -> Opened:
        opened.append(Opened(subjects, 60))
        return opened[-1]

    yield open_for
    for each in opened:
        each.close()
    assert _connections._open == {}


def test_a_connection_is_found_by_each_subject_until_it_is_closed(connections) -> None:
    both, alices, bobs = connections("alice", "bob"), connections("alice"), connections("bob")

    assert _connections.recheck({"alice"}) == 2
    assert (both.woken, alices.woken, bobs.woken) == (True, True, False)

    both.woken = alices.woken = False
    alices.close()
    alices.close()
    assert _connections.recheck({"alice", "bob", "carol"}) == 2
    assert (both.woken, alices.woken, bobs.woken) == (True, False, True)


def test_the_alarm_rings_in_the_thread_that_ends_the_session(connections) -> None:
    opened, rang = connections("alice"), []
    opened.on_wake(lambda: rang.append((threading.current_thread().name, opened.woken)))

    ending = threading.Thread(target=lambda: _connections.recheck(["alice"]), name="ending")
    ending.start()
    ending.join()

    assert rang == [("ending", True)]
    opened.close()
    assert _connections.recheck(["alice"]) == 0
    assert len(rang) == 1


def test_a_connection_whose_event_loop_is_gone_keeps_nobody_from_the_others(connections) -> None:
    rang = []

    def closed() -> None:
        raise RuntimeError("Event loop is closed")

    for _ in range(3):
        connections("alice").on_wake(closed)
        connections("alice").on_wake(lambda: rang.append(1))

    assert _connections.recheck(["alice"]) == 6
    assert len(rang) == 3


def test_an_application_can_have_connections_looked_at(connections) -> None:
    engine = guard()
    opened, other = connections("alice"), connections("bob")

    assert engine.recheck_connections("alice") == 1
    assert opened.woken and not other.woken
    assert engine.recheck_connections("carol") == 0
    for wrong in ("session-armor:impersonated:x",):
        with pytest.raises(ValueError):
            engine.recheck_connections(wrong)


def ended_by_a_provider(engine: SessionGuard) -> None:
    engine.end_provider_sessions("https://id.example", session_id="p1", now=NOW + 5)


@pytest.mark.parametrize(
    "end",
    [
        lambda engine, sid: engine.end_session("alice", sid),
        lambda engine, sid: engine.end_all_sessions("alice"),
        lambda engine, sid: engine.end_other_sessions("alice", keep="another"),
        lambda engine, sid: engine.credential_changed("alice"),
        lambda engine, sid: ended_by_a_provider(engine),
        lambda engine, sid: sign_in(engine, PHONE, now=NOW + 5),
    ],
    ids=["one", "all", "others", "credential", "provider", "limit"],
)
def test_whoever_ends_a_session_has_its_connections_looked_at(end, connections) -> None:
    engine = guard(InMemorySessionRegistry(), max_sessions=1)
    session: dict[str, object] = {}
    engine.establish(
        session,
        ALICE,
        LAPTOP,
        now=NOW,
        provider=ProviderSession("https://id.example", "alice@id", NOW, "p1"),
    )
    sid = engine.evaluate(session, ALICE, LAPTOP, now=NOW).assurance.session_identifier
    opened, other = connections("alice"), connections("bob")

    end(engine, sid)

    assert reason(engine, session, NOW + 5) == "session_ended"
    assert opened.woken
    assert not other.woken


def test_signing_out_has_them_looked_at(connections) -> None:
    engine = guard(InMemorySessionRegistry())
    session = sign_in(engine)
    opened_with, opened = dict(session), connections("alice")

    engine.sign_out(session, ALICE, LAPTOP)

    assert opened.woken
    assert reason(engine, opened_with, NOW + 1) == "session_ended"


def test_a_violation_that_ends_a_session_has_them_looked_at(connections) -> None:
    engine = guard(InMemorySessionRegistry())
    session = sign_in(engine)
    opened_with, opened = dict(session), connections("alice")

    assert not engine.evaluate(session, ALICE, PHONE, now=NOW + 1).ok

    assert opened.woken
    assert reason(engine, opened_with, NOW + 1) == "session_ended"


def test_ending_what_is_not_there_wakes_nobody(connections) -> None:
    engine = guard(InMemorySessionRegistry(), max_sessions=2)
    opened = connections("alice")

    engine.end_session("alice", "never")
    engine.end_all_sessions("alice")
    sign_in(engine)
    sign_in(engine, PHONE)

    assert not opened.woken


@pytest.mark.parametrize("whose", ["alice", "bob"])
def test_the_connections_of_an_impersonated_session_rest_on_both_users(
    whose: str, connections
) -> None:
    engine = guard(InMemorySessionRegistry(), state_key_fallbacks=(OLD_KEY,))
    session = impersonated(engine)
    opened = connections(*engine._rests_on(session, ALICE))
    alone = connections(*engine._rests_on(sign_in(engine), ALICE))

    engine.end_all_sessions(whose, end_impersonations=True)

    assert opened.woken
    assert alone.woken == (whose == "alice")
    opened.woken = False
    assert engine.recheck_connections(whose) >= 1
    assert opened.woken


def test_ending_only_the_impersonations_of_a_user_finds_their_connections(connections) -> None:
    # The user has no session of their own, so only the link is removed.
    engine = guard(InMemorySessionRegistry())
    session = impersonated(engine)
    opened = connections(*(engine._rests_on(session, ALICE) - {"alice", "bob"}))

    engine.end_all_sessions("alice", end_impersonations=True)

    assert opened.woken


def test_whom_a_connection_rests_on_needs_no_valid_session() -> None:
    for engine in (guard(), guard(InMemorySessionRegistry())):
        session = impersonated(engine)
        assert {"alice", "bob"} <= engine._rests_on(session, ALICE)
        assert engine._rests_on({}, ALICE) == {"alice"}
        damaged = {**session, "_sa_imp": ["bob"]}
        assert engine._rests_on(damaged, ALICE) == {"alice"}


def test_a_session_that_ends_in_a_transaction_is_over_when_that_commits(connections) -> None:
    class Transactional(InMemorySessionRegistry):
        def __init__(self) -> None:
            super().__init__()
            self.waiting: list | None = None

        def after_commit(self, act) -> bool:
            if self.waiting is None:
                return False
            self.waiting.append(act)
            return True

    registry = Transactional()
    engine = guard(registry)
    sign_in(engine)
    sign_in(engine, PHONE)
    opened = connections("alice")

    registry.waiting = []
    engine.end_all_sessions("alice")
    assert not opened.woken

    acts, registry.waiting = registry.waiting, None
    for act in acts:
        act()
    assert opened.woken


# -- the audit event ----------------------------------------------------------


def test_the_audit_event_of_a_closed_connection(caplog: pytest.LogCaptureFixture) -> None:
    engine = guard(InMemorySessionRegistry())
    own = engine.evaluate(sign_in(engine), ALICE, LAPTOP, now=NOW).assurance
    borrowed = engine.evaluate(impersonated(engine), ALICE, LAPTOP, now=NOW).assurance
    caplog.clear()

    with caplog.at_level(logging.INFO, logger="security.audit"):
        engine._audit_closed(own, LAPTOP, "session_ended", "websocket")
        engine._audit_closed(borrowed, LAPTOP, "session_evaluation_error", "stream")

    routine, failed = caplog.records
    entry = json.loads(routine.getMessage().partition(" ")[2])
    assert (routine.levelno, failed.levelno) == (logging.INFO, logging.WARNING)
    assert entry == {
        "event": "session.connection_closed",
        "reason": "session_ended",
        "connection": "websocket",
        "uid": "alice",
        "sid": str(own.session_identifier)[:16],
        "ip_hash": engine.hash_ip("10.0.0.1", length=32),
    }
    entry = json.loads(failed.getMessage().partition(" ")[2])
    assert (entry["uid"], entry["actor"], entry["connection"]) == ("alice", "bob", "stream")
