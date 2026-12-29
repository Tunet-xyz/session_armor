"""What the audit log says about a session, from its first event to its last."""

from __future__ import annotations

import copy
import json
import logging
import random
import threading
from collections.abc import Callable, Iterator, Mapping
from types import SimpleNamespace

import pytest

from session_armor import (
    ClientContext,
    InMemorySessionRegistry,
    SessionArmorConfig,
    SessionGuard,
    SessionIdentity,
    verify_audit_log,
)
from session_armor import _served as served
from session_armor._served import Watch
from session_armor.identity_provider import ProviderSession, ProviderSessionEnded
from session_armor.registry import SessionLimitExceeded, SessionRecord

KEY = "k" * 32
NOW = 1_000_000.0
ALICE = SessionIdentity("alice", ("alice@example.com",))
BOB = SessionIdentity("bob", ("bob@example.com",))
STAFF = SessionIdentity("staff-7", ("support",))
DESK = ClientContext("192.0.2.7", "Desk/1.0")
PHONE = ClientContext("198.51.100.9", "Phone/1.0")
ISSUER = "https://idp.example.com/"


def guard(registry: object = None, **config: object) -> SessionGuard:
    config.setdefault("require_establish", True)
    settings = SessionArmorConfig(state_key=KEY, **config)  # type: ignore[arg-type]
    return SessionGuard(settings, registry=registry)  # type: ignore[arg-type]


def sign_in(engine: SessionGuard, identity: SessionIdentity = ALICE, now: float = NOW) -> dict:
    session: dict[str, object] = {}
    engine.establish(session, identity, DESK, now=now)
    return session


def name(engine: SessionGuard, session: Mapping, identity: SessionIdentity = ALICE) -> str:
    found = engine.session_identifier(session, identity)
    assert found is not None
    return found[:16]


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Iterator[Callable[[], list[dict]]]:
    """The audit events since it was last called."""

    caplog.set_level(logging.INFO, "security.audit")

    def events() -> list[dict]:
        found = [
            json.loads(item.getMessage().split(" ", 1)[1])
            for item in caplog.records
            if item.name == "security.audit"
        ]
        caplog.clear()
        return found

    yield events


# --- how a session begins ---------------------------------------------------------------------


def test_a_sign_in_is_audited_with_the_session_how_and_from_where(audit) -> None:
    engine = guard()
    session: dict[str, object] = {}

    engine.establish(session, ALICE, DESK, now=NOW, authentication_methods=["otp", "pwd"])

    assert audit() == [
        {
            "event": "session.established",
            "uid": "alice",
            "sid": name(engine, session),
            "ip_hash": engine.hash_ip("192.0.2.7", length=32),
            "methods": ["otp", "pwd"],
        }
    ]
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 1).ok
    assert audit() == []


def test_a_sign_in_names_the_identity_provider_it_came_from(audit) -> None:
    engine = guard(InMemorySessionRegistry())
    provider = ProviderSession(ISSUER, "a-1", NOW - 1, "sid-at-provider")

    engine.establish({}, ALICE, DESK, now=NOW, provider=provider)

    (event,) = audit()
    assert event["issuer"] == ISSUER and "methods" not in event
    # What the provider calls the user and the session stays out of the log.
    assert "a-1" not in json.dumps(event) and "sid-at-provider" not in json.dumps(event)


def test_a_session_bound_on_first_use_says_so_once(audit) -> None:
    engine = guard(require_establish=False)
    session: dict[str, object] = {}

    for step in range(3):
        assert engine.evaluate(session, ALICE, DESK, now=NOW + step).ok

    (event,) = audit()
    assert (event["event"], event["first_use"]) == ("session.established", True)
    assert event["sid"] == name(engine, session)


def test_a_sign_in_over_the_limit_is_audited_as_refused(caplog, audit) -> None:
    engine = guard(InMemorySessionRegistry(), max_sessions=1, session_limit_action="refuse")
    sign_in(engine)
    audit()

    with pytest.raises(SessionLimitExceeded):
        engine.establish({}, ALICE, PHONE, now=NOW + 1)

    (line,) = [item for item in caplog.records if item.name == "security.audit"]
    assert line.levelno == logging.WARNING and line.getMessage().startswith("AUDIT_DENIED ")
    assert audit() == [
        {
            "event": "session.refused",
            "reason": "session_limit",
            "uid": "alice",
            "ip_hash": engine.hash_ip("198.51.100.9", length=32),
        }
    ]


def test_a_sign_in_the_provider_has_ended_is_audited_as_refused(audit) -> None:
    engine = guard(InMemorySessionRegistry())
    engine.end_provider_sessions(ISSUER, subject="a-1", issued_at=NOW, now=NOW)
    audit()

    with pytest.raises(ProviderSessionEnded):
        provider = ProviderSession(ISSUER, "a-1", NOW - 5)
        engine.establish({}, ALICE, DESK, now=NOW + 1, provider=provider)

    (event,) = audit()
    assert (event["event"], event["reason"]) == ("session.refused", "identity_provider")


def test_a_fault_is_not_reported_as_a_refusal(audit) -> None:
    class Down(InMemorySessionRegistry):
        def add(self, record: SessionRecord) -> None:
            raise ConnectionError("the registry is down")

    session: dict[str, object] = {}
    with pytest.raises(ConnectionError):
        guard(Down()).establish(session, ALICE, DESK, now=NOW)

    assert audit() == [] and session == {}


def test_signing_in_again_replaces_the_session(audit) -> None:
    engine = guard(InMemorySessionRegistry())
    session = sign_in(engine)
    first = name(engine, session)
    audit()

    engine.establish(session, ALICE, DESK, now=NOW + 5)

    ended, began = audit()
    assert (ended["event"], ended["reason"], ended["sid"], ended["count"]) == (
        "session.ended",
        "replaced",
        first,
        1,
    )
    assert (began["event"], began["sid"]) == ("session.established", name(engine, session))
    assert began["sid"] != first


def test_a_sign_in_that_is_refused_has_still_ended_the_session_before_it(audit) -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    session, _other = sign_in(engine), sign_in(engine)
    first = name(engine, session)
    audit()

    with pytest.raises(SessionLimitExceeded):
        guard(registry, max_sessions=1, session_limit_action="refuse").establish(
            session, ALICE, DESK, now=NOW + 5
        )

    ended, refused = audit()
    assert (ended["reason"], ended["sid"], refused["event"]) == (
        "replaced",
        first,
        "session.refused",
    )
    assert session == {} and len(registry.records("alice")) == 1


# --- how it ends ------------------------------------------------------------------------------


@pytest.mark.parametrize("recorded", [False, True])
def test_signing_out_is_audited_once(audit, recorded: bool) -> None:
    engine = guard(InMemorySessionRegistry() if recorded else None)
    session = sign_in(engine)
    sid = name(engine, session)
    audit()

    assert engine.sign_out(session, ALICE, DESK) is True
    assert engine.sign_out(session, ALICE, DESK) is True

    assert audit() == [
        {
            "event": "session.ended",
            "reason": "signed_out",
            "uid": "alice",
            "sid": sid,
            "count": 1,
            "ip_hash": engine.hash_ip("192.0.2.7", length=32),
        }
    ]


def test_signing_out_without_a_client_names_no_address(audit) -> None:
    engine = guard()
    session = sign_in(engine)
    audit()

    engine.sign_out(session, ALICE)

    (event,) = audit()
    assert event["reason"] == "signed_out" and "ip_hash" not in event


def test_a_session_that_was_ended_does_not_end_again(audit) -> None:
    engine = guard(InMemorySessionRegistry())
    session = sign_in(engine)
    sid = name(engine, session)
    audit()

    engine.end_all_sessions("alice")
    engine.sign_out(session, ALICE, DESK)

    (event,) = audit()
    assert (event["reason"], event["sid"]) == ("ended_on_request", sid)


def test_a_sign_out_is_audited_also_when_the_registry_fails(audit) -> None:
    class Down(InMemorySessionRegistry):
        def remove(self, subject: str, session_identifier: str) -> bool:
            raise ConnectionError("the registry is down")

    engine = guard(Down())
    session = sign_in(engine)
    sid = name(engine, session)
    audit()

    assert engine.sign_out(session, ALICE, DESK) is False

    (event,) = audit()
    assert (event["reason"], event["sid"]) == ("signed_out", sid)


def test_state_that_does_not_verify_is_not_called_a_session(audit) -> None:
    engine = guard(InMemorySessionRegistry())
    altered, foreign = sign_in(engine), sign_in(engine, BOB)
    altered["_sa_started_at"] = NOW - 5
    half = sign_in(engine)
    del half["_sa_state_mac"]
    audit()

    for session in (altered, foreign, half):
        engine.sign_out(session, ALICE, DESK)
        assert not any(key.startswith("_sa_") for key in session)
    assert audit() == []


def test_signing_out_of_an_impersonated_session_ends_the_impersonation(audit) -> None:
    engine = guard(InMemorySessionRegistry())
    session = sign_in(engine, STAFF)
    own = name(engine, session, STAFF)
    engine.impersonate(session, STAFF, ALICE, DESK, reason="ticket 4711", now=NOW + 1)
    sid = name(engine, session)
    began = audit()[-1]
    assert (began["actor_sid"], began["sid"]) == (own, sid)

    engine.sign_out(session, ALICE, DESK)

    (event,) = audit()
    assert (event["event"], event["uid"], event["actor"], event["sid"], event["why"]) == (
        "session.impersonation_ended",
        "alice",
        "staff-7",
        sid,
        "ticket 4711",
    )
    # The actor's own session did not come back.
    assert "actor_sid" not in event


def test_an_impersonation_that_ends_names_the_actors_session_again(audit) -> None:
    engine = guard(InMemorySessionRegistry())
    session = sign_in(engine, STAFF)
    engine.impersonate(session, STAFF, ALICE, DESK, reason="ticket 4711", now=NOW + 1)
    sid = name(engine, session)
    audit()

    assert engine.end_impersonation(session, ALICE, STAFF, DESK, now=NOW + 2).ok

    (event,) = audit()
    assert (event["sid"], event["actor_sid"]) == (sid, name(engine, session, STAFF))


class Failing(InMemorySessionRegistry):
    """Fails to store the records that ``when`` picks, once it is set."""

    when: Callable[[SessionRecord], bool] | None = None

    def add(self, record: SessionRecord) -> None:
        if self.when is not None and self.when(record):
            raise ConnectionError("the registry is down")
        super().add(record)


def test_a_switch_that_fails_before_anything_moved_leaves_the_session(audit) -> None:
    registry = Failing()
    engine = guard(registry)
    session = sign_in(engine, STAFF)
    audit()
    registry.when = lambda record: record.subject == STAFF.subject

    with pytest.raises(ConnectionError):
        engine.impersonate(session, STAFF, ALICE, DESK, reason="ticket 4711", now=NOW + 1)

    assert audit() == []
    assert engine.evaluate(session, STAFF, DESK, now=NOW + 2).ok


def test_a_switch_that_fails_after_the_record_moved_ends_the_session(caplog, audit) -> None:
    registry = Failing()
    engine = guard(registry)
    browser = Browser(engine)
    browser.request(lambda: browser.signs_in(STAFF))
    own = name(engine, browser.session, STAFF)
    audit()
    # The impersonation's own record, which is stored after the session's moved.
    registry.when = lambda record: record.subject != STAFF.subject

    def switch() -> None:
        with pytest.raises(ConnectionError):
            engine.impersonate(browser.session, STAFF, ALICE, DESK, reason="x", now=browser.now)

    browser.request(switch)

    (line,) = [item for item in caplog.records if item.name == "security.audit"]
    assert line.levelno == logging.WARNING and line.getMessage().startswith("AUDIT_DENIED ")
    (event,) = audit()
    assert (event["event"], event["sid"], event["actor"], event["uid"]) == (
        "session.impersonation_failed",
        own,
        "staff-7",
        "alice",
    )
    assert "_sa_nonce" not in browser.session and registry.records("staff-7") == ()


def test_a_termination_names_the_session_only_if_its_state_verified(audit) -> None:
    engine = guard(InMemorySessionRegistry())
    session = sign_in(engine)
    sid = name(engine, session)
    altered = {**session, "_sa_seen_at": NOW + 1}
    audit()

    engine.evaluate(altered, ALICE, DESK, now=NOW + 2)
    engine.evaluate(session, ALICE, PHONE, now=NOW + 2)
    engine.evaluate({}, ALICE, DESK, now=NOW + 2)

    integrity, stolen, unbound = audit()
    assert integrity["reason"] == "state_integrity_failure" and "sid" not in integrity
    assert (stolen["reason"], stolen["sid"]) == ("fingerprint_mismatch", sid)
    assert unbound["reason"] == "session_not_established" and "sid" not in unbound


def test_a_session_keeps_its_name_when_the_state_key_is_rotated(audit) -> None:
    registry = InMemorySessionRegistry()
    old = guard(registry)
    kept, ended = sign_in(old), sign_in(old, now=NOW + 1)
    names = [name(old, session) for session in (kept, ended)]
    new = SessionGuard(
        SessionArmorConfig(state_key="n" * 32, state_key_fallbacks=(KEY,), require_establish=True),
        registry=registry,
    )
    audit()

    new.sign_out(kept, ALICE, DESK)
    new.end_session("alice", str(old.session_identifier(ended, ALICE)))
    # Its record is gone, and with two keys nobody can tell what it was called.
    assert new.evaluate(ended, ALICE, DESK, now=NOW + 5).violation == "session_ended"

    signed_out, on_request, refused = audit()
    assert [signed_out["sid"], on_request["sid"]] == names
    assert refused["reason"] == "session_ended" and "sid" not in refused


def test_one_event_names_at_most_a_hundred_sessions(audit) -> None:
    engine = guard(InMemorySessionRegistry())
    names = {name(engine, sign_in(engine, now=NOW + step)) for step in range(101)}
    audit()

    assert engine.end_all_sessions("alice") == 101

    (event,) = audit()
    assert (event["count"], event["sid"], len(event["sids"])) == (101, None, 100)
    assert set(event["sids"]) < names


def test_an_event_that_cannot_be_written_undoes_nothing(caplog, monkeypatch) -> None:
    engine = guard(InMemorySessionRegistry())

    def broken(*_arguments: object, **_options: object) -> str:
        raise ValueError("no such encoder")

    monkeypatch.setattr("session_armor.guard.json", SimpleNamespace(dumps=broken))
    session = sign_in(engine)
    assert engine.evaluate(session, ALICE, DESK, now=NOW + 1).ok
    assert engine.sign_out(session, ALICE, DESK) is True

    said = [item.getMessage() for item in caplog.records if item.levelno == logging.CRITICAL]
    assert said == [
        "Security audit failed while recording an established session",
        "Security audit failed while recording an ended session",
    ]


# --- a session that a request drops -----------------------------------------------------------


class Browser:
    """A browser's session in an application whose adapter watches it."""

    def __init__(self, engine: SessionGuard, client: ClientContext = DESK) -> None:
        self.engine = engine
        self.client = client
        self.session: dict[str, object] = {}
        self.identity: SessionIdentity | None = None
        self.now = NOW

    def request(self, *steps: Callable[[], object]) -> None:
        """One request, as the adapters serve it: verify, run the view, settle."""

        self.now += 1
        watch = Watch(lambda: self.session)
        try:
            if self.identity is not None:
                verdict = self.engine.evaluate(
                    self.session, self.identity, self.client, now=self.now
                )
                if not verdict.ok:
                    self.identity = None
                    return
            for step in steps:
                step()
            self.engine._end_dropped(watch, lambda: self.client)
        finally:
            watch.close()

    def signs_in(self, identity: SessionIdentity) -> None:
        self.engine.establish(self.session, identity, self.client, now=self.now)
        self.identity = identity

    def signs_out(self) -> None:
        assert self.identity is not None
        self.engine.sign_out(self.session, self.identity, self.client)
        self.drops()

    def drops(self) -> None:
        """The application clears the session and tells nobody."""

        self.session.clear()
        self.identity = None


def test_a_session_that_a_view_clears_ends(audit) -> None:
    registry = InMemorySessionRegistry()
    browser = Browser(guard(registry))
    browser.request(lambda: browser.signs_in(ALICE))
    sid, copied = name(browser.engine, browser.session), copy.deepcopy(browser.session)
    audit()

    browser.request(browser.drops)

    (event,) = audit()
    assert (event["event"], event["reason"], event["sid"]) == ("session.ended", "signed_out", sid)
    assert event["ip_hash"] and registry.records("alice") == ()
    assert browser.engine.evaluate(copied, ALICE, DESK, now=NOW + 9).violation == "session_ended"


def test_a_session_that_another_users_takes_the_place_of_ends(audit) -> None:
    registry = InMemorySessionRegistry()
    browser = Browser(guard(registry))
    browser.request(lambda: browser.signs_in(ALICE))
    sid = name(browser.engine, browser.session)
    audit()

    browser.request(lambda: browser.signs_in(BOB))

    began, ended = audit()
    assert (began["event"], began["uid"]) == ("session.established", "bob")
    assert (ended["reason"], ended["uid"], ended["sid"]) == ("replaced", "alice", sid)
    assert registry.records("alice") == () and len(registry.records("bob")) == 1


@pytest.mark.parametrize("recorded", [False, True])
def test_what_a_request_reported_itself_is_not_reported_again(audit, recorded: bool) -> None:
    """Without a registry nothing else says that a session was already over."""

    engine = guard(InMemorySessionRegistry() if recorded else None)
    browser = Browser(engine)
    browser.request(lambda: browser.signs_in(ALICE), browser.signs_out)
    assert [event["event"] for event in audit()] == ["session.established", "session.ended"]

    browser.request(lambda: browser.signs_in(ALICE))
    browser.request(lambda: browser.signs_in(ALICE))
    assert [(event["event"], event.get("reason")) for event in audit()] == [
        ("session.established", None),
        ("session.ended", "replaced"),
        ("session.established", None),
    ]

    def leaves_the_country() -> None:
        # Verified again by the view, which finds what the middleware did not.
        verdict = engine.evaluate(browser.session, ALICE, PHONE, now=browser.now)
        assert verdict.violation == "fingerprint_mismatch"

    browser.request(leaves_the_country)
    assert [event["event"] for event in audit()] == ["session.terminated"]


def test_a_session_that_begins_and_is_dropped_in_one_request_ends(audit) -> None:
    registry = InMemorySessionRegistry()
    browser = Browser(guard(registry))

    browser.request(lambda: browser.signs_in(ALICE), browser.drops)

    began, ended = audit()
    assert (began["event"], ended["event"]) == ("session.established", "session.ended")
    assert began["sid"] == ended["sid"] and registry.records("alice") == ()


@pytest.mark.parametrize("at_once", [False, True])
@pytest.mark.parametrize("recorded", [False, True])
def test_a_dropped_impersonated_session_ends_the_impersonation(
    audit, recorded: bool, at_once: bool
) -> None:
    registry = InMemorySessionRegistry() if recorded else None
    engine = guard(registry)
    browser = Browser(engine)
    browser.request(lambda: browser.signs_in(STAFF))
    audit()

    def switch() -> None:
        engine.impersonate(browser.session, STAFF, ALICE, DESK, reason="x", now=browser.now)
        browser.identity = ALICE

    if at_once:
        browser.request(switch, browser.drops)
    else:
        browser.request(switch)
        browser.request(browser.drops)

    began, ended = audit()
    assert (began["event"], ended["event"]) == (
        "session.impersonation_started",
        "session.impersonation_ended",
    )
    assert (ended["sid"], ended["actor"], ended["uid"]) == (began["sid"], "staff-7", "alice")
    if registry is not None:
        assert registry.records("staff-7") == ()
        # Nor is there an impersonation left to end for the user it was of.
        engine.end_all_sessions("alice", now=browser.now)
        assert audit() == []


def test_ending_a_session_asks_for_every_name_it_can_have() -> None:
    """After a key rotation, also when a record is found under the first."""

    class Asked(InMemorySessionRegistry):
        names: tuple[str, ...] = ()

        def remove(self, subject: str, session_identifier: str) -> bool:
            self.names += (session_identifier,)
            return super().remove(subject, session_identifier)

    registry = Asked()
    engine = SessionGuard(
        SessionArmorConfig(state_key="n" * 32, state_key_fallbacks=(KEY,), require_establish=True),
        registry=registry,
    )
    session = sign_in(engine)

    assert engine.sign_out(session, ALICE) is True

    assert len(set(registry.names)) == 2


def test_a_session_of_another_mapping_is_not_the_requests_to_end(audit) -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    elsewhere = sign_in(engine, BOB)
    browser = Browser(engine)
    browser.request(lambda: browser.signs_in(ALICE))
    audit()

    def look() -> None:
        assert engine.evaluate(elsewhere, BOB, DESK, now=browser.now).ok
        sign_in(engine, BOB, now=browser.now)

    browser.request(look, browser.drops)

    began, ended = audit()
    assert (began["uid"], ended["uid"]) == ("bob", "alice")
    assert len(registry.records("bob")) == 2


def test_a_mapping_is_read_only_if_it_held_a_session() -> None:
    """Reading Django's or Flask's session makes the answer vary by cookie."""

    asked: list[int] = []

    def mapping() -> None:
        asked.append(1)

    watch = Watch(mapping)
    try:
        assert watch.dropped() == []
    finally:
        watch.close()
    assert asked == []


def test_watches_close_in_any_order_and_leave_nothing() -> None:
    session: dict[str, object] = {}
    outer, inner = Watch(lambda: session), Watch(lambda: session)
    assert inner.nested and not outer.nested
    found = served.Served("alice", "n" * 64, None)

    served.note(session, found)
    # Both adapters look after the same mapping, and only one has to report.
    assert outer.dropped() == inner.dropped() == [found]
    served.accounted_for(found.nonce)
    assert outer.dropped() == inner.dropped() == []

    outer.close()
    assert served.is_watched(session) and list(served._watches()) == [inner]
    inner.close()
    assert not served.is_watched(session) and served._innermost.get() is None


def test_a_request_that_ends_in_another_thread_leaves_nothing_for_the_next() -> None:
    """A streamed answer can be closed by another thread than the one that made
    it. What that one holds on to must not grow with every request."""

    session: dict[str, object] = {}
    for _ in range(3):
        watch = Watch(lambda: session)
        assert not watch.nested
        other = threading.Thread(target=watch.close)
        other.start()
        other.join()
        assert not served.is_watched(session)
        assert served._innermost.get() is watch and watch._outer is None
    served._innermost.set(None)


def test_an_address_that_cannot_be_read_loses_only_the_address(audit, caplog) -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    session = sign_in(engine)
    watch = Watch(lambda: session)
    try:
        assert engine.evaluate(session, ALICE, DESK, now=NOW + 1).ok
        session.clear()
        audit()

        def unreadable() -> ClientContext:
            raise ValueError("no such header")

        engine._end_dropped(watch, unreadable)
    finally:
        watch.close()

    assert "could not read where a request came from" in caplog.text
    (event,) = audit()
    assert event["reason"] == "signed_out" and "ip_hash" not in event
    assert registry.records("alice") == ()


# --- a registry whose writes can be taken back ------------------------------------------------


class InTransaction(InMemorySessionRegistry):
    """As a database is in a view that runs in a transaction."""

    waiting: list[Callable[[], None]] | None = None

    def begin(self) -> None:
        self.waiting, self.before = [], copy.deepcopy(self._records)

    def after_commit(self, callback: Callable[[], None]) -> bool:
        if self.waiting is None:
            return False
        self.waiting.append(callback)
        return True

    def commit(self) -> None:
        waiting, self.waiting = self.waiting or [], None
        for callback in waiting:
            callback()

    def rollback(self) -> None:
        self.waiting, self._records = None, self.before


def end_one(engine: SessionGuard, session: dict, other: dict) -> None:
    identifier = engine.session_identifier(other, ALICE)
    assert identifier is not None and engine.end_session("alice", identifier)


def end_all(engine: SessionGuard, session: dict, other: dict) -> None:
    assert engine.end_all_sessions("alice") == 2


def end_others(engine: SessionGuard, session: dict, other: dict) -> None:
    assert engine.end_other_sessions("alice", engine.session_identifier(session, ALICE)) == 1


def change_password(engine: SessionGuard, session: dict, other: dict) -> None:
    keep = engine.session_identifier(session, ALICE)
    assert engine.credential_changed("alice", keep=keep) == 1


def the_provider_ends(engine: SessionGuard, session: dict, other: dict) -> None:
    assert engine.end_provider_sessions(ISSUER, users=["alice"], now=NOW + 60) == 2


def the_provider_ends_its_own(engine: SessionGuard, session: dict, other: dict) -> None:
    assert engine.end_provider_sessions(ISSUER, subject="a-1", now=NOW + 60) == 2


def one_more_signs_in(engine: SessionGuard, session: dict, other: dict) -> None:
    sign_in(engine, now=NOW + 60)


ENDING = {
    end_one: "ended_on_request",
    end_all: "ended_on_request",
    end_others: "ended_on_request",
    change_password: "credential_changed",
    the_provider_ends: "identity_provider",
    the_provider_ends_its_own: "identity_provider",
    one_more_signs_in: "session_limit",
}


@pytest.mark.parametrize("ending", ENDING, ids=lambda ending: ending.__name__)
def test_the_end_of_a_session_is_audited_when_it_is_final(audit, ending) -> None:
    store = InTransaction()
    engine = guard(store, max_sessions=2)
    other: dict[str, object] = {}
    session: dict[str, object] = {}
    for now, mapping in ((NOW, other), (NOW + 1, session)):
        engine.establish(
            mapping, ALICE, DESK, now=now, provider=ProviderSession(ISSUER, "a-1", now)
        )
    stalest = name(engine, other)
    audit()

    def ended() -> list[dict]:
        kinds = ("session.ended", "session.provider_signal")
        return [event for event in audit() if event["event"] in kinds]

    store.begin()
    ending(engine, session, other)
    assert ended() == []
    store.rollback()

    # The view failed, and the session is still there.
    assert ended() == [] and len(store.records("alice")) == 2

    store.begin()
    ending(engine, session, other)
    assert ended() == []
    store.commit()

    event, *signal = ended()
    assert event["reason"] == ENDING[ending]
    assert stalest in (event.get("sids") or [event["sid"]])
    assert [item["event"] for item in signal] == (
        ["session.provider_signal"] if ENDING[ending] == "identity_provider" else []
    )
    assert engine.evaluate(other, ALICE, DESK, now=NOW + 61).assurance.reason == "session_ended"


def test_an_event_does_not_wait_for_a_registry_that_cannot_say_when(audit, caplog) -> None:
    class Broken(InMemorySessionRegistry):
        def after_commit(self, callback: Callable[[], None]) -> bool:
            raise ConnectionError("the database is down")

    engine = guard(Broken())
    sign_in(engine)
    audit()

    engine.end_all_sessions("alice")

    assert [event["reason"] for event in audit()] == ["ended_on_request"]


# --- the whole story --------------------------------------------------------------------------


def replay(events: list[dict], live: set[str], begun: set[str]) -> None:
    """Which sessions there are, from the audit log alone."""

    for event in events:
        kind, sid = event["event"], event.get("sid")
        if kind == "session.established":
            assert sid not in begun, "a session begins once"
            begun.add(sid)
            live.add(sid)
        elif kind == "session.impersonation_started":
            # The actor's session becomes the user's, under another name.
            assert event["actor_sid"] in live and sid not in begun
            begun.add(sid)
            live.remove(event["actor_sid"])
            live.add(sid)
        elif kind in ("session.impersonation_ended", "session.impersonation_failed"):
            live.discard(sid)
            if "actor_sid" in event:
                assert event["actor_sid"] not in begun
                begun.add(event["actor_sid"])
                live.add(event["actor_sid"])
        elif kind == "session.ended":
            names = event.get("sids") or [sid]
            assert None not in names and len(names) == event["count"] or event["count"] == 0
            for ended in names:
                live.discard(ended)
        elif kind == "session.terminated" and sid is not None:
            live.discard(sid)


def recorded(registry: InMemorySessionRegistry) -> set[str]:
    return {
        record.session_identifier[:16]
        for user in (ALICE, BOB, STAFF)
        for record in registry.records(user.subject)
    }


@pytest.mark.parametrize("action", ["evict_oldest", "refuse"])
@pytest.mark.parametrize("seed", range(12))
def test_the_audit_log_alone_tells_which_sessions_there_are(audit, action: str, seed: int) -> None:
    rng = random.Random(seed)
    registry = InMemorySessionRegistry()
    engine = guard(
        registry,
        max_sessions=3,
        session_limit_action=action,
        idle_timeout=10_000,
        audit_signing_key="s" * 32,
    )
    browsers = [Browser(engine) for _ in range(6)]
    clock = NOW
    live: set[str] = set()
    begun: set[str] = set()

    def user(browser: Browser) -> SessionIdentity:
        assert browser.identity is not None
        return browser.identity

    def sign_in_as(browser: Browser, who: SessionIdentity) -> None:
        if (
            browser.identity is not None
            and engine.evaluate(
                browser.session, browser.identity, DESK, now=browser.now
            ).assurance.impersonated
        ):
            # Nobody signs in over an impersonation: the application clears it.
            browser.drops()
        try:
            browser.signs_in(who)
        except SessionLimitExceeded:
            # The application answers with an error, and the user is nobody.
            browser.drops()

    def impersonate(browser: Browser) -> None:
        if user(browser) is STAFF:
            engine.impersonate(browser.session, STAFF, ALICE, DESK, reason="x", now=browser.now)
            browser.identity = ALICE

    def return_to_staff(browser: Browser) -> None:
        found = engine.evaluate(browser.session, user(browser), DESK, now=browser.now)
        if found.assurance.impersonated:
            back = engine.end_impersonation(browser.session, ALICE, STAFF, DESK, now=browser.now)
            browser.identity = STAFF if back.ok else None

    for _ in range(250):
        browser = rng.choice(browsers)
        clock += 2
        browser.now = clock
        signed_in = browser.identity is not None
        choice = rng.random()
        if not signed_in or choice < 0.15:
            who = rng.choice([ALICE, BOB, STAFF])
            browser.request(lambda b=browser, w=who: sign_in_as(b, w))
        elif choice < 0.25:
            browser.request(browser.signs_out)
        elif choice < 0.35:
            browser.request(browser.drops)
        elif choice < 0.40:
            # A copy of the session, used from somewhere else.
            thief = Browser(engine, PHONE)
            thief.session, thief.identity = copy.deepcopy(browser.session), browser.identity
            thief.now = clock
            thief.request()
        elif choice < 0.45:
            twin = Browser(engine)
            twin.session, twin.identity = copy.deepcopy(browser.session), browser.identity
            twin.now = clock
            twin.request(twin.signs_out)
        elif choice < 0.55:
            browser.request(lambda b=browser: impersonate(b))
        elif choice < 0.65:
            browser.request(lambda b=browser: return_to_staff(b))
        elif choice < 0.70:
            engine.end_all_sessions(user(browser).subject)
        elif choice < 0.75:
            keep = engine.session_identifier(browser.session, user(browser))
            engine.credential_changed(user(browser).subject, keep=keep, now=clock)
        elif choice < 0.80:
            records = registry.records(user(browser).subject)
            if records:
                chosen = rng.choice(records)
                engine.end_session(chosen.subject, chosen.session_identifier)
        else:
            browser.request()

        replay(audit(), live, begun)
        assert live == recorded(registry)
    assert len(begun) > 60


def test_the_whole_story_is_sealed(caplog) -> None:
    caplog.set_level(logging.INFO, "security.audit")
    engine = guard(InMemorySessionRegistry(), audit_signing_key="s" * 32)
    browser = Browser(engine)
    browser.request(lambda: browser.signs_in(ALICE))
    browser.request(lambda: browser.signs_in(BOB))
    browser.request(browser.drops)

    lines = [item.getMessage() for item in caplog.records if item.name == "security.audit"]

    report = verify_audit_log(lines, "s" * 32, chains_start_at_one=True)
    assert report.ok and report.verified == len(lines) == 4
