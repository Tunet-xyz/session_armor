"""Session records: listing, ending one session, and the concurrent-session limit."""

from __future__ import annotations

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
    verify_audit_log,
)
from session_armor.registry import (
    MAX_CLIENT_LABEL,
    InMemorySessionRegistry,
    SessionLedger,
    SessionLimitExceeded,
    SessionRecord,
    SessionRegistry,
)

KEY = "k" * 32
NOW = 1_000_000.0
ALICE = SessionIdentity("alice", ("alice",))
BOB = SessionIdentity("bob", ("bob",))
LAPTOP = ClientContext(remote_addr="10.0.0.1", user_agent="Laptop/1.0")
PHONE = ClientContext(remote_addr="10.0.0.2", user_agent="Phone/1.0")
TABLET = ClientContext(remote_addr="10.0.0.3", user_agent="Tablet/1.0")


def guard(registry: SessionRegistry | None = None, **options: object) -> SessionGuard:
    label = options.pop("client_label", None)
    options.setdefault("require_establish", True)
    return SessionGuard(
        SessionArmorConfig(state_key=KEY, **options),  # type: ignore[arg-type]
        registry=InMemorySessionRegistry() if registry is None else registry,
        client_label=label,  # type: ignore[arg-type]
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


def record(identifier: str = "s1", subject: str = "alice", **changes: object) -> SessionRecord:
    values: dict[str, object] = {
        "subject": subject,
        "session_identifier": identifier,
        "established_at": NOW,
        "last_seen_at": NOW,
    }
    values.update(changes)
    return SessionRecord(**values)  # type: ignore[arg-type]


# -- records ------------------------------------------------------------------


def test_a_record_validates_its_fields_and_sanitises_the_label() -> None:
    label = "Mozilla\x1b[31m/5.0\r\n" + "x" * 500
    made = record(client_label=label, ip_hash="ab12")

    assert "\x1b" not in made.client_label and "\n" not in made.client_label
    assert len(made.client_label) == MAX_CLIENT_LABEL
    assert made.established_at == NOW and isinstance(made.established_at, float)

    for changes in (
        {"subject": ""},
        {"subject": "s" * 513},
        {"session_identifier": ""},
        {"established_at": float("nan")},
        {"last_seen_at": -1},
        {"last_seen_at": NOW - 1},
        {"ip_hash": ""},
    ):
        with pytest.raises(ValueError):
            record(**changes)
    for changes in ({"established_at": True}, {"last_seen_at": "now"}, {"client_label": None}):
        with pytest.raises(TypeError):
            record(**changes)


def test_the_in_memory_registry_stores_touches_and_removes() -> None:
    registry = InMemorySessionRegistry()
    assert isinstance(registry, SessionRegistry)
    registry.add(record("s1"))
    registry.add(record("s2"))
    registry.add(record("s9", subject="bob"))

    assert registry.get("alice", "s1") == record("s1")
    assert registry.get("alice", "missing") is None
    assert registry.get("nobody", "s1") is None
    assert {item.session_identifier for item in registry.records("alice")} == {"s1", "s2"}

    registry.touch("alice", "s1", NOW + 30)
    registry.touch("alice", "s1", NOW + 10)  # never moves backwards
    registry.touch("alice", "missing", NOW + 30)  # never creates
    assert registry.get("alice", "s1").last_seen_at == NOW + 30  # type: ignore[union-attr]
    assert registry.get("alice", "missing") is None

    assert registry.remove("alice", "s1") is True
    assert registry.remove("alice", "s1") is False
    assert registry.remove("nobody", "s1") is False
    assert registry.remove("alice", "s2") is True
    assert registry.records("alice") == ()
    with pytest.raises(TypeError):
        registry.add("not a record")  # type: ignore[arg-type]


def test_the_in_memory_registry_is_safe_under_concurrent_writers() -> None:
    registry = InMemorySessionRegistry()

    def work(worker: int) -> None:
        for index in range(200):
            identifier = f"{worker}-{index}"
            registry.add(record(identifier))
            registry.touch("alice", identifier, NOW + index)
            if index % 2:
                registry.remove("alice", identifier)

    threads = [threading.Thread(target=work, args=(worker,)) for worker in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(registry.records("alice")) == 8 * 100


# -- the ledger ---------------------------------------------------------------


def ledger(registry: SessionRegistry | None = None, **options: object) -> SessionLedger:
    settings: dict[str, object] = {"absolute_timeout": 3_600, "idle_timeout": 600}
    settings.update(options)
    return SessionLedger(
        InMemorySessionRegistry() if registry is None else registry,
        **settings,  # type: ignore[arg-type]
    )


def test_the_ledger_refuses_an_object_that_is_not_a_registry_and_bad_options() -> None:
    with pytest.raises(SessionConfigurationError, match="add, get, touch, remove and records"):
        ledger(object())  # type: ignore[arg-type]
    for options in (
        {"max_sessions": 0},
        {"max_sessions": True},
        {"max_sessions": 1_001},
        {"max_sessions": "3"},
        {"limit_action": "ignore"},
        {"touch_interval": -1},
        {"touch_interval": 86_401},
        {"touch_interval": True},
    ):
        with pytest.raises(SessionConfigurationError):
            ledger(**options)


def test_live_lists_newest_first_and_removes_dead_records() -> None:
    registry = InMemorySessionRegistry()
    book = ledger(registry, touch_interval=60)
    registry.add(record("fresh", last_seen_at=NOW + 500))
    registry.add(record("older", last_seen_at=NOW + 100))
    registry.add(record("idle", established_at=NOW - 100, last_seen_at=NOW - 100))
    registry.add(record("ancient", established_at=NOW - 4_000, last_seen_at=NOW + 500))

    live = book.live("alice", NOW + 600)

    assert [item.session_identifier for item in live] == ["fresh", "older"]
    assert registry.get("alice", "idle") is None
    assert registry.get("alice", "ancient") is None


def test_a_record_is_dead_only_after_the_idle_timeout_plus_the_touch_interval() -> None:
    registry = InMemorySessionRegistry()
    book = ledger(registry, touch_interval=60)
    registry.add(record("s1"))

    # last_seen_at may trail real activity by the touch interval.
    assert len(book.live("alice", NOW + 600 + 60)) == 1
    assert book.live("alice", NOW + 600 + 61) == ()


@pytest.mark.parametrize(
    ("established_at", "last_seen_at"),
    [(NOW, NOW), (NOW, NOW + 20_000), (NOW, NOW + 40_000), (NOW + 500, NOW + 90_000)],
)
def test_a_store_whose_records_expire_keeps_each_as_long_as_it_counts(
    established_at: float, last_seen_at: float
) -> None:
    config = SessionArmorConfig(
        state_key=KEY, require_establish=True, clock_skew=7, registry_touch_interval=11
    )
    old = record(established_at=established_at, last_seen_at=last_seen_at)
    ends = config.record_expires_at(old)
    engine = SessionGuard(config, registry=InMemorySessionRegistry())
    rules = engine._registry_book().ledger

    rules.registry.add(old)
    assert rules.live("alice", ends) == (old,)
    assert rules.live("alice", ends + 0.001) == ()


def test_old_records_do_not_pile_up_in_memory() -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    for number in range(50):
        # Each a user who never comes back, so that nothing meets the record again.
        sign_in(engine, identity=SessionIdentity(f"visitor-{number}"))
    assert len(registry._records) == 50

    sign_in(engine, now=NOW + 1_000)
    assert len(registry._records) == 51, "none of them has timed out"
    sign_in(engine, now=NOW + 1_921)

    assert [found.subject for found in engine.sessions("alice", now=NOW + 1_921)] == ["alice"] * 2
    assert set(registry._records) == {"alice"}


def test_old_records_in_memory_are_looked_for_once_a_minute(monkeypatch) -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    looked: list[float] = []
    monkeypatch.setattr(
        registry, "prune", lambda **limits: looked.append(limits["last_seen_before"]) or 0
    )

    for seconds in (0, 1, 30, 59, 60, 61, 119, 120):
        sign_in(engine, now=NOW + seconds)

    assert [round(limit - NOW) + 1_920 for limit in looked] == [0, 60, 120]


def test_a_scheduled_job_can_delete_old_records() -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    sign_in(engine, now=NOW)
    sign_in(engine, now=NOW + 1_000)

    assert engine.prune_sessions(now=NOW + 1_920) == 0
    assert engine.prune_sessions(now=NOW + 1_921) == 1
    assert engine.prune_sessions() == 1
    assert registry._records == {}


def test_a_registry_that_cannot_delete_old_records_says_so() -> None:
    class Minimal:
        def add(self, record): ...
        def get(self, subject, session_identifier): ...
        def touch(self, subject, session_identifier, seen_at): ...
        def remove(self, subject, session_identifier): ...
        def records(self, subject): ...

    with pytest.raises(SessionConfigurationError, match="prune"):
        guard(Minimal()).prune_sessions()
    with pytest.raises(SessionConfigurationError, match="registry"):
        SessionGuard(SessionArmorConfig(state_key=KEY)).prune_sessions()


def test_check_reports_a_missing_record_and_touches_only_when_stale() -> None:
    registry = InMemorySessionRegistry()
    book = ledger(registry, touch_interval=60)
    registry.add(record("s1"))

    assert book.check("alice", "missing", NOW) is False
    assert book.check("alice", "s1", NOW + 59) is True
    assert registry.get("alice", "s1").last_seen_at == NOW  # type: ignore[union-attr]
    assert book.check("alice", "s1", NOW + 60) is True
    assert registry.get("alice", "s1").last_seen_at == NOW + 60  # type: ignore[union-attr]


def test_check_with_no_touch_interval_never_moves_a_record_backwards() -> None:
    registry = InMemorySessionRegistry()
    book = ledger(registry, touch_interval=0)
    registry.add(record("s1", last_seen_at=NOW + 10))

    assert book.check("alice", "s1", NOW + 5) is True
    assert registry.get("alice", "s1").last_seen_at == NOW + 10  # type: ignore[union-attr]


class LyingRegistry(InMemorySessionRegistry):
    """Returns another subject's record, as a store with a broken query would."""

    def get(self, subject: str, session_identifier: str) -> SessionRecord | None:
        return record("s1", subject="mallory")

    def records(self, subject: str):  # type: ignore[no-untyped-def]
        return (record("s1", subject="mallory"),)


def test_a_record_for_another_subject_or_session_is_never_accepted() -> None:
    book = ledger(LyingRegistry())

    with pytest.raises(TypeError, match="invalid record"):
        book.check("alice", "s1", NOW)
    with pytest.raises(TypeError, match="invalid records"):
        book.live("alice", NOW)
    with pytest.raises(TypeError, match="invalid records"):
        book.end_all("alice")


def test_end_all_can_keep_one_session() -> None:
    registry = InMemorySessionRegistry()
    book = ledger(registry)
    for name in ("s1", "s2", "s3"):
        registry.add(record(name))

    assert book.end("alice", "s3") is True
    assert book.end("alice", "s3") is False
    assert book.end_all("alice", keep="s1") == 1
    assert [item.session_identifier for item in registry.records("alice")] == ["s1"]
    assert book.end_all("alice") == 1


# -- the engine with a registry -----------------------------------------------


def test_an_established_session_is_recorded_without_the_address_or_any_secret() -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    session = sign_in(engine)

    (stored,) = registry.records("alice")
    verdict = engine.evaluate(session, ALICE, LAPTOP, now=NOW + 1)

    assert verdict.ok
    assert stored.session_identifier == verdict.assurance.session_identifier
    assert stored.session_identifier == engine.session_identifier(session, ALICE)
    assert stored.client_label == "Laptop/1.0"
    assert stored.ip_hash == engine.hash_ip("10.0.0.1", length=32)
    text = repr(stored)
    assert "10.0.0.1" not in text
    assert str(session["_sa_nonce"]) not in text
    assert str(session["_sa_state_mac"]) not in text


def test_a_custom_client_label_is_used_and_a_bad_one_becomes_empty() -> None:
    registry = InMemorySessionRegistry()
    sign_in(guard(registry, client_label=lambda client: "Work laptop"))
    sign_in(guard(registry, client_label=lambda client: 42), PHONE)

    assert sorted(item.client_label for item in registry.records("alice")) == ["", "Work laptop"]
    with pytest.raises(TypeError, match="client_label must be callable"):
        guard(client_label="label")


def test_ending_one_session_leaves_the_users_other_sessions_alone() -> None:
    engine = guard()
    laptop, phone = sign_in(engine, LAPTOP), sign_in(engine, PHONE)
    phone_id = engine.session_identifier(phone, ALICE)
    assert phone_id is not None

    assert engine.end_session("alice", phone_id) is True
    assert engine.end_session("alice", phone_id) is False

    ended = engine.evaluate(phone, ALICE, PHONE, now=NOW + 1)
    assert ended.violation == "session_ended" and phone == {}
    assert engine.evaluate(laptop, ALICE, LAPTOP, now=NOW + 1).ok


def test_a_user_cannot_end_another_users_session() -> None:
    engine = guard()
    bobs = sign_in(engine, PHONE, BOB)
    bobs_id = engine.session_identifier(bobs, BOB)
    assert bobs_id is not None

    assert engine.end_session("alice", bobs_id) is False
    assert engine.end_all_sessions("alice") == 0
    assert engine.evaluate(bobs, BOB, PHONE, now=NOW + 1).ok


def test_end_other_sessions_keeps_the_current_one() -> None:
    engine = guard()
    laptop, phone, tablet = sign_in(engine, LAPTOP), sign_in(engine, PHONE), sign_in(engine, TABLET)
    current = engine.session_identifier(laptop, ALICE)
    assert current is not None

    assert engine.end_other_sessions("alice", current) == 2

    assert engine.evaluate(laptop, ALICE, LAPTOP, now=NOW + 1).ok
    assert engine.evaluate(phone, ALICE, PHONE, now=NOW + 1).violation == "session_ended"
    assert engine.evaluate(tablet, ALICE, TABLET, now=NOW + 1).violation == "session_ended"
    for keep in ("", None):
        with pytest.raises(ValueError, match="keep"):
            engine.end_other_sessions("alice", keep)  # type: ignore[arg-type]


def test_end_all_sessions_ends_the_current_one_too() -> None:
    engine = guard()
    laptop, phone = sign_in(engine, LAPTOP), sign_in(engine, PHONE)

    assert engine.end_all_sessions("alice") == 2
    assert engine.evaluate(laptop, ALICE, LAPTOP, now=NOW + 1).violation == "session_ended"
    assert engine.evaluate(phone, ALICE, PHONE, now=NOW + 1).violation == "session_ended"


def test_sessions_lists_live_sessions_newest_first() -> None:
    engine = guard(registry_touch_interval=0)
    laptop = sign_in(engine, LAPTOP)
    sign_in(engine, PHONE, now=NOW + 10)
    engine.evaluate(laptop, ALICE, LAPTOP, now=NOW + 50)

    listed = engine.sessions("alice", now=NOW + 60)

    assert [item.client_label for item in listed] == ["Laptop/1.0", "Phone/1.0"]
    assert listed[0].last_seen_at == NOW + 50
    assert engine.sessions("bob", now=NOW + 60) == ()


def test_a_copied_session_that_fails_its_binding_is_ended_for_every_copy() -> None:
    engine = guard()
    session = sign_in(engine)
    stolen = dict(session)

    theft = engine.evaluate(stolen, ALICE, PHONE, now=NOW + 1)
    assert theft.violation == "fingerprint_mismatch"

    # The owner's copy is refused too: with cookie sessions this is the only
    # way a stolen session stops working for the thief's next attempt.
    assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + 2).violation == "session_ended"


def test_a_session_past_its_absolute_timeout_loses_its_record() -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry, absolute_timeout=3_600, idle_timeout=600, clock_skew=0)
    session = sign_in(engine)
    for step in range(1, 7):
        assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + step * 590).ok

    verdict = engine.evaluate(session, ALICE, LAPTOP, now=NOW + 3_601)

    assert verdict.violation == "absolute_timeout"
    assert registry.records("alice") == ()


def test_an_idle_session_is_no_longer_listed_or_counted() -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry, idle_timeout=600, registry_touch_interval=60, clock_skew=0)
    session = sign_in(engine)

    assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + 601).violation == "idle_timeout"
    # Its record is left to expire by its own last-seen time, then swept.
    assert len(engine.sessions("alice", now=NOW + 601)) == 1
    assert engine.sessions("alice", now=NOW + 661) == ()
    assert registry.records("alice") == ()


def test_a_stale_copy_of_the_state_cannot_end_the_live_session() -> None:
    # Client-held state (a signed cookie) can be replayed as it was earlier.
    # The old copy has idled out; the session itself is in use.
    registry = InMemorySessionRegistry()
    engine = guard(registry, idle_timeout=600, last_active_resolution=0)
    session = sign_in(engine)
    stale = dict(session)
    for step in range(1, 4):
        assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + step * 300).ok

    assert engine.evaluate(stale, ALICE, LAPTOP, now=NOW + 901).violation == "idle_timeout"

    assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + 902).ok
    assert len(engine.sessions("alice", now=NOW + 902)) == 1


def test_tampered_state_does_not_remove_anyones_record() -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    session = sign_in(engine)
    forged = dict(session, _sa_started_at=NOW - 5)

    assert engine.evaluate(forged, ALICE, LAPTOP, now=NOW + 1).violation == (
        "state_integrity_failure"
    )
    assert len(registry.records("alice")) == 1
    assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + 1).ok


def test_sign_out_removes_the_record_and_the_state_but_not_application_data() -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    session = sign_in(engine)
    session["cart"] = ["a"]

    engine.sign_out(session, ALICE)

    assert session == {"cart": ["a"]}
    assert registry.records("alice") == ()
    engine.sign_out(session, ALICE)  # a second sign-out is harmless


def test_sign_out_without_a_registry_only_discards_the_state() -> None:
    engine = SessionGuard(SessionArmorConfig(state_key=KEY))
    session: dict[str, object] = {}
    engine.establish(session, ALICE, LAPTOP, now=NOW)

    engine.sign_out(session, ALICE)

    assert session == {}
    with pytest.raises(TypeError, match="SessionIdentity"):
        engine.sign_out(session, "alice")  # type: ignore[arg-type]


def test_a_session_from_before_the_registry_was_added_is_ended() -> None:
    without = SessionGuard(SessionArmorConfig(state_key=KEY))
    session: dict[str, object] = {}
    without.establish(session, ALICE, LAPTOP, now=NOW)

    assert guard().evaluate(session, ALICE, LAPTOP, now=NOW + 1).violation == "session_ended"


def test_a_registry_requires_sessions_to_be_bound_at_login() -> None:
    # Otherwise the cookie of an ended session would be bound again, as a new
    # session, by the next request that presents it.
    with pytest.raises(SessionConfigurationError, match="require_establish=True"):
        SessionGuard(SessionArmorConfig(state_key=KEY), registry=InMemorySessionRegistry())


def test_an_ended_sessions_cookie_is_never_bound_again() -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry)
    session = sign_in(engine)
    copy = {"app": "kept by the framework"}
    engine.end_session("alice", engine.session_identifier(session, ALICE))  # type: ignore[arg-type]

    assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + 1).violation == "session_ended"
    # The session mapping was cleared; presenting it again binds nothing.
    assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + 2).violation == (
        "session_not_established"
    )
    assert engine.evaluate(copy, ALICE, LAPTOP, now=NOW + 3).violation == (
        "session_not_established"
    )
    assert registry.records("alice") == ()


def test_a_registry_class_is_not_a_registry() -> None:
    config = SessionArmorConfig(state_key=KEY, require_establish=True)

    with pytest.raises(SessionConfigurationError, match="must provide"):
        SessionGuard(config, registry=InMemorySessionRegistry)  # type: ignore[arg-type]


def test_registry_methods_need_a_registry() -> None:
    engine = SessionGuard(SessionArmorConfig(state_key=KEY))

    for call in (
        lambda: engine.sessions("alice"),
        lambda: engine.end_session("alice", "s1"),
        lambda: engine.end_other_sessions("alice", "s1"),
        lambda: engine.end_all_sessions("alice"),
    ):
        with pytest.raises(SessionConfigurationError, match="no session registry"):
            call()
    with pytest.raises(SessionConfigurationError, match="max_sessions requires"):
        SessionGuard(SessionArmorConfig(state_key=KEY, max_sessions=2))


def test_session_identifier_is_none_without_usable_state() -> None:
    engine = guard()

    assert engine.session_identifier({}, ALICE) is None
    assert engine.session_identifier({"_sa_nonce": 5}, ALICE) is None
    assert engine.session_identifier({"_sa_nonce": "short"}, ALICE) is None


# -- the limit ----------------------------------------------------------------


def test_the_limit_ends_the_stalest_session_to_make_room() -> None:
    engine = guard(max_sessions=2, registry_touch_interval=0)
    laptop = sign_in(engine, LAPTOP, now=NOW)
    phone = sign_in(engine, PHONE, now=NOW + 10)
    # The laptop is used again, so the phone is now the stalest.
    assert engine.evaluate(laptop, ALICE, LAPTOP, now=NOW + 20).ok

    tablet = sign_in(engine, TABLET, now=NOW + 30)

    assert engine.evaluate(phone, ALICE, PHONE, now=NOW + 31).violation == "session_ended"
    assert engine.evaluate(laptop, ALICE, LAPTOP, now=NOW + 31).ok
    assert engine.evaluate(tablet, ALICE, TABLET, now=NOW + 31).ok
    assert len(engine.sessions("alice", now=NOW + 31)) == 2


def test_the_limit_is_per_subject_and_ignores_dead_sessions() -> None:
    engine = guard(max_sessions=1, idle_timeout=600)
    sign_in(engine, LAPTOP, ALICE)
    bobs = sign_in(engine, PHONE, BOB)
    assert engine.evaluate(bobs, BOB, PHONE, now=NOW + 1).ok

    # Alice's first session idled out long ago: it does not count.
    later = NOW + 5_000
    second = sign_in(engine, PHONE, ALICE, now=later)
    assert engine.evaluate(second, ALICE, PHONE, now=later + 1).ok
    assert len(engine.sessions("alice", now=later + 1)) == 1


def test_the_refuse_action_rejects_the_new_sign_in_and_binds_nothing() -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry, max_sessions=1, session_limit_action="refuse")
    first = sign_in(engine, LAPTOP)
    second: dict[str, object] = {"cart": ["a"]}

    with pytest.raises(SessionLimitExceeded):
        engine.establish(second, ALICE, PHONE, now=NOW + 1)

    assert second == {"cart": ["a"]}
    assert len(registry.records("alice")) == 1
    assert engine.evaluate(first, ALICE, LAPTOP, now=NOW + 2).ok


def test_establishing_the_same_session_again_does_not_count_twice() -> None:
    registry = InMemorySessionRegistry()
    engine = guard(registry, max_sessions=1, session_limit_action="refuse")
    session = sign_in(engine, LAPTOP)
    first = engine.session_identifier(session, ALICE)

    # A sign-in on top of an existing session replaces it and its record.
    engine.establish(session, ALICE, LAPTOP, now=NOW + 1)

    (stored,) = registry.records("alice")
    assert stored.session_identifier == engine.session_identifier(session, ALICE) != first
    assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + 2).ok


@pytest.mark.parametrize(
    "options",
    [
        {"max_sessions": 0},
        {"max_sessions": 1.5},
        {"session_limit_action": "block"},
        {"registry_touch_interval": -5},
    ],
)
def test_limit_options_are_validated_by_the_config(options: dict[str, object]) -> None:
    with pytest.raises(SessionConfigurationError):
        SessionArmorConfig(state_key=KEY, **options)  # type: ignore[arg-type]


# -- failures -----------------------------------------------------------------


class BrokenRegistry(InMemorySessionRegistry):
    def __init__(self, *broken: str) -> None:
        super().__init__()
        self.broken = set(broken)

    def add(self, record: SessionRecord) -> None:
        if "add" in self.broken:
            raise OSError("store down")
        super().add(record)

    def get(self, subject: str, session_identifier: str) -> SessionRecord | None:
        if "get" in self.broken:
            raise OSError("store down")
        return super().get(subject, session_identifier)

    def remove(self, subject: str, session_identifier: str) -> bool:
        if "remove" in self.broken:
            raise OSError("store down")
        return super().remove(subject, session_identifier)


def test_a_sign_in_that_cannot_be_recorded_fails_and_binds_nothing() -> None:
    engine = guard(BrokenRegistry("add"))
    session: dict[str, object] = {"cart": ["a"]}

    with pytest.raises(OSError):
        engine.establish(session, ALICE, LAPTOP, now=NOW)

    assert session == {"cart": ["a"]}


def test_a_registry_that_cannot_be_read_fails_the_request_closed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    registry = BrokenRegistry()
    engine = guard(registry)
    session = sign_in(engine)
    registry.broken.add("get")

    with caplog.at_level(logging.WARNING, logger="session_armor.session"):
        verdict = engine.evaluate(session, ALICE, LAPTOP, now=NOW + 1)

    assert verdict.violation == "session_evaluation_error" and session == {}


def test_a_record_that_cannot_be_removed_does_not_keep_the_session(
    caplog: pytest.LogCaptureFixture,
) -> None:
    registry = BrokenRegistry()
    engine = guard(registry, idle_timeout=600)
    session = sign_in(engine)
    registry.broken.add("remove")

    with caplog.at_level(logging.WARNING, logger="session_armor.session"):
        verdict = engine.evaluate(session, ALICE, LAPTOP, now=NOW + 601)
        engine.sign_out(dict(sign_in(guard(registry))), ALICE)

    assert verdict.violation == "idle_timeout" and session == {}
    assert "could not remove a session record" in caplog.text


# -- audit --------------------------------------------------------------------


def audit_lines(caplog: pytest.LogCaptureFixture) -> list[dict[str, object]]:
    return [
        json.loads(item.getMessage().split(" ", 1)[1])
        for item in caplog.records
        if item.name == "security.audit"
    ]


def test_ending_sessions_is_audited_with_a_prefix_of_the_identifier(
    caplog: pytest.LogCaptureFixture,
) -> None:
    engine = guard(max_sessions=2)
    laptop = sign_in(engine, LAPTOP, now=NOW)
    phone = sign_in(engine, PHONE, now=NOW + 1)
    laptop_id = engine.session_identifier(laptop, ALICE)
    phone_id = engine.session_identifier(phone, ALICE)
    assert laptop_id is not None and phone_id is not None

    with caplog.at_level(logging.INFO, logger="security.audit"):
        tablet = sign_in(engine, TABLET, now=NOW + 2)  # evicts the laptop
        tablet_id = engine.session_identifier(tablet, ALICE)
        engine.end_all_sessions("alice")
        engine.end_all_sessions("alice")  # nothing left: no event

    limit, began, requested = audit_lines(caplog)
    assert limit == {
        "event": "session.ended",
        "reason": "session_limit",
        "uid": "alice",
        "sid": laptop_id[:16],
        "count": 1,
    }
    assert tablet_id is not None
    assert (began["event"], began["sid"]) == ("session.established", tablet_id[:16])
    assert sorted(requested.pop("sids")) == sorted([tablet_id[:16], phone_id[:16]])
    assert requested == {
        "event": "session.ended",
        "reason": "ended_on_request",
        "uid": "alice",
        "sid": None,
        "count": 2,
    }
    assert all(item.levelno == logging.INFO for item in caplog.records)
    assert laptop_id not in caplog.text


def test_ended_session_events_are_sealed_with_the_rest_of_the_audit_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    engine = guard(audit_signing_key="a" * 32, idle_timeout=600)
    session = sign_in(engine)
    identifier = engine.session_identifier(session, ALICE)
    assert identifier is not None

    with caplog.at_level(logging.INFO, logger="security.audit"):
        engine.end_session("alice", identifier)
        engine.evaluate(session, ALICE, LAPTOP, now=NOW + 1)

    lines = [item.getMessage() for item in caplog.records if item.name == "security.audit"]
    report = verify_audit_log(lines, "a" * 32)
    assert report.ok and report.verified == 2
    assert [json.loads(line.split(" ", 1)[1])["event"] for line in lines] == [
        "session.ended",
        "session.terminated",
    ]


class FailingRemoval(InMemorySessionRegistry):
    def remove(self, subject: str, session_identifier: str) -> bool:
        raise OSError("store down")


# -- key rotation -------------------------------------------------------------

OLD_KEY = "o" * 32


def rotated(registry: SessionRegistry, **options: object) -> SessionGuard:
    return guard(registry, state_key_fallbacks=(OLD_KEY,), **options)


def before_rotation(registry: SessionRegistry, **options: object) -> SessionGuard:
    options.setdefault("require_establish", True)
    return SessionGuard(
        SessionArmorConfig(state_key=OLD_KEY, **options),  # type: ignore[arg-type]
        registry=registry,
    )


def test_rotating_the_state_key_keeps_sessions_and_their_records() -> None:
    registry = InMemorySessionRegistry()
    old = before_rotation(registry)
    session = sign_in(old)
    old_identifier = old.session_identifier(session, ALICE)
    new = rotated(registry)

    assert new.evaluate(session, ALICE, LAPTOP, now=NOW + 120).ok

    # The session keeps the name it was given, so nothing that names it breaks.
    (stored,) = registry.records("alice")
    assert stored.session_identifier == new.session_identifier(session, ALICE) == old_identifier
    verdict = new.evaluate(session, ALICE, LAPTOP, now=NOW + 121)
    assert verdict.assurance.session_identifier == old_identifier
    assert stored.established_at == NOW and stored.client_label == "Laptop/1.0"
    assert new.end_session("alice", stored.session_identifier) is True
    assert new.evaluate(session, ALICE, LAPTOP, now=NOW + 122).violation == "session_ended"


def test_rotation_does_not_lock_a_user_out_at_the_limit() -> None:
    registry = InMemorySessionRegistry()
    old = before_rotation(registry, max_sessions=1, session_limit_action="refuse")
    session = sign_in(old)
    new = rotated(registry, max_sessions=1, session_limit_action="refuse")

    assert new.evaluate(session, ALICE, LAPTOP, now=NOW + 1).ok
    assert len(new.sessions("alice", now=NOW + 1)) == 1
    with pytest.raises(SessionLimitExceeded):
        new.establish({}, ALICE, PHONE, now=NOW + 2)
    # Signing in again on the same session replaces it: still one session.
    new.establish(session, ALICE, LAPTOP, now=NOW + 3)
    assert len(registry.records("alice")) == 1


def test_a_session_ended_before_the_rotation_stays_ended() -> None:
    registry = InMemorySessionRegistry()
    old = before_rotation(registry)
    session = sign_in(old)
    old.end_session("alice", old.session_identifier(session, ALICE))  # type: ignore[arg-type]

    verdict = rotated(registry).evaluate(session, ALICE, LAPTOP, now=NOW + 1)

    assert verdict.violation == "session_ended" and registry.records("alice") == ()


def test_signing_out_after_a_rotation_removes_the_record_under_the_retired_key() -> None:
    registry = InMemorySessionRegistry()
    session = sign_in(before_rotation(registry))

    assert rotated(registry).sign_out(session, ALICE) is True

    assert registry.records("alice") == ()


def test_a_key_that_is_no_longer_a_fallback_does_not_keep_the_session() -> None:
    registry = InMemorySessionRegistry()
    session = sign_in(before_rotation(registry))

    verdict = guard(registry).evaluate(session, ALICE, LAPTOP, now=NOW + 1)

    assert verdict.violation == "state_integrity_failure"


def test_a_rotation_writes_nothing_to_the_registry() -> None:
    class ReadOnly(InMemorySessionRegistry):
        frozen = False

        def _refuse(self) -> None:
            if self.frozen:
                raise AssertionError("a key rotation wrote to the registry")

        def add(self, record: SessionRecord) -> None:
            self._refuse()
            super().add(record)

        def remove(self, subject: str, session_identifier: str) -> bool:
            self._refuse()
            return super().remove(subject, session_identifier)

    registry = ReadOnly()
    old = before_rotation(registry)
    session = sign_in(old)
    copy = dict(session)
    registry.frozen = True

    # Servers with the new key and with the old one, in any order.
    for engine in (rotated(registry), old, rotated(registry)):
        state = dict(copy)
        assert engine.evaluate(state, ALICE, LAPTOP, now=NOW + 1).ok
    assert rotated(registry).evaluate(session, ALICE, LAPTOP, now=NOW + 1).ok


def test_a_request_reads_the_registry_once() -> None:
    class Counting(InMemorySessionRegistry):
        reads = 0

        def get(self, subject: str, session_identifier: str):
            self.reads += 1
            return super().get(subject, session_identifier)

    registry = Counting()
    engine = rotated(registry)  # with a retired key configured
    session = sign_in(engine)

    assert engine.evaluate(session, ALICE, LAPTOP, now=NOW + 1).ok
    assert registry.reads == 1
    # A session from before the rotation: once for each key, until it is found.
    earlier = sign_in(before_rotation(registry), PHONE)
    registry.reads = 0
    assert engine.evaluate(earlier, ALICE, PHONE, now=NOW + 1).ok
    assert registry.reads == 2


def test_migrate_refuses_a_record_that_is_not_the_one_asked_for() -> None:
    class Lying(InMemorySessionRegistry):
        def get(self, subject: str, session_identifier: str):
            return record("another", subject="bob")

    with pytest.raises(TypeError, match="invalid record"):
        ledger(Lying()).migrate("alice", "old", "new")
    assert ledger().migrate("alice", "missing", "new") is False


def test_migrate_never_leaves_a_moment_without_a_record() -> None:
    # Whoever ends every session at any moment in between finds one of the two.
    seen: list[list[str]] = []

    class Watched(InMemorySessionRegistry):
        def _look(self) -> None:
            seen.append(sorted(entry.session_identifier for entry in self.records("alice")))

        def add(self, record: SessionRecord) -> None:
            super().add(record)
            self._look()

        def remove(self, subject: str, session_identifier: str) -> bool:
            removed = super().remove(subject, session_identifier)
            self._look()
            return removed

    registry = Watched()
    registry.add(record("old"))

    assert ledger(registry).migrate("alice", "old", "new") is True
    assert seen == [["old"], ["new", "old"], ["new"]]


def test_migrate_takes_the_new_record_back_when_the_old_one_cannot_be_removed() -> None:
    class Failing(InMemorySessionRegistry):
        def remove(self, subject: str, session_identifier: str) -> bool:
            if session_identifier == "old":
                raise OSError("store down")
            return super().remove(subject, session_identifier)

    registry = Failing()
    registry.add(record("old"))

    with pytest.raises(OSError, match="store down"):
        ledger(registry).migrate("alice", "old", "new")
    assert [r.session_identifier for r in registry.records("alice")] == ["old"]


def test_migrate_does_not_revive_a_record_removed_in_the_meantime() -> None:
    class Racing(InMemorySessionRegistry):
        def remove(self, subject: str, session_identifier: str) -> bool:
            super().remove(subject, session_identifier)
            return False  # another worker removed it first

    registry = Racing()
    registry.add(record("old"))

    assert ledger(registry).migrate("alice", "old", "new") is False
    assert registry.records("alice") == ()


# -- many records -------------------------------------------------------------


class Paged(InMemorySessionRegistry):
    """Returns a subject's records a few at a time, as a bounded store does."""

    def records(self, subject: str):
        return tuple(super().records(subject))[:3]


def test_end_all_reaches_every_record_of_a_registry_that_returns_them_in_parts() -> None:
    registry = Paged()
    for index in range(10):
        registry.add(record(f"s{index}", last_seen_at=NOW + index))
    ended: list[str] = []

    assert ledger(registry).end_all("alice", keep="s4", ended=ended) == 9

    assert [item.session_identifier for item in InMemorySessionRegistry.records(registry, "alice")] == ["s4"]
    assert len(ended) == 9 and "s4" not in ended


def test_end_all_stops_when_a_registry_removes_nothing(caplog) -> None:
    class Stuck(InMemorySessionRegistry):
        calls = 0

        def remove(self, subject: str, session_identifier: str) -> bool:
            self.calls += 1
            return False

    registry = Stuck()
    registry.add(record("s1"))

    # Asked once more, in case the session was given another name just then.
    assert ledger(registry).end_all("alice") == 0 and registry.calls == 2
    (warning,) = caplog.records
    assert "REPEATABLE READ" in warning.getMessage() and "alice" not in warning.getMessage()


def test_end_all_reaches_a_session_that_is_given_another_name_meanwhile(caplog) -> None:
    class Switching(InMemorySessionRegistry):
        """The session moves from s1 to s2 right after it was read as s1."""

        moved = False

        def records(self, subject: str):
            found = super().records(subject)
            if not self.moved:
                self.moved = True
                self.add(record("s2"))
                super().remove("alice", "s1")
            return found

    registry = Switching()
    registry.add(record("s1"))

    assert ledger(registry).end_all("alice") == 1
    assert registry.records("alice") == () and not caplog.records


def test_a_claim_that_follows_the_credential_ends_a_sign_in_that_was_under_way() -> None:
    """The recipe of docs/sessions.md, "When a password or a second factor changes"."""

    engine = guard(InMemorySessionRegistry())
    before, after = (SessionIdentity("alice", ("alice@example.com", at)) for at in ("1", "2"))
    kept, late = {}, {}
    engine.establish(kept, before, LAPTOP, now=NOW)

    engine.establish(kept, after, LAPTOP, now=NOW + 1)
    ended = engine.credential_changed(
        "alice", keep=engine.session_identifier(kept, after), credential="passkey", now=NOW + 1
    )
    # This sign-in loaded the account, and checked its old passkey, before the change.
    engine.establish(late, before, LAPTOP, now=NOW + 2)

    assert ended == 0
    assert engine.evaluate(late, after, LAPTOP, now=NOW + 3).violation == "claim_drift"
    assert engine.evaluate(kept, after, LAPTOP, now=NOW + 3).ok
    assert len(engine.sessions("alice", now=NOW + 3)) == 1


def test_end_all_is_audited_for_what_ended_when_the_registry_fails_midway(caplog) -> None:
    class FailsOnThird(InMemorySessionRegistry):
        calls = 0

        def remove(self, subject: str, session_identifier: str) -> bool:
            self.calls += 1
            if self.calls == 3:
                raise OSError("store down")
            return super().remove(subject, session_identifier)

    registry = FailsOnThird()
    engine = guard(registry)
    for client in (LAPTOP, PHONE, TABLET):
        sign_in(engine, client)

    with caplog.at_level(logging.INFO, logger="security.audit"), pytest.raises(OSError):
        engine.end_all_sessions("alice")

    assert len(registry.records("alice")) == 1
    (event,) = [item.getMessage() for item in caplog.records if "session.ended" in item.getMessage()]
    assert '"count":2' in event


def test_a_subject_never_keeps_more_records_than_the_ceiling(monkeypatch) -> None:
    # No limit is configured: repeated sign-ins still cannot grow the store.
    monkeypatch.setattr("session_armor.registry.MAX_SESSIONS_PER_SUBJECT", 3)
    registry = InMemorySessionRegistry()
    rules = ledger(registry)
    for index in range(3):
        assert rules.register(record(f"s{index}", last_seen_at=NOW + index), NOW + index) == ()

    evicted = rules.register(record("s3", last_seen_at=NOW + 3), NOW + 3)

    assert [item.session_identifier for item in evicted] == ["s0"]
    assert sorted(item.session_identifier for item in registry.records("alice")) == [
        "s1",
        "s2",
        "s3",
    ]


def test_links_to_impersonated_sessions_keep_to_the_ceiling_too(monkeypatch) -> None:
    # No limit counts them, whatever it is.
    monkeypatch.setattr("session_armor.registry.MAX_SESSIONS_PER_SUBJECT", 3)
    registry = InMemorySessionRegistry()
    rules = ledger(registry, max_sessions=1)
    for index in (0, 1, 2, 2, 3, 4):
        rules.attach(record(f"s{index}", last_seen_at=NOW + index), NOW + index)

    assert sorted(item.session_identifier for item in registry.records("alice")) == [
        "s2",
        "s3",
        "s4",
    ]


def test_room_is_made_before_the_new_record_is_stored() -> None:
    registry = FailingRemoval()
    registry.add(record("s1"))
    rules = ledger(registry, max_sessions=1)

    with pytest.raises(OSError):
        rules.register(record("s2", last_seen_at=NOW + 1), NOW + 1)

    # Nothing was added, so no record is left without a session.
    assert [item.session_identifier for item in registry.records("alice")] == ["s1"]


def test_a_failed_eviction_binds_nothing() -> None:
    registry = FailingRemoval()
    engine = guard(registry, max_sessions=1)
    sign_in(engine, LAPTOP)
    second: dict[str, object] = {}

    with pytest.raises(OSError):
        engine.establish(second, ALICE, PHONE, now=NOW + 1)

    assert second == {} and len(registry.records("alice")) == 1


# -- sign-out, clocks, arguments ----------------------------------------------


def test_sign_out_says_when_the_record_could_not_be_removed(caplog) -> None:
    engine = guard(FailingRemoval())
    session = sign_in(engine)

    with caplog.at_level(logging.WARNING, logger="session_armor.session"):
        assert engine.sign_out(session, ALICE) is False

    assert "_sa_nonce" not in session
    assert [item.levelname for item in caplog.records] == ["ERROR"]
    # Without a registry there is nothing that can fail.
    plain = SessionGuard(SessionArmorConfig(state_key=KEY))
    assert plain.sign_out({}, ALICE) is True


def test_a_record_is_live_until_it_is_past_a_limit_by_more_than_the_clock_skew() -> None:
    registry = InMemorySessionRegistry()
    rules = ledger(registry, clock_skew=60, touch_interval=0)
    registry.add(record("s1", established_at=NOW - 3_650, last_seen_at=NOW - 5))
    registry.add(record("s2", established_at=NOW - 700, last_seen_at=NOW - 650))

    assert len(rules.live("alice", NOW)) == 2
    assert rules.dead_before(NOW) == (NOW - 3_660, NOW - 660)
    assert rules.live("alice", NOW + 11) == ()

    for skew in (-1, True, 1.5):
        with pytest.raises(SessionConfigurationError, match="clock_skew"):
            ledger(clock_skew=skew)


def test_ending_a_session_needs_text_identifiers() -> None:
    engine = guard()

    with pytest.raises(TypeError, match="must be strings"):
        engine.end_session("alice", ["s1"])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="must be strings"):
        engine.end_session(5, "s1")  # type: ignore[arg-type]


# --- found in review: sign-ins at the same moment and the limit --------------------------------


class _Racing(InMemorySessionRegistry):
    """Two sign-ins read the subject's records before either stores its own."""

    def __init__(self) -> None:
        super().__init__()
        self._together = threading.Barrier(2, timeout=5)
        self._seen = threading.local()

    def records(self, subject: str):  # type: ignore[no-untyped-def]
        found = super().records(subject)
        if not getattr(self._seen, "once", False):
            self._seen.once = True
            self._together.wait()
        return found


def _race(action: str, *, existing: int) -> tuple[list[tuple[str, str, list[str]]], list[str]]:
    registry = _Racing()
    book = ledger(registry, max_sessions=1, limit_action=action)
    for index in range(existing):
        InMemorySessionRegistry.add(registry, record(f"old{index}", last_seen_at=NOW))
    outcomes: list[tuple[str, str, list[str]]] = []

    def sign_in(name: str) -> None:
        try:
            fresh = record(name, established_at=NOW + 5, last_seen_at=NOW + 5)
            ended = book.register(fresh, NOW + 5)
            outcomes.append((name, "ok", [old.session_identifier for old in ended]))
        except SessionLimitExceeded:
            outcomes.append((name, "refused", []))

    threads = [threading.Thread(target=sign_in, args=(name,)) for name in ("a", "b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    live = sorted(
        entry.session_identifier for entry in InMemorySessionRegistry.records(registry, "alice")
    )
    return sorted(outcomes), live


def test_two_sign_ins_at_the_same_moment_do_not_exceed_the_limit() -> None:
    outcomes, live = _race("evict_oldest", existing=1)

    # One session lives, and every session that was ended is reported once.
    assert live == ["b"]
    assert [status for _name, status, _ended in outcomes] == ["ok", "ok"]
    assert sorted(ended for _name, _status, gone in outcomes for ended in gone) == ["a", "old0"]


def test_two_sign_ins_at_the_same_moment_are_never_both_kept_when_one_is_refused() -> None:
    for _ in range(20):
        outcomes, live = _race("refuse", existing=0)

        # At most the one the limit allows; a sign-in that saw the other's is refused.
        kept = [name for name, status, _ended in outcomes if status == "ok"]
        assert len(live) <= 1 and live == kept


def test_a_sign_in_alone_is_not_affected_by_the_second_look() -> None:
    book = ledger(max_sessions=2)
    assert book.register(record("s1"), NOW) == ()
    assert book.register(record("s2", established_at=NOW + 1, last_seen_at=NOW + 1), NOW + 1) == ()
    (ended,) = book.register(record("s3", established_at=NOW + 2, last_seen_at=NOW + 2), NOW + 2)
    assert ended.session_identifier == "s1"

    refusing = ledger(max_sessions=1, limit_action="refuse")
    refusing.register(record("s1"), NOW)
    with pytest.raises(SessionLimitExceeded):
        refusing.register(record("s2"), NOW)
    assert [entry.session_identifier for entry in refusing.live("alice", NOW)] == ["s1"]


def test_records_seen_at_the_same_time_are_listed_in_one_order_everywhere() -> None:
    for order in (("s1", "s2", "s3"), ("s3", "s1", "s2")):
        book = ledger()
        for name in order:
            book.registry.add(record(name))
        listed = [entry.session_identifier for entry in book.live("alice", NOW)]
        assert listed == ["s3", "s2", "s1"]


# -- found in a third review: sign-ins that cannot see each other until they commit --------------


class _Committed:
    """What every request sees: the records of transactions that have committed."""

    def __init__(self) -> None:
        self.records: dict[tuple[str, str], SessionRecord] = {}


class _InTransaction:
    """One request's view of a store: what has committed, and its own writes."""

    def __init__(self, shared: _Committed, *, settles: bool = True) -> None:
        self._shared = shared
        self._added: dict[tuple[str, str], SessionRecord] = {}
        self._removed: set[tuple[str, str]] = set()
        self._callbacks: list = []
        self._open = True
        if settles:
            self.after_commit = self._after_commit

    def _view(self) -> dict[tuple[str, str], SessionRecord]:
        if not self._open:
            return self._shared.records
        seen = {key: old for key, old in self._shared.records.items() if key not in self._removed}
        return {**seen, **self._added}

    def add(self, record: SessionRecord) -> None:
        if not self._open:
            self._shared.records[(record.subject, record.session_identifier)] = record
            return
        self._added[(record.subject, record.session_identifier)] = record
        self._removed.discard((record.subject, record.session_identifier))

    def get(self, subject: str, session_identifier: str) -> SessionRecord | None:
        return self._view().get((subject, session_identifier))

    def touch(self, subject: str, session_identifier: str, seen_at: float) -> None:
        raise AssertionError("not used")

    def remove(self, subject: str, session_identifier: str) -> bool:
        key = (subject, session_identifier)
        if not self._open:
            return self._shared.records.pop(key, None) is not None
        found = key in self._view()
        self._added.pop(key, None)
        self._removed.add(key)
        return found

    def records(self, subject: str):  # type: ignore[no-untyped-def]
        return tuple(old for (owner, _), old in self._view().items() if owner == subject)

    def _after_commit(self, callback) -> bool:  # type: ignore[no-untyped-def]
        if not self._open:
            return False
        self._callbacks.append(callback)
        return True

    def commit(self) -> None:
        for key in self._removed:
            self._shared.records.pop(key, None)
        self._shared.records.update(self._added)
        self._open = False
        for callback in self._callbacks:
            callback()


def _together(action: str, count: int, *, settles: bool = True, limit: int = 1):
    """``count`` sign-ins, each in its own transaction, that commit one after another."""

    shared = _Committed()
    requests, outcomes, reported = [], [], []
    for index in range(count):
        store = _InTransaction(shared, settles=settles)
        book = ledger(store, max_sessions=limit, limit_action=action)
        fresh = record(f"s{index}", established_at=NOW + index, last_seen_at=NOW + index)
        try:
            book.register(fresh, NOW + index, on_settled=reported.extend)
            outcomes.append("ok")
        except SessionLimitExceeded:
            outcomes.append("refused")
        requests.append(store)
    for store in requests:
        store.commit()
    return shared, outcomes, [old.session_identifier for old in reported]


def test_without_after_commit_a_transactional_store_goes_over_the_limit() -> None:
    # What the protocol's documentation warns of, and why the hook exists.
    shared, outcomes, _ = _together("refuse", 8, settles=False)
    assert outcomes == ["ok"] * 8 and len(shared.records) == 8


@pytest.mark.parametrize(
    ("action", "kept", "ended"),
    [
        # They could not be refused, so the ones established last are ended.
        ("refuse", ["s0"], [f"s{index}" for index in range(1, 8)]),
        # As at a sign-in: the most recently seen stays.
        ("evict_oldest", ["s7"], [f"s{index}" for index in range(6, -1, -1)]),
    ],
)
def test_sign_ins_in_separate_transactions_are_settled_when_they_commit(
    action: str, kept: list[str], ended: list[str]
) -> None:
    shared, outcomes, reported = _together(action, 8)

    assert outcomes == ["ok"] * 8
    assert sorted(identifier for _, identifier in shared.records) == kept
    # Each ended session is reported once, for the audit trail.
    assert sorted(reported) == sorted(ended)


def test_under_refuse_the_next_sign_in_is_refused_and_the_limit_still_holds() -> None:
    shared, _, _ = _together("refuse", 8)
    book = ledger(_InTransaction(shared), max_sessions=1, limit_action="refuse")

    with pytest.raises(SessionLimitExceeded):
        book.register(record("later", established_at=NOW + 60, last_seen_at=NOW + 60), NOW + 60)
    assert len(shared.records) == 1


def test_settling_changes_nothing_within_the_limit_or_without_one() -> None:
    shared, outcomes, reported = _together("refuse", 2, limit=2)
    assert (outcomes, len(shared.records), reported) == (["ok", "ok"], 2, [])

    store = InMemorySessionRegistry()
    for index in range(3):
        store.add(record(f"s{index}"))
    assert ledger(store).settle("alice", NOW) == ()
    assert ledger(store, max_sessions=3).settle("alice", NOW) == ()
    ended = ledger(store, max_sessions=1, limit_action="refuse").settle("alice", NOW)
    assert [old.session_identifier for old in ended] == ["s1", "s2"]


def test_a_failure_while_settling_is_logged_and_does_not_reach_the_request(caplog) -> None:
    shared = _Committed()
    store = _InTransaction(shared)
    book = ledger(store, max_sessions=1)
    book.register(record("s0"), NOW, on_settled=lambda ended: 1 / 0)
    shared.records[("alice", "other")] = record("other", last_seen_at=NOW + 1)

    with caplog.at_level(logging.CRITICAL, logger="session_armor.registry"):
        store.commit()  # does not raise
    assert "could not be applied again" in caplog.text
    # The limit was applied; only the report failed.
    assert list(shared.records) == [("alice", "other")]


def test_a_store_that_cannot_arrange_the_settling_registers_nothing() -> None:
    store = InMemorySessionRegistry()

    def broken(callback):  # type: ignore[no-untyped-def]
        raise RuntimeError("no transaction manager")

    store.after_commit = broken  # type: ignore[attr-defined]
    with pytest.raises(RuntimeError):
        ledger(store, max_sessions=1).register(record("s0"), NOW)
    assert store.records("alice") == ()
