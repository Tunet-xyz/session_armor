"""The database registry when requests arrive together, on a database server.

``tests/test_registry_orders.py`` goes through every order of the calls to a
registry. This runs the same operations on connections of their own, to see
that a real database keeps to those orders, with a transaction for each
request and without. SQLite has one writer at a time and is skipped:
CONTRIBUTING.md says how to run this against PostgreSQL, MySQL or MariaDB.
"""

from __future__ import annotations

import copy
import random
import threading
import time
from collections.abc import Callable
from contextlib import nullcontext

import pytest
from django.conf import settings
from django.db import connections, transaction

from session_armor import (
    ClientContext,
    SessionArmorConfig,
    SessionGuard,
    SessionIdentity,
    SessionLimitExceeded,
)
from session_armor.adapters.django.registry.store import DatabaseSessionRegistry
from session_armor.identity_provider import ProviderSession, ProviderSessionEnded

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.skipif(
        settings.DATABASES["default"]["ENGINE"].endswith("sqlite3"),
        reason="needs a database server (CONTRIBUTING.md)",
    ),
]

ROUNDS = 60
OLD, NEW = "o" * 32, "n" * 32
DESK = ClientContext(remote_addr="10.0.0.9", user_agent="Desk/1.0")
CHOICE = random.Random(7)  # noqa: S311


class PausedRegistry(DatabaseSessionRegistry):
    """The registry with a short random pause around each call, to vary the order."""

    paused = False

    def _pause(self) -> None:
        if self.paused:
            time.sleep(CHOICE.random() * 0.004)

    def __getattribute__(self, name: str):
        value = super().__getattribute__(name)
        if name not in ("add", "get", "remove", "records", "provider_records"):
            return value

        def call(*arguments):
            self._pause()
            try:
                return value(*arguments)
            finally:
                self._pause()

        return call


def engine(registry, key: str = OLD, fallbacks=(), **options) -> SessionGuard:
    config = SessionArmorConfig(
        state_key=key, state_key_fallbacks=fallbacks, require_establish=True, **options
    )
    return SessionGuard(config, registry=registry)


def together(registry: PausedRegistry, atomic: bool, *operations: Callable[[], object]) -> list:
    """Run each operation as a request of its own. What each raised, or ``None``."""

    raised: list[Exception | None] = [None] * len(operations)
    start = threading.Barrier(len(operations))

    def request(index: int, operation: Callable[[], object]) -> None:
        try:
            start.wait()
            with transaction.atomic() if atomic else nullcontext():
                operation()
        except Exception as error:
            raised[index] = error
        finally:
            connections.close_all()

    registry.paused = True
    threads = [threading.Thread(target=request, args=pair) for pair in enumerate(operations)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    registry.paused = False
    return raised


def alive(guard: SessionGuard, state, *identities: SessionIdentity) -> bool:
    return any(guard.evaluate(copy.deepcopy(state), who, DESK).ok for who in identities)


@pytest.mark.parametrize("atomic", [False, True], ids=["autocommit", "in transactions"])
@pytest.mark.parametrize(
    "request_of_the_session", ["first after a key rotation", "impersonate", "end_impersonation"]
)
def test_no_session_outlives_the_end_of_all_sessions(
    request_of_the_session: str, atomic: bool
) -> None:
    registry = PausedRegistry()
    before = engine(registry)
    guard = engine(registry, NEW, [OLD])
    for number in range(ROUNDS):
        owner, target = SessionIdentity(f"owner-{number}"), SessionIdentity(f"target-{number}")
        session: dict[str, object] = {}
        before.establish(session, owner, DESK)
        if request_of_the_session == "end_impersonation":
            before.impersonate(session, owner, target, DESK, reason="ticket 4711")
        mine = copy.deepcopy(session)

        def operation(mine=mine, owner=owner, target=target) -> None:
            if request_of_the_session == "impersonate":
                guard.impersonate(mine, owner, target, DESK, reason="ticket 4711")
            elif request_of_the_session == "end_impersonation":
                guard.end_impersonation(mine, target, owner, DESK)
            else:
                guard.evaluate(mine, owner, DESK)

        def sign_out_everywhere(owner=owner) -> None:
            guard.end_all_sessions(owner.subject)

        _, failure = together(registry, atomic, operation, sign_out_everywhere)

        assert failure is None, failure
        for state in (session, mine):
            assert not alive(guard, state, owner, target), f"round {number}"
        assert registry.records(owner.subject) == ()


@pytest.mark.parametrize("atomic", [False, True], ids=["autocommit", "in transactions"])
def test_one_session_never_becomes_two_impersonations(atomic: bool) -> None:
    registry = PausedRegistry()
    guard = engine(registry)
    for number in range(ROUNDS):
        owner, target = SessionIdentity(f"owner-{number}"), SessionIdentity(f"target-{number}")
        session: dict[str, object] = {}
        guard.establish(session, owner, DESK)
        copies = [copy.deepcopy(session), copy.deepcopy(session)]

        together(
            registry,
            atomic,
            *(
                lambda state=state, owner=owner, target=target: guard.impersonate(
                    state, owner, target, DESK, reason="ticket 4711"
                )
                for state in copies
            ),
        )

        assert sum(alive(guard, state, target) for state in copies) == 1, f"round {number}"
        assert len(registry.records(owner.subject)) == 1


@pytest.mark.parametrize("atomic", [False, True], ids=["autocommit", "in transactions"])
@pytest.mark.parametrize("action", ["evict_oldest", "refuse"])
def test_simultaneous_sign_ins_stay_within_the_limit(action: str, atomic: bool) -> None:
    registry = PausedRegistry()
    guard = engine(registry, max_sessions=1, session_limit_action=action)
    for number in range(ROUNDS):
        user = SessionIdentity(f"user-{number}")
        sessions: list[dict[str, object]] = [{}, {}, {}]

        raised = together(
            registry,
            atomic,
            *(
                lambda state=state, user=user: guard.establish(state, user, DESK)
                for state in sessions
            ),
        )

        assert all(error is None or isinstance(error, SessionLimitExceeded) for error in raised)
        living = sum(alive(guard, state, user) for state in sessions if state)
        assert living <= 1, f"round {number}: {living} sessions"
        assert living == 1 or action == "refuse"
        assert len(registry.records(user.subject)) == living


@pytest.mark.parametrize("atomic", [False, True], ids=["autocommit", "in transactions"])
@pytest.mark.parametrize("named", ["session", "user there", "both", "user here"])
def test_no_sign_in_outlives_the_signal_of_an_identity_provider(named: str, atomic: bool) -> None:
    registry = PausedRegistry()
    guard = engine(registry)
    issuer = "https://idp.example.com"
    refused = 0
    for number in range(ROUNDS):
        user = SessionIdentity(f"user-{number}")
        sid, sub = f"sid-{number}", f"sub-{number}"
        order: dict = {
            "session": {"session_id": sid},
            "user there": {"subject": sub},
            "both": {"subject": sub, "session_id": sid},
            "user here": {"users": [user.subject]},
        }[named]
        now = time.time()
        # Where the signal names both, a sign-in that does not name its session.
        provider = ProviderSession(issuer, sub, now - 2, None if named == "both" else sid)
        session: dict[str, object] = {}
        # One of the two has a head start, each in turn.
        waits = [0.0, CHOICE.random() * 0.02]
        if number % 2:
            waits.reverse()

        def sign_in(session=session, user=user, provider=provider, wait=waits[0]) -> None:
            time.sleep(wait)
            guard.establish(session, user, DESK, provider=provider)

        def signal(order=order, now=now, wait=waits[1]) -> None:
            time.sleep(wait)
            guard.end_provider_sessions(issuer, issued_at=now, **order)

        ended, failure = together(registry, atomic, sign_in, signal)

        assert failure is None, failure
        assert ended is None or isinstance(ended, ProviderSessionEnded), ended
        refused += ended is not None
        assert not session or not alive(guard, session, user), f"round {number}"
        assert registry.records(user.subject) == ()
    # Each came first at times. In a transaction neither sees the other's record
    # before the commit, so the sign-in goes through and is ended after it.
    assert refused < ROUNDS and (atomic or refused > 0)
