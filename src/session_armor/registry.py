"""A record of each live session, so one session can be listed, limited or ended.

Session state lives with the client's session and says nothing about a user's
*other* sessions. A :class:`SessionRegistry` keeps one small record per
established session, on the server. With it the engine can

* refuse a session whose record is gone, which is how one session is ended
  without signing the user out everywhere;
* list a user's sessions, for an "active sessions" page;
* limit how many sessions a user has at once.

A record holds no secret: the session identifier is a keyed digest that cannot
be turned back into a session, and the client address is stored only as a keyed
hash. The registry is nevertheless security state. Whoever can delete a record
ends a session, and whoever can add one can keep an ended session alive, so it
belongs where only the application can write.
"""

from __future__ import annotations

import logging
import math
import threading
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Protocol, runtime_checkable

from . import _connections
from ._primitives import sanitize_for_log
from .exceptions import SessionArmorError, SessionConfigurationError

logger = logging.getLogger(__name__)

#: The longest client label a record keeps.
MAX_CLIENT_LABEL = 200
#: The most sessions ``max_sessions`` may allow, and the most a registry is
#: asked to return for one subject.
MAX_SESSIONS_PER_SUBJECT = 1_000
_MAX_END_ALL_PASSES = 1_000
#: How often, in seconds, old records are deleted from this process's memory.
_PRUNE_INTERVAL = 60

#: What the subject of every record begins with that is not a session of a
#: user, such as the link of an impersonated session. No identity may use it.
RESERVED_SUBJECT_PREFIX = "session-armor:"

LIMIT_EVICT_OLDEST = "evict_oldest"
LIMIT_REFUSE = "refuse"
_LIMIT_ACTIONS = frozenset({LIMIT_EVICT_OLDEST, LIMIT_REFUSE})


class SessionLimitExceeded(SessionArmorError):
    """The subject already has ``max_sessions`` sessions and the limit refuses more."""


def reserved_subject(subject: object) -> bool:
    """Whether a subject is one SessionArmor keeps for itself, not a person's."""

    return isinstance(subject, str) and subject.startswith(RESERVED_SUBJECT_PREFIX)


def _text(value: object, name: str, limit: int) -> str:
    if not isinstance(value, str) or not value or len(value) > limit:
        raise ValueError(f"{name} must be a non-empty string of at most {limit} characters.")
    return value


def _time(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TypeError(f"{name} must be a number.")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"{name} must be a finite non-negative timestamp.")
    return result


@dataclass(frozen=True, slots=True)
class ProviderKeys:
    """Which sign-in at an identity provider a session came from, as digests.

    ``subject`` is a digest of the issuer and the user's identifier there,
    ``session`` one of the issuer and the provider's own session, when the
    provider named it. ``issued_at`` is when the provider issued the ID token.
    A registry stores the three as they are and finds records by the first two.
    """

    subject: str
    issued_at: float
    session: str | None = None

    def __post_init__(self) -> None:
        _text(self.subject, "subject", 128)
        object.__setattr__(self, "issued_at", _time(self.issued_at, "issued_at"))
        if self.session is not None:
            _text(self.session, "session", 128)


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """One live session, as the registry stores it.

    ``session_identifier`` is the value SessionArmor's evidence reports for the
    session. ``last_seen_at`` is approximate: it is refreshed at most once per
    ``registry_touch_interval``. ``ip_hash`` is the keyed pseudonym audit
    events use, never the address. ``client_label`` is a short description for
    the user ("which device is this?"), by default the sanitised User-Agent.
    ``provider`` says which sign-in at an identity provider the session came
    from, when ``establish()`` was told.
    """

    subject: str
    session_identifier: str
    established_at: float
    last_seen_at: float
    ip_hash: str | None = None
    client_label: str = ""
    provider: ProviderKeys | None = None

    def __post_init__(self) -> None:
        _text(self.subject, "subject", 512)
        _text(self.session_identifier, "session_identifier", 512)
        object.__setattr__(self, "established_at", _time(self.established_at, "established_at"))
        object.__setattr__(self, "last_seen_at", _time(self.last_seen_at, "last_seen_at"))
        if self.last_seen_at < self.established_at:
            raise ValueError("last_seen_at must not be earlier than established_at.")
        if self.ip_hash is not None:
            _text(self.ip_hash, "ip_hash", 128)
        if self.provider is not None and not isinstance(self.provider, ProviderKeys):
            raise TypeError("provider must be ProviderKeys or None.")
        if not isinstance(self.client_label, str):
            raise TypeError("client_label must be a string.")
        object.__setattr__(
            self, "client_label", sanitize_for_log(self.client_label, max_length=MAX_CLIENT_LABEL)
        )


@runtime_checkable
class SessionRegistry(Protocol):
    """Where session records are kept. Implement it over your own store.

    Every method is called on the request path, so each should be one indexed
    read or write. A method that raises fails the request closed.

    Each call must see what others have stored and removed before it, not a
    copy that is behind: neither a replica, nor the snapshot of a transaction
    that began earlier. Ending all of a subject's sessions relies on it.

    The session limit counts what ``records()`` returns. A store that writes
    inside a transaction other requests cannot see into (a database with
    ``ATOMIC_REQUESTS``) shows each of several simultaneous sign-ins only its
    own record. Such a registry also provides
    ``after_commit(callback) -> bool``: with a transaction open it arranges
    for ``callback()`` to be called once that transaction has committed and
    returns ``True``; otherwise it returns ``False`` and does not call it.
    The limit is then applied again when every record can be seen, and the
    audit events of the sessions that were ended in the transaction are
    written: not if it is rolled back, which brings the sessions back.
    Without the method, such a store can hold more sessions than the limit,
    and an event can tell of an end that was taken back.

    A record may be dropped once its session can no longer be used, and not
    earlier: some records stand for a session, or a sign-in, that was ended,
    and are dated ahead. A store that deletes on demand also provides
    ``prune(*, established_before, last_seen_before) -> int``, which deletes
    the records established before the one time or last seen before the other
    (see :meth:`~session_armor.SessionGuard.prune_sessions`). A store whose
    records expire takes the moment from
    :meth:`~session_armor.SessionArmorConfig.record_expires_at`, or with
    Django from ``session_armor.adapters.django.sessions.record_expires_at()``.
    """

    def add(self, record: SessionRecord) -> None:
        """Store a new record, replacing one with the same subject and identifier."""

    def get(self, subject: str, session_identifier: str) -> SessionRecord | None:
        """Return the record, or ``None`` when the session was ended or never registered."""

    def touch(self, subject: str, session_identifier: str, seen_at: float) -> None:
        """Set ``last_seen_at`` of an existing record. Never create one."""

    def remove(self, subject: str, session_identifier: str) -> bool:
        """Delete the record. Return whether there was one."""

    def records(self, subject: str) -> Sequence[SessionRecord]:
        """Return every record of ``subject``, in any order."""


@runtime_checkable
class ProviderSessionRegistry(SessionRegistry, Protocol):
    """A registry that also finds sessions by the identity provider they came from.

    Needed to act when an identity provider ends a session
    (``session_armor.identity_provider``). Store ``SessionRecord.provider``
    with the record, and index the two digests.
    """

    def provider_records(self, key: str) -> Sequence[SessionRecord]:
        """Return the records whose ``provider.subject`` or ``provider.session``
        is ``key``, of any subject and in any order."""


class InMemorySessionRegistry:
    """A registry held in this process: for tests and single-process applications.

    Records are lost on restart, which ends every session, and are not shared
    between worker processes. Use a database- or cache-backed registry in
    production. The engine calls :meth:`prune` itself while sessions begin, at
    most once a minute, so that the memory does not fill with old records.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, dict[str, SessionRecord]] = {}
        self._pruned_at = float("-inf")

    def add(self, record: SessionRecord) -> None:
        if not isinstance(record, SessionRecord):
            raise TypeError("record must be a SessionRecord.")
        with self._lock:
            self._records.setdefault(record.subject, {})[record.session_identifier] = record

    def get(self, subject: str, session_identifier: str) -> SessionRecord | None:
        with self._lock:
            return self._records.get(subject, {}).get(session_identifier)

    def touch(self, subject: str, session_identifier: str, seen_at: float) -> None:
        with self._lock:
            records = self._records.get(subject, {})
            record = records.get(session_identifier)
            if record is not None and seen_at > record.last_seen_at:
                records[session_identifier] = replace(record, last_seen_at=seen_at)

    def remove(self, subject: str, session_identifier: str) -> bool:
        with self._lock:
            records = self._records.get(subject)
            if records is None or session_identifier not in records:
                return False
            del records[session_identifier]
            if not records:
                del self._records[subject]
            return True

    def records(self, subject: str) -> Sequence[SessionRecord]:
        with self._lock:
            return tuple(self._records.get(subject, {}).values())

    def provider_records(self, key: str) -> Sequence[SessionRecord]:
        with self._lock:
            return tuple(
                record
                for records in self._records.values()
                for record in records.values()
                if record.provider is not None
                and key in (record.provider.subject, record.provider.session)
            )

    def prune(self, *, established_before: float, last_seen_before: float) -> int:
        """Delete the records established before the one time or last seen
        before the other. Return how many there were."""

        with self._lock:
            dead = [
                (record.subject, record.session_identifier)
                for records in self._records.values()
                for record in records.values()
                if record.established_at < established_before
                or record.last_seen_at < last_seen_before
            ]
            for subject, identifier in dead:
                del self._records[subject][identifier]
                if not self._records[subject]:
                    del self._records[subject]
            return len(dead)

    def _prune_is_due(self, now: float) -> bool:
        """Whether to call :meth:`prune` now. Says so once, then not for a while."""

        with self._lock:
            if 0 <= now - self._pruned_at < _PRUNE_INTERVAL:
                return False
            self._pruned_at = now
            return True


def record_expires_at(
    record: SessionRecord,
    *,
    absolute_timeout: int,
    idle_timeout: int,
    touch_interval: int,
    clock_skew: int,
) -> float:
    """The moment after which the record is of a session that can no longer be used.

    ``last_seen_at`` trails real activity by up to ``touch_interval``, so only
    a record idle for longer than both together is certainly dead.
    """

    return (
        min(
            record.established_at + absolute_timeout,
            record.last_seen_at + idle_timeout + touch_interval,
        )
        + clock_skew
    )


def validate_limit(max_sessions: object, action: object, touch_interval: object) -> None:
    """Check the session-limit options. Raises :class:`SessionConfigurationError`."""

    if max_sessions is not None and (
        isinstance(max_sessions, bool)
        or not isinstance(max_sessions, int)
        or not 1 <= max_sessions <= MAX_SESSIONS_PER_SUBJECT
    ):
        raise SessionConfigurationError(
            f"max_sessions must be None or an integer from 1 to {MAX_SESSIONS_PER_SUBJECT}."
        )
    if action not in _LIMIT_ACTIONS:
        raise SessionConfigurationError(
            'session_limit_action must be "evict_oldest" or "refuse".'
        )
    if (
        isinstance(touch_interval, bool)
        or not isinstance(touch_interval, int)
        or not 0 <= touch_interval <= 86_400
    ):
        raise SessionConfigurationError(
            "registry_touch_interval must be an integer from 0 to 86400 seconds."
        )


class SessionLedger:
    """The rules the engine applies to a registry. Shared by every adapter.

    ``absolute_timeout`` and ``idle_timeout`` are the session's own limits: a
    record past either describes a session that can no longer be used, so it
    is not counted, not listed, and removed when it is met. ``clock_skew`` is
    how far another server's clock may differ: a record is only dead once it is
    past a limit by more than that.

    A subject never keeps more than ``MAX_SESSIONS_PER_SUBJECT`` records, limit
    or not: beyond that the least recently seen sessions are ended, so that
    repeated sign-ins cannot grow the store without bound.
    """

    def __init__(
        self,
        registry: SessionRegistry,
        *,
        absolute_timeout: int,
        idle_timeout: int,
        max_sessions: int | None = None,
        limit_action: str = LIMIT_EVICT_OLDEST,
        touch_interval: int = 60,
        clock_skew: int = 0,
    ) -> None:
        if isinstance(registry, type) or not isinstance(registry, SessionRegistry):
            raise SessionConfigurationError(
                "The session registry must provide add, get, touch, remove and records."
            )
        validate_limit(max_sessions, limit_action, touch_interval)
        self.registry = registry
        self.absolute_timeout = absolute_timeout
        self._idle_timeout = idle_timeout
        self._max_sessions = max_sessions
        self._limit_action = limit_action
        self._touch_interval = touch_interval
        if isinstance(clock_skew, bool) or not isinstance(clock_skew, int) or clock_skew < 0:
            raise SessionConfigurationError("clock_skew must be a non-negative integer.")
        self.clock_skew = clock_skew

    def _expired(self, record: SessionRecord, now: float) -> bool:
        # last_seen_at trails real activity by up to touch_interval, so only a
        # record idle for longer than both together is certainly dead.
        established_before, last_seen_before = self.dead_before(now)
        return record.established_at < established_before or (
            record.last_seen_at < last_seen_before
        )

    def expires_at(self, record: SessionRecord) -> float:
        """The moment after which the record can be dropped."""

        return record_expires_at(
            record,
            absolute_timeout=self.absolute_timeout,
            idle_timeout=self._idle_timeout,
            touch_interval=self._touch_interval,
            clock_skew=self.clock_skew,
        )

    def dead_before(self, now: float) -> tuple[float, float]:
        """``(established_before, last_seen_before)``: a record older than
        either describes a session that can no longer be used."""

        return (
            now - self.absolute_timeout - self.clock_skew,
            now - self._idle_timeout - self._touch_interval - self.clock_skew,
        )

    def prune(self, now: float) -> int:
        """Delete every record of a session that can no longer be used.

        Returns how many there were. Raises
        :class:`~session_armor.SessionConfigurationError` when the registry
        has no ``prune()``.
        """

        prune = getattr(self.registry, "prune", None)
        if not callable(prune):
            raise SessionConfigurationError(
                "This session registry cannot delete old records: it has no prune()."
            )
        established_before, last_seen_before = self.dead_before(now)
        return int(prune(established_before=established_before, last_seen_before=last_seen_before))

    def add(self, record: SessionRecord, now: float) -> None:
        """Store a record. In this process's memory, make room for it as well:
        no scheduled job can."""

        self.registry.add(record)
        if isinstance(self.registry, InMemorySessionRegistry) and self.registry._prune_is_due(now):
            self.prune(now)

    def records(self, subject: str) -> list[SessionRecord]:
        """What the registry holds for the subject, records of dead sessions included."""

        records = list(self.registry.records(subject))
        if not all(
            isinstance(record, SessionRecord) and record.subject == subject for record in records
        ):
            raise TypeError("The session registry returned invalid records.")
        return records

    def live(self, subject: str, now: float) -> tuple[SessionRecord, ...]:
        """The subject's usable sessions, most recently seen first. Removes dead records."""

        live = []
        for record in self.records(subject):
            if self._expired(record, now):
                self.registry.remove(subject, record.session_identifier)
            else:
                live.append(record)
        # The identifier settles a tie, so that two servers that look at the
        # same records agree on which is the stalest.
        live.sort(
            key=lambda record: (
                record.last_seen_at,
                record.established_at,
                record.session_identifier,
            ),
            reverse=True,
        )
        return tuple(live)

    def register(
        self,
        record: SessionRecord,
        now: float,
        *,
        on_settled: Callable[[tuple[SessionRecord, ...]], None] | None = None,
    ) -> tuple[SessionRecord, ...]:
        """Record a newly established session and apply the limit.

        Returns the sessions that were ended to make room. Raises
        :class:`SessionLimitExceeded`, having stored nothing, when the limit
        refuses the session.

        Two sign-ins at the same moment can each see room. So the limit is
        applied again once the record is stored, when each can see the
        other's: with ``evict_oldest`` the stalest beyond the limit are ended,
        which can be one of the two, and with ``refuse`` this session is
        refused, which can refuse both. That holds for a registry whose
        writes are visible to the next read from another server.

        A registry that writes inside a transaction still open shows a
        sign-in only its own record. One that provides ``after_commit`` (see
        :class:`SessionRegistry`) has the limit applied once more when the
        transaction has committed, by :meth:`settle`; ``on_settled`` is then
        called with the sessions that ended, if any, so they can be audited.
        """

        others = [
            other
            for other in self.live(record.subject, now)
            if other.session_identifier != record.session_identifier
        ]
        evicted: list[SessionRecord] = []
        if self._max_sessions is not None and len(others) >= self._max_sessions:
            if self._limit_action == LIMIT_REFUSE:
                raise SessionLimitExceeded("The subject has too many sessions.")
            # ``others`` is most recently seen first: end the stalest.
            evicted = others[self._max_sessions - 1 :]
        elif len(others) >= MAX_SESSIONS_PER_SUBJECT:
            evicted = others[MAX_SESSIONS_PER_SUBJECT - 1 :]
        # Make room first: if a record cannot be removed, nothing is added and
        # no record is left without a session. One that another sign-in
        # already removed is that sign-in's to report.
        ended = self._end_records(evicted)
        self.add(record, now)
        if self._max_sessions is not None:
            after = self.live(record.subject, now)
            if len(after) > self._max_sessions:
                # Stored by another sign-in between the reading and the writing.
                if self._limit_action == LIMIT_REFUSE:
                    self.registry.remove(record.subject, record.session_identifier)
                    raise SessionLimitExceeded("The subject has too many sessions.")
                ended.extend(self._end_records(after[self._max_sessions :]))
            try:
                self._settle_after_commit(record.subject, now, on_settled)
            except BaseException:
                self.registry.remove(record.subject, record.session_identifier)
                raise
        return tuple(ended)

    def _settle_after_commit(
        self,
        subject: str,
        now: float,
        report: Callable[[tuple[SessionRecord, ...]], None] | None,
    ) -> None:
        after_commit = getattr(self.registry, "after_commit", None)
        if not callable(after_commit):
            return

        def settle() -> None:
            # The transaction has committed and the response may be on its
            # way: nothing raised here can refuse the sign-in any more.
            try:
                ended = self.settle(subject, now)
                if ended and report is not None:
                    report(ended)
            except Exception:
                logger.critical(
                    "SessionArmor: the session limit could not be applied again after a "
                    "sign-in's transaction committed; the subject may be over the limit",
                    exc_info=True,
                )

        after_commit(settle)

    def when_final(self, act: Callable[[], object]) -> None:
        """Call ``act`` once what the registry was told cannot be taken back.

        That is now, unless a transaction is still open that the registry
        writes in (see ``after_commit`` of :class:`SessionRegistry`). Then it
        is when that has committed, and never when it is rolled back.
        """

        after_commit = getattr(self.registry, "after_commit", None)
        waits = False
        if callable(after_commit):
            try:
                waits = bool(after_commit(act))
            except Exception:
                logger.warning(
                    "SessionArmor could not wait for a transaction to commit", exc_info=True
                )
        if not waits:
            act()

    def settle(self, subject: str, now: float) -> tuple[SessionRecord, ...]:
        """Apply the limit to the subject's sessions as they are stored now.

        Returns the sessions that were ended. For the moment after a
        transaction committed, when sign-ins that could not see each other's
        records can. With ``evict_oldest`` the stalest beyond the limit are
        ended, as at a sign-in. With ``refuse`` the sign-ins can no longer be
        refused, so the ones established last are ended: their next request
        is refused with ``session_ended``. Every caller picks the same
        sessions, so two that run together end no more than the excess.
        """

        if self._max_sessions is None:
            return ()
        live = self.live(subject, now)
        if len(live) <= self._max_sessions:
            return ()
        if self._limit_action == LIMIT_REFUSE:
            earliest = sorted(live, key=lambda old: (old.established_at, old.session_identifier))
            excess = earliest[self._max_sessions :]
        else:
            excess = list(live[self._max_sessions :])
        return tuple(self._end_records(excess))

    def attach(self, record: SessionRecord, now: float) -> None:
        """Store a record that the session limit does not count.

        For the link an impersonated session keeps under the user it is of.
        Dead records of the subject are removed, and the stalest beyond
        ``MAX_SESSIONS_PER_SUBJECT``, so the store stays bounded.
        """

        others = [
            other
            for other in self.live(record.subject, now)
            if other.session_identifier != record.session_identifier
        ]
        self._end_records(others[MAX_SESSIONS_PER_SUBJECT - 1 :])
        self.add(record, now)

    def migrate(self, subject: str, old_identifier: str, new_identifier: str) -> bool:
        """Move a record to a new identifier, for a session that gets a new nonce.

        Returns whether a record was moved. The new record is stored first and
        counts only if the old one was still there to remove. Whoever ends the
        subject's sessions at the same moment then either removes the old one
        first, and nothing is moved, or finds the new one (see
        :meth:`end_all`).

        Open connections of the old name are not looked at now, but when their
        next look is due. The client has its new cookie only once the request
        is answered, and would come back at once with the old one.
        """

        record = self.look(subject, old_identifier)
        if record is None:
            return False
        self.registry.add(replace(record, session_identifier=new_identifier))
        moved = False
        try:
            moved = self.registry.remove(subject, old_identifier)
        finally:
            if not moved:
                self.registry.remove(subject, new_identifier)
        return moved

    def look(self, subject: str, session_identifier: str) -> SessionRecord | None:
        """The session's record as it is, or ``None`` without one. Changes nothing."""

        record = self.registry.get(subject, session_identifier)
        if record is not None and (
            not isinstance(record, SessionRecord)
            or record.subject != subject
            or record.session_identifier != session_identifier
        ):
            raise TypeError("The session registry returned an invalid record.")
        return record

    def check(self, subject: str, session_identifier: str, now: float | None) -> bool:
        """Whether the session is still registered. Refreshes ``last_seen_at``
        when it is stale, unless ``now`` is ``None``: then it is not being used."""

        record = self.look(subject, session_identifier)
        if record is None:
            return False
        if (
            now is not None
            and now - record.last_seen_at >= self._touch_interval
            and now > record.last_seen_at
        ):
            self.registry.touch(subject, session_identifier, now)
        return True

    def end(self, subject: str, session_identifier: str) -> bool:
        """End one session. Its next request is refused with ``session_ended``."""

        if not isinstance(subject, str) or not isinstance(session_identifier, str):
            raise TypeError("The subject and the session identifier must be strings.")
        ended = bool(self.registry.remove(subject, session_identifier))
        if ended:
            self._recheck_connections({subject})
        return ended

    def _end_records(self, records: Iterable[SessionRecord]) -> list[SessionRecord]:
        """Remove these records. Returns those that were still there."""

        ended: list[SessionRecord] = []
        try:
            for old in records:
                if self.registry.remove(old.subject, old.session_identifier):
                    ended.append(old)
        finally:
            self._recheck_connections({old.subject for old in ended})
        return ended

    def _recheck_connections(self, subjects: Collection[str]) -> None:
        """Have the connections that rest on the sessions of ``subjects``
        looked at, once it is certain that sessions have ended."""

        if subjects:
            self.when_final(lambda: _connections.recheck(subjects))

    def end_all(
        self,
        subject: str,
        *,
        keep: str | None = None,
        ended: list[str] | None = None,
        only: Callable[[SessionRecord], bool] | None = None,
    ) -> int:
        """End every session of the subject except ``keep``. Returns how many ended.

        ``only`` narrows that to the records it returns true for.

        A registry may return a subject's records a part at a time, and a
        session that is given a new identifier at this moment has its new
        record before its old one goes. So this asks again until none but
        ``keep`` is left. ``ended`` receives each identifier as it is removed,
        for a caller that must account for the sessions already ended if the
        registry fails part of the way.
        """

        def found() -> list[SessionRecord]:
            return [
                record
                for record in self.records(subject)
                if record.session_identifier != keep and (only is None or only(record))
            ]

        def removed(record: SessionRecord) -> None:
            if ended is not None:
                ended.append(record.session_identifier)

        return self.end_found(found, removed)

    def end_found(
        self,
        find: Callable[[], Sequence[SessionRecord]],
        removed: Callable[[SessionRecord], None],
    ) -> int:
        """End the sessions ``find()`` returns, asking again until it returns none.

        ``removed`` is called with each record as it goes. Returns how many
        went. See :meth:`end_all` for why once is not enough.
        """

        count = 0
        subjects: set[str] = set()
        stuck: list[tuple[str, str]] | None = None
        try:
            for _ in range(_MAX_END_ALL_PASSES):
                found = find()
                if not found:
                    break
                before = count
                for record in found:
                    if self.registry.remove(record.subject, record.session_identifier):
                        count += 1
                        subjects.add(record.subject)
                        removed(record)
                if count > before:
                    stuck = None
                    continue
                names = [(record.subject, record.session_identifier) for record in found]
                if names == stuck:
                    logger.warning(
                        "SessionArmor: the session registry goes on showing records it no longer "
                        "has. It reads a copy that is behind (a replica, or REPEATABLE READ "
                        "inside a transaction), so a session of this subject may have been missed."
                    )
                    break
                stuck = names
        finally:
            self._recheck_connections(subjects)
        return count
