"""Which registry record belongs to which session, for every adapter.

A session's record is stored under a name derived, with the state key that is
current at that moment, from the session's nonce and its owner. An impersonated
session has its record under its actor, and a second one, the link, under a
subject derived from the user it is of, so that ending that user's sessions
finds it.

A record keeps its name for as long as the session lives. After a key rotation
a session is looked for under the name each configured key gives. Nothing is
renamed, so a rotation writes nothing: two requests that arrive together both
find their session, and ending a user's sessions cannot miss one that is on its
way from one name to another.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from . import impersonation as _impersonation
from .registry import (
    ProviderKeys,
    ProviderSessionRegistry,
    SessionLedger,
    SessionRecord,
    reserved_subject,
)

IDENTIFIER_PURPOSE = "session-armor:identifier:v1"


def refuse_reserved(subject: str) -> str:
    """The subject, unless it is one SessionArmor keeps for its own records."""

    if reserved_subject(subject):
        raise ValueError("That subject is reserved for SessionArmor's own records.")
    return subject


def asking_actor(actor: object) -> str | None:
    """Who asked for sessions to end, as an audit event names them."""

    if actor is not None and (not isinstance(actor, str) or not actor):
        raise ValueError("actor must be the subject of who asked, or None.")
    return actor


class SessionBook:
    """The records of sessions and of impersonations in one registry.

    ``mac(purpose, values, key)`` derives a name with a state key, ``None``
    being the current one. ``fallbacks`` are the retired keys.
    """

    def __init__(
        self,
        ledger: SessionLedger,
        mac: Callable[[str, Sequence[str], bytes | None], str],
        fallbacks: Sequence[bytes],
    ) -> None:
        self.ledger = ledger
        self._mac = mac
        # The current key first: nearly every session is found at once.
        self._keys: tuple[bytes | None, ...] = (None, *fallbacks)

    # -- names --------------------------------------------------------------

    def name(self, nonce: str, owner: str, key: bytes | None = None) -> str:
        """What a record stored under ``key`` is called."""

        return self._mac(IDENTIFIER_PURPOSE, (nonce, owner), key)

    def link_subject(self, target: str, key: bytes | None = None) -> str:
        """The subject an impersonation of ``target`` keeps its link under."""

        return _impersonation.LINK_SUBJECT_PREFIX + self._mac(
            _impersonation.LINK_PURPOSE, (target,), key
        )

    def _link_name(self, record: str, key: bytes | None) -> str:
        """What the link of the session whose record is ``record`` is called."""

        return self._mac(_impersonation.LINK_IDENTIFIER_PURPOSE, (record,), key)

    def _link(self, nonce: str, actor: str, target: str, key: bytes | None) -> tuple[str, str]:
        # Both were stored at the same moment, so with the same key.
        return self.link_subject(target, key), self._link_name(self.name(nonce, actor, key), key)

    # -- one session --------------------------------------------------------

    def find(self, nonce: str, owner: str, now: float) -> str | None:
        """The name of the session's record, marked as seen, or ``None`` without one."""

        for key in self._keys:
            name = self.name(nonce, owner, key)
            if self.ledger.check(owner, name, now):
                return name
        return None

    def look(self, nonce: str, owner: str) -> SessionRecord | None:
        """The session's record, not marked as seen, or ``None`` without one."""

        for key in self._keys:
            record = self.ledger.look(owner, self.name(nonce, owner, key))
            if record is not None:
                return record
        return None

    def named(self, nonce: str, owner: str) -> str | None:
        """The name of the session's record, not marked as seen, or ``None``
        when several keys could have named it and no record tells which did."""

        if len(self._keys) == 1:
            return self.name(nonce, owner)
        for key in self._keys:
            name = self.name(nonce, owner, key)
            if self.ledger.registry.get(owner, name) is not None:
                return name
        return None

    def subjects(self, owner: str, target: str | None = None) -> set[str]:
        """Whom a session rests on: its records are under these subjects, and
        ``target`` is the user in whose place it is used, if it is."""

        if target is None:
            return {owner}
        return {owner, target, *(self.link_subject(target, key) for key in self._keys)}

    def known_as(self, nonce: str, owner: str) -> str:
        """The name of the session's record, not marked as seen. Without a
        record it is the one the current key gives."""

        return self.named(nonce, owner) or self.name(nonce, owner)

    def came_from(self, nonce: object, owner: str) -> ProviderKeys | None:
        """Which sign-in at an identity provider the session came from.

        ``nonce`` is whatever the session holds under that name: a session
        that was never established has none, and one of somebody else gives a
        name under which ``owner`` has no record.
        """

        if (
            not isinstance(nonce, str)
            or len(nonce) != 64
            or not isinstance(self.ledger.registry, ProviderSessionRegistry)
        ):
            return None
        for key in self._keys:
            record = self.ledger.registry.get(owner, self.name(nonce, owner, key))
            if record is not None:
                return record.provider
        return None

    def move(self, record: str, nonce: str, owner: str) -> bool:
        """Give the session's record the name of a new nonce. False when the
        session was ended in the meantime."""

        return self.ledger.migrate(owner, record, self.name(nonce, owner))

    def forget(self, nonce: str, owner: str, target: str | None = None) -> bool:
        """Remove a session's record and, for an impersonated session of
        ``target``, its link. Returns whether there was a record."""

        found = False
        for key in self._keys:
            # Every name is asked for, also after one was found.
            found = self.ledger.end(owner, self.name(nonce, owner, key)) or found
        if target is not None:
            self.unlink(nonce, owner, target)
        return found

    # -- impersonations -----------------------------------------------------

    def link(self, nonce: str, actor: str, target: str, now: float, expires_at: float) -> None:
        """Record that ``actor`` uses this session as ``target`` until ``expires_at``.

        The link's ``last_seen_at`` is that deadline. It is then neither
        refreshed by requests nor dropped before the impersonation is over,
        whatever the timeouts are changed to meanwhile.
        """

        subject, name = self._link(nonce, actor, target, None)
        self.ledger.attach(
            SessionRecord(
                subject=subject,
                session_identifier=name,
                established_at=now,
                last_seen_at=max(now, expires_at),
                client_label=_impersonation.LINK_LABEL,
            ),
            now,
        )

    def linked(self, nonce: str, actor: str, target: str) -> bool:
        """Whether the impersonation still stands for the user it is of."""

        return any(
            self.ledger.look(*self._link(nonce, actor, target, key)) is not None
            for key in self._keys
        )

    def unlink(self, nonce: str, actor: str, target: str) -> None:
        for key in self._keys:
            self.ledger.end(*self._link(nonce, actor, target, key))

    # -- every session of a user --------------------------------------------

    def end_all(
        self,
        subject: str,
        keep: str | None,
        *,
        impersonations: bool,
        now: float,
        report: Callable[[list[str], int], None],
        only: Callable[[SessionRecord], bool] | None = None,
    ) -> int:
        """End every session of the user except the one whose record is ``keep``.

        ``impersonations`` ends the impersonated sessions of the user too, but
        not one that is itself the session to keep. ``only`` narrows both to
        the records it returns true for. Returns how many sessions of the user
        ended. ``report`` receives their names and how many impersonations
        that were still running ended, unless there was neither; also when the
        registry fails part of the way, for what did end.
        """

        ended: list[str] = []
        running = 0
        try:
            count = self.ledger.end_all(subject, keep=keep, ended=ended, only=only)
            if impersonations:
                for key in self._keys:
                    links = self.link_subject(subject, key)
                    # An impersonation whose time is up is removed, not counted.
                    current = {
                        link.session_identifier
                        for link in self.ledger.records(links)
                        if now < link.last_seen_at
                    }
                    removed: list[str] = []
                    try:
                        self.ledger.end_all(
                            links,
                            keep=None if keep is None else self._link_name(keep, key),
                            ended=removed,
                            only=only,
                        )
                    finally:
                        running += len(current.intersection(removed))
            return count
        finally:
            if ended or running:
                report(ended, running)
