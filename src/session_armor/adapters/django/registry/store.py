"""A session registry stored in a Django database table."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from django.db import router, transaction
from django.db.models import Q

from ....registry import MAX_SESSIONS_PER_SUBJECT, ProviderKeys, SessionRecord
from .models import SessionEntry


def _record(entry: SessionEntry) -> SessionRecord:
    return SessionRecord(
        subject=entry.subject,
        session_identifier=entry.session_identifier,
        established_at=entry.established_at,
        # A row is only ever touched forwards; guard the invariant anyway.
        last_seen_at=max(entry.last_seen_at, entry.established_at),
        ip_hash=entry.ip_hash or None,
        client_label=entry.client_label,
        provider=(
            None
            if entry.provider_subject is None or entry.provider_issued_at is None
            else ProviderKeys(
                subject=entry.provider_subject,
                issued_at=entry.provider_issued_at,
                session=entry.provider_session,
            )
        ),
    )


class DatabaseSessionRegistry:
    """Keep session records in the ``session_armor_session`` table.

    ``using`` names the database alias; ``None`` asks the router where the
    records are written. They are read from there too, whatever the router
    says about reads: a replica that lags would show an ended session as
    live. Every method is one indexed query. The table should be writable only
    by the application: deleting a row ends a session, and adding one can keep
    an ended session alive.
    """

    def __init__(self, using: str | None = None) -> None:
        if using is not None and (not isinstance(using, str) or not using):
            raise TypeError("using must be a database alias or None.")
        self._using = using

    def _alias(self) -> str:
        return self._using or router.db_for_write(SessionEntry)

    def _entries(self):  # type: ignore[no-untyped-def]
        return SessionEntry._default_manager.using(self._alias())

    def add(self, record: SessionRecord) -> None:
        if not isinstance(record, SessionRecord):
            raise TypeError("record must be a SessionRecord.")
        provider = record.provider
        self._entries().update_or_create(
            subject=record.subject,
            session_identifier=record.session_identifier,
            defaults={
                "established_at": record.established_at,
                "last_seen_at": record.last_seen_at,
                "ip_hash": record.ip_hash or "",
                "client_label": record.client_label,
                "provider_subject": None if provider is None else provider.subject,
                "provider_session": None if provider is None else provider.session,
                "provider_issued_at": None if provider is None else provider.issued_at,
            },
        )

    def get(self, subject: str, session_identifier: str) -> SessionRecord | None:
        entry = (
            self._entries()
            .filter(subject=subject, session_identifier=session_identifier)
            .first()
        )
        return None if entry is None or entry.subject != subject else _record(entry)

    def touch(self, subject: str, session_identifier: str, seen_at: float) -> None:
        self._entries().filter(
            subject=subject, session_identifier=session_identifier, last_seen_at__lt=seen_at
        ).update(last_seen_at=seen_at)

    def remove(self, subject: str, session_identifier: str) -> bool:
        deleted, _ = (
            self._entries()
            .filter(subject=subject, session_identifier=session_identifier)
            .delete()
        )
        return int(deleted) > 0

    def records(self, subject: str) -> Sequence[SessionRecord]:
        # The most recently seen, at most this many at a time; the engine asks
        # again when it must reach every record. A database that compares text
        # without regard to case also returns other subjects' rows: drop them.
        entries = self._entries().filter(subject=subject).order_by("-last_seen_at")
        return tuple(
            _record(entry)
            for entry in entries[: MAX_SESSIONS_PER_SUBJECT * 2]
            if entry.subject == subject
        )

    def provider_records(self, key: str) -> Sequence[SessionRecord]:
        entries = self._entries().filter(Q(provider_subject=key) | Q(provider_session=key))
        return tuple(
            _record(entry)
            for entry in entries
            if key in (entry.provider_subject, entry.provider_session)
        )

    def after_commit(self, callback: Callable[[], None]) -> bool:
        """Call ``callback`` when the open transaction commits; ``False`` without one.

        Inside a transaction (``ATOMIC_REQUESTS``, or a view in
        ``transaction.atomic()``) other requests do not see this one's
        records, nor it theirs, until the commit. The session limit is
        applied again then. A transaction that is rolled back takes the
        record with it, and the callback is dropped.
        """

        using = self._alias()
        if not transaction.get_connection(using).in_atomic_block:
            return False
        transaction.on_commit(callback, using=using)
        return True

    def prune(self, *, established_before: float, last_seen_before: float) -> int:
        """Delete records of sessions that are over. Returns how many.

        A record goes when it was established before ``established_before``
        or last seen before ``last_seen_before``. The
        ``prune_session_records`` command works both out from the settings.
        """

        deleted, _ = (
            self._entries()
            .filter(
                Q(established_at__lt=established_before) | Q(last_seen_at__lt=last_seen_before)
            )
            .delete()
        )
        return int(deleted)
