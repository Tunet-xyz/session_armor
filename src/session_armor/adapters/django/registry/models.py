"""The table behind :class:`~.store.DatabaseSessionRegistry`."""

from __future__ import annotations

from django.db import models


class SessionEntry(models.Model):
    """One live session. Deleting a row ends that session.

    A row holds no secret: ``session_identifier`` is a keyed digest that
    cannot be turned back into a session cookie, and ``ip_hash`` is a keyed
    pseudonym of the client address. ``subject`` and ``client_label`` are
    personal data; :func:`~.store.DatabaseSessionRegistry.prune` and the
    ``prune_session_records`` command remove rows of sessions that are over.
    """

    subject = models.CharField(max_length=512, db_index=True)
    session_identifier = models.CharField(max_length=128, unique=True)
    established_at = models.FloatField()
    last_seen_at = models.FloatField(db_index=True)
    ip_hash = models.CharField(max_length=128, blank=True, default="")
    client_label = models.CharField(max_length=200, blank=True, default="")

    class Meta:
        app_label = "session_armor_registry"
        db_table = "session_armor_session"
        verbose_name = "session record"
        verbose_name_plural = "session records"

    def __str__(self) -> str:
        return f"{self.subject} ({self.session_identifier[:16]})"
