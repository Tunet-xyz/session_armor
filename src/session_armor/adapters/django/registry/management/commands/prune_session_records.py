"""Delete the records of sessions that have timed out."""

from __future__ import annotations

import time
from typing import Any

from django.core.management.base import BaseCommand, CommandError

from ....session import _session_ledger
from ...store import DatabaseSessionRegistry


class Command(BaseCommand):
    help = (
        "Delete session records older than SESSION_ARMOR_ABSOLUTE_TIMEOUT or idle for "
        "longer than SESSION_ARMOR_IDLE_TIMEOUT. Such sessions can no longer be used; "
        "their records are otherwise removed only when the same user's sessions are "
        "next listed or counted."
    )

    def handle(self, *args: Any, **options: Any) -> None:
        ledger = _session_ledger()
        registry = None if ledger is None else ledger.registry
        if ledger is None or not isinstance(registry, DatabaseSessionRegistry):
            raise CommandError("SESSION_ARMOR_REGISTRY is not a DatabaseSessionRegistry.")
        established_before, last_seen_before = ledger.dead_before(time.time())
        deleted = registry.prune(
            established_before=established_before, last_seen_before=last_seen_before
        )
        self.stdout.write(f"Deleted {deleted} session record(s).")
