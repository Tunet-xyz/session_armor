"""Delete the records of sessions that have timed out."""

from __future__ import annotations

import time
from typing import Any

from django.core.management.base import BaseCommand, CommandError

from ....session import _seconds, _session_ledger
from ...store import DatabaseSessionRegistry


class Command(BaseCommand):
    help = (
        "Delete session records older than SESSION_ARMOR_ABSOLUTE_TIMEOUT or idle for "
        "longer than SESSION_ARMOR_IDLE_TIMEOUT. Such sessions can no longer be used; "
        "their records are otherwise removed only when the same user signs in again."
    )

    def handle(self, *args: Any, **options: Any) -> None:
        ledger = _session_ledger()
        registry = None if ledger is None else ledger.registry
        if not isinstance(registry, DatabaseSessionRegistry):
            raise CommandError("SESSION_ARMOR_REGISTRY is not a DatabaseSessionRegistry.")
        now = time.time()
        absolute = _seconds("SESSION_ARMOR_ABSOLUTE_TIMEOUT", 28_800)
        idle = _seconds("SESSION_ARMOR_IDLE_TIMEOUT", 1_800)
        touch = getattr(ledger, "_touch_interval", 60)
        deleted = registry.prune(
            established_before=now - absolute, last_seen_before=now - idle - touch
        )
        self.stdout.write(f"Deleted {deleted} session record(s).")
