"""Delete the records of sessions that have timed out."""

from __future__ import annotations

import time
from typing import Any

from django.core.management.base import BaseCommand, CommandError

from ......exceptions import SessionConfigurationError
from ......registry import InMemorySessionRegistry
from ....session import _session_ledger


class Command(BaseCommand):
    help = (
        "Delete session records older than SESSION_ARMOR_ABSOLUTE_TIMEOUT or idle for "
        "longer than SESSION_ARMOR_IDLE_TIMEOUT. Such sessions can no longer be used; "
        "their records are otherwise removed only when the same user's sessions are "
        "next listed or counted."
    )

    def handle(self, *args: Any, **options: Any) -> None:
        ledger = _session_ledger()
        if ledger is None:
            raise CommandError("SESSION_ARMOR_REGISTRY is not set: there are no records.")
        if isinstance(ledger.registry, InMemorySessionRegistry):
            raise CommandError(
                "SESSION_ARMOR_REGISTRY is held in the memory of each server process, which "
                "this command cannot reach and which deletes its old records itself."
            )
        try:
            deleted = ledger.prune(time.time())
        except SessionConfigurationError as error:
            raise CommandError(str(error)) from error
        self.stdout.write(f"Deleted {deleted} session record(s).")
