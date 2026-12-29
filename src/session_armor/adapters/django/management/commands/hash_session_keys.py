"""Finish the change to a session engine that does not store session keys."""

from __future__ import annotations

from importlib import import_module
from typing import Any

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from ...backends._rows import HashedRows


class Command(BaseCommand):
    help = (
        "Give the sessions that Django's own engine stored under their key the name "
        "that SessionArmor's engine stores them under, so that the session table has "
        "no key left. The sessions go on. Run it when every server uses the new "
        "SESSION_ENGINE, and then remove SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS."
    )

    def handle(self, *args: Any, **options: Any) -> None:
        store = import_module(settings.SESSION_ENGINE).SessionStore
        if not issubclass(store, HashedRows):
            raise CommandError(
                f"SESSION_ENGINE is {settings.SESSION_ENGINE}, which does not keep sessions in "
                "a table under a hash of their key. Use session_armor.adapters.django.backends"
                ".db or .cached_db first."
            )
        self.stdout.write(f"Hashed the keys of {store.hash_plain_keys()} session(s).")
