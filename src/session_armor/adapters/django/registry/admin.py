"""Django admin for session records: look sessions up, and end them by deleting."""

from __future__ import annotations

from datetime import datetime, timezone

from django.contrib import admin

from .models import SessionEntry


@admin.register(SessionEntry)
class SessionEntryAdmin(admin.ModelAdmin):  # type: ignore[type-arg]
    """Read-only list of live sessions. Deleting a record ends that session:
    its next request is refused with ``session_ended``."""

    list_display = ("subject", "client_label", "established", "last_seen", "short_identifier")
    search_fields = ("subject",)
    ordering = ("-last_seen_at",)
    readonly_fields = (
        "subject",
        "session_identifier",
        "established_at",
        "last_seen_at",
        "ip_hash",
        "client_label",
    )

    def has_add_permission(self, request) -> bool:  # type: ignore[no-untyped-def]
        # A record made by hand could keep an ended session alive.
        return False

    def has_change_permission(self, request, obj=None) -> bool:  # type: ignore[no-untyped-def]
        return False

    @admin.display(description="established", ordering="established_at")
    def established(self, entry: SessionEntry) -> datetime:
        return datetime.fromtimestamp(entry.established_at, tz=timezone.utc)

    @admin.display(description="last seen", ordering="last_seen_at")
    def last_seen(self, entry: SessionEntry) -> datetime:
        return datetime.fromtimestamp(entry.last_seen_at, tz=timezone.utc)

    @admin.display(description="session")
    def short_identifier(self, entry: SessionEntry) -> str:
        return entry.session_identifier[:16]
