"""Django admin for session records: look sessions up, and end them by deleting."""

from __future__ import annotations

from datetime import datetime, timezone

from django.contrib import admin

from .... import _connections
from ...._provider_records import MARK_SUBJECT_PREFIX, SIGNAL_SUBJECT_PREFIX
from ....registry import reserved_subject
from ..session import SessionSecurityMiddleware
from .models import SessionEntry


def _audit(request: object, subject: str, session_identifier: str) -> None:
    # The same session.ended event the middleware writes when a user ends one.
    writer = SessionSecurityMiddleware(lambda _request: None)  # type: ignore[arg-type,return-value]
    # The link of an impersonated session: its subject is derived from the
    # user's and names nobody, so the event names nobody either.
    link = reserved_subject(subject)
    # The admin deletes in a transaction, which can still be rolled back.
    writer._when_final(lambda: _connections.recheck((subject,)))
    writer._when_final(
        lambda: writer._audit_ended(
            "" if link else subject,
            (session_identifier,),
            "ended_on_request",
            count=0 if link else 1,
            impersonations=1 if link else 0,
            request=request,
        )
    )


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
    # Digests, of no use to a person.
    exclude = ("provider_subject", "provider_session", "provider_issued_at")

    def get_queryset(self, request):  # type: ignore[no-untyped-def]
        # What the signals of identity providers leave behind is no session,
        # and deleting it would let a sign-in through that a provider ended.
        return (
            super()
            .get_queryset(request)
            .exclude(subject__startswith=MARK_SUBJECT_PREFIX)
            .exclude(subject__startswith=SIGNAL_SUBJECT_PREFIX)
        )

    def has_add_permission(self, request) -> bool:  # type: ignore[no-untyped-def]
        # A record made by hand could keep an ended session alive.
        return False

    def has_change_permission(self, request, obj=None) -> bool:  # type: ignore[no-untyped-def]
        return False

    def delete_model(self, request, obj) -> None:  # type: ignore[no-untyped-def]
        subject, identifier = obj.subject, obj.session_identifier
        super().delete_model(request, obj)
        _audit(request, subject, identifier)

    def delete_queryset(self, request, queryset) -> None:  # type: ignore[no-untyped-def]
        ended = list(queryset.values_list("subject", "session_identifier"))
        super().delete_queryset(request, queryset)
        for subject, identifier in ended:
            _audit(request, subject, identifier)

    @admin.display(description="established", ordering="established_at")
    def established(self, entry: SessionEntry) -> datetime:
        return datetime.fromtimestamp(entry.established_at, tz=timezone.utc)

    @admin.display(description="last seen", ordering="last_seen_at")
    def last_seen(self, entry: SessionEntry) -> datetime | None:
        if reserved_subject(entry.subject):
            # The link of an impersonated session keeps the time it ends here.
            return None
        return datetime.fromtimestamp(entry.last_seen_at, tz=timezone.utc)

    @admin.display(description="session")
    def short_identifier(self, entry: SessionEntry) -> str:
        return entry.session_identifier[:16]
