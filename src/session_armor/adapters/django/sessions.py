"""List and end a user's sessions from a view, and record what they have proven.

Listing and ending sessions needs ``SESSION_ARMOR_REGISTRY``;
``record_authentication`` does not.

Every function takes the user from ``request.user``, never from the request's
data, so a user reaches only their own sessions::

    from session_armor.adapters.django import sessions

    def my_sessions(request):
        current = sessions.current_session_identifier(request)
        return render(request, "sessions.html", {
            "sessions": sessions.session_records(request),
            "current": current,
        })

    @require_POST
    def end_one(request, identifier):
        sessions.end_session(request, identifier)
        return redirect("my-sessions")

Pass your subclass as ``middleware`` if ``MIDDLEWARE`` lists one.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from django.http.response import HttpResponseBase

from ...assurance import SessionAssurance
from ...registry import SessionRecord
from .session import SessionSecurityMiddleware

__all__ = [
    "credential_changed",
    "current_session_identifier",
    "end_all_sessions",
    "end_other_sessions",
    "end_session",
    "record_authentication",
    "session_records",
]

_Middleware = type[SessionSecurityMiddleware]


def _instance(middleware: _Middleware) -> SessionSecurityMiddleware:
    if not (isinstance(middleware, type) and issubclass(middleware, SessionSecurityMiddleware)):
        raise TypeError("middleware must be SessionSecurityMiddleware or a subclass.")
    return middleware(lambda _request: HttpResponseBase())


def session_records(
    request: Any, *, middleware: _Middleware = SessionSecurityMiddleware
) -> tuple[SessionRecord, ...]:
    """The signed-in user's live sessions, most recently seen first."""

    return _instance(middleware).list_sessions(request.user)


def current_session_identifier(
    request: Any, *, middleware: _Middleware = SessionSecurityMiddleware
) -> str | None:
    """The identifier of this request's session, to mark it in a list."""

    return _instance(middleware).session_identifier(request)


def end_session(
    request: Any,
    session_identifier: str,
    *,
    middleware: _Middleware = SessionSecurityMiddleware,
) -> bool:
    """End one of the signed-in user's sessions. Returns whether it existed.

    An identifier of another user's session ends nothing and returns False.
    """

    return _instance(middleware).end_session(request.user, session_identifier)


def end_other_sessions(
    request: Any, *, middleware: _Middleware = SessionSecurityMiddleware
) -> int:
    """End every session of the signed-in user except this one. Returns how many."""

    return _instance(middleware).end_other_sessions(request)


def record_authentication(
    request: Any, methods: Iterable[str], *, middleware: _Middleware = SessionSecurityMiddleware
) -> SessionAssurance:
    """Record that the signed-in user has just proven ``methods`` in this session.

    Call it in the view that verified them, for example after checking a
    one-time code: ``sessions.record_authentication(request, ["otp"])``. Views
    behind ``require_trusted_session(authentication_methods=["otp"])`` and
    AccessGate's ``SessionAssurancePolicy(required_authentication_methods=...)``
    then pass, in this request and later ones. The session key is cycled.

    SessionArmor verifies nothing about the method itself. Raises
    ``PermissionError`` when this request's session is not verified.
    """

    return _instance(middleware).record_authentication(request, methods)


def credential_changed(
    request: Any,
    user: Any = None,
    *,
    credential: str = "password",
    keep_current: bool = True,
    middleware: _Middleware = SessionSecurityMiddleware,
) -> int:
    """End the user's other sessions because a credential changed. Returns how many.

    Call it in the view that changed a password or a second factor, after the
    change is saved::

        form.save()
        update_session_auth_hash(request, form.user)
        sessions.credential_changed(request, credential="password")

    ``user`` defaults to the signed-in user; pass the account that changed
    when it is another one. This request's session is kept, with a new key,
    when it is an established session of that user; otherwise every session
    of the user ends. The audit event is ``session.ended`` with the reason
    ``credential_changed`` and the ``credential`` you name.
    """

    return _instance(middleware).credential_changed(
        request, user, credential=credential, keep_current=keep_current
    )


def end_all_sessions(user: Any, *, middleware: _Middleware = SessionSecurityMiddleware) -> int:
    """End every session of ``user``: for an administrator, or after a password
    change. Follow it with ``establish()`` to keep the session that made the change."""

    return _instance(middleware).end_all_sessions(user)
