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

The module is also what a receiver of ``session_armor.identity_provider``
takes as ``sessions``; with a subclass, pass :func:`using` of it.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Sequence
from contextlib import AbstractContextManager
from typing import Any

from django.http.response import HttpResponseBase

from ..._activity import TimeLeft, left_until
from ...assurance import SessionAssurance
from ...exceptions import SessionConfigurationError
from ...identity_provider import ProviderSession, ProviderSessions
from ...registry import SessionRecord
from .session import SessionSecurityMiddleware, _read_limits, _session_ledger

__all__ = [
    "credential_changed",
    "current_session_identifier",
    "end_all_sessions",
    "end_impersonation",
    "end_other_sessions",
    "end_provider_sessions",
    "end_session",
    "establish",
    "impersonate",
    "impersonator",
    "provider_signal_seen",
    "recheck_connections",
    "record_authentication",
    "record_expires_at",
    "require_provider_registry",
    "session_records",
    "time_left",
    "using",
]

_Middleware = type[SessionSecurityMiddleware]


def _instance(middleware: _Middleware) -> SessionSecurityMiddleware:
    if not (isinstance(middleware, type) and issubclass(middleware, SessionSecurityMiddleware)):
        raise TypeError("middleware must be SessionSecurityMiddleware or a subclass.")
    return middleware(lambda _request: HttpResponseBase())


def establish(
    request: Any,
    user: Any = None,
    *,
    authentication_methods: Iterable[str] | None = None,
    provider: ProviderSession | None = None,
    middleware: _Middleware = SessionSecurityMiddleware,
) -> None:
    """Bind the session of the user who just signed in. Call it after ``login()``.

    ``establish_on_login`` does it for every Django login. Call this one when
    the view knows more than the signal does, such as which sign-in at an
    identity provider the user came from::

        login(request, user)
        sessions.establish(request, provider=ProviderSession.from_id_token(claims))

    ``user`` defaults to the signed-in user. Raises
    :class:`~session_armor.identity_provider.ProviderSessionEnded` when the
    provider has ended that sign-in already. See
    :meth:`SessionSecurityMiddleware.establish`.
    """

    _instance(middleware).establish(
        request, user, authentication_methods=authentication_methods, provider=provider
    )


def session_records(
    request: Any, *, middleware: _Middleware = SessionSecurityMiddleware
) -> tuple[SessionRecord, ...]:
    """The signed-in user's live sessions, most recently seen first."""

    return _instance(middleware).list_sessions(request.user)


def record_expires_at(record: SessionRecord) -> float:
    """The moment after which a registry of your own may drop ``record``.

    For a store whose entries expire by themselves, such as Redis. Compute it
    again whenever the record is written or touched. Do not count from the
    moment of the write instead: a record can be dated ahead, and one that is
    dropped early lets something back in that was ended.
    """

    ledger = _session_ledger()
    if ledger is None:
        raise SessionConfigurationError("SESSION_ARMOR_REGISTRY is not set.")
    return ledger.expires_at(record)


def time_left(request: Any) -> TimeLeft | None:
    """How many seconds the session of this request has left, or ``None``
    without a verified one.

    ``time_left(request).idle`` is until it times out if nobody uses it, and
    ``.absolute`` until it ends in any case. Use it in an answer or a template
    of your own. A page that asks at ``SESSION_ARMOR_STATUS_PATH`` is told
    without a view.
    """

    evidence = getattr(request, "session_assurance", None)
    if not isinstance(evidence, SessionAssurance):
        return None
    return left_until(_read_limits().deadlines(evidence), time.time())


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
    request: Any,
    *,
    end_impersonations: bool = True,
    middleware: _Middleware = SessionSecurityMiddleware,
) -> int:
    """End every session of the signed-in user except this one. Returns how many.

    Impersonated sessions of the user end as well, and are not in the number
    returned; ``end_impersonations=False`` leaves them.
    """

    return _instance(middleware).end_other_sessions(
        request, end_impersonations=end_impersonations
    )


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
    end_impersonations: bool = True,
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
    ``credential_changed`` and the ``credential`` you name. Whoever is
    impersonating the user is signed out too, unless ``end_impersonations``
    is false.
    """

    return _instance(middleware).credential_changed(
        request,
        user,
        credential=credential,
        keep_current=keep_current,
        end_impersonations=end_impersonations,
    )


def end_all_sessions(
    user: Any,
    *,
    end_impersonations: bool = True,
    actor: str | None = None,
    middleware: _Middleware = SessionSecurityMiddleware,
) -> int:
    """End every session of ``user``: for an administrator, or after a password
    change. Follow it with ``establish()`` to keep the session that made the change.

    Impersonated sessions of the user end as well, and are not in the number
    returned; ``end_impersonations=False`` leaves them. ``actor`` names who
    asked, in the audit event, when that was someone using the user's account
    in an impersonated session (``request.session_assurance.impersonator``).
    """

    return _instance(middleware).end_all_sessions(
        user, end_impersonations=end_impersonations, actor=actor
    )


def recheck_connections(
    user: Any, *, middleware: _Middleware = SessionSecurityMiddleware
) -> int:
    """Look at the event streams and WebSockets that ``user`` has open in this
    process now, not when ``SESSION_ARMOR_RECHECK_INTERVAL`` has passed.

    Ending a session here does that by itself. Call it when something else
    ended one: you deactivated the user, or another server says in a message
    that it did. Returns how many connections there are, without waiting: each
    is closed if its session is over.
    """

    return _instance(middleware).recheck_connections(user)


def end_provider_sessions(
    issuer: str | Sequence[str],
    *,
    subject: str | None = None,
    session_id: str | None = None,
    users: Iterable[Any] = (),
    issued_at: float | None = None,
    signal_id: str | None = None,
    signal_type: str = "logout",
    now: float | None = None,
    middleware: _Middleware = SessionSecurityMiddleware,
) -> int:
    """End the sessions that an identity provider says are over. Returns how many.

    The receivers in ``session_armor.identity_provider`` call it. Call it
    yourself for a sign-out you learn of in another way, such as a webhook,
    after you checked who sent it::

        sessions.end_provider_sessions("https://login.example.com", subject=sub)

    ``session_id`` ends the sessions that came from that session at the
    provider and ``subject`` those of that user there. ``users`` are your own
    users, or their subject identifiers: all their sessions end, however they
    signed in. Only sessions signed in up to ``issued_at``, the provider's
    time, end; without it, the time is now. See
    :meth:`session_armor.SessionGuard.end_provider_sessions`.
    """

    return _instance(middleware).end_provider_sessions(
        issuer,
        subject=subject,
        session_id=session_id,
        users=users,
        issued_at=issued_at,
        signal_id=signal_id,
        signal_type=signal_type,
        now=now,
    )


def require_provider_registry(*, middleware: _Middleware = SessionSecurityMiddleware) -> None:
    """Raise ``SessionConfigurationError`` unless :func:`end_provider_sessions`
    can work: it needs a registry that can find sessions by provider."""

    _instance(middleware).require_provider_registry()


def provider_signal_seen(
    issuer: str,
    signal_id: str,
    *,
    remember_until: float | None = None,
    now: float | None = None,
    middleware: _Middleware = SessionSecurityMiddleware,
) -> bool:
    """Whether a provider's signal was remembered before, for a token that may
    be used once. With ``remember_until`` it is remembered from now on."""

    return _instance(middleware).provider_signal_seen(
        issuer, signal_id, remember_until=remember_until, now=now
    )


def using(middleware: _Middleware) -> ProviderSessions:
    """What a receiver of ``session_armor.identity_provider`` takes as
    ``sessions`` when ``MIDDLEWARE`` lists a subclass::

        BackChannelLogout(sessions.using(MySessionSecurity), issuer=...)
    """

    return _instance(middleware)


def impersonate(
    request: Any,
    user: Any,
    *,
    reason: str,
    lifetime: int | None = None,
    middleware: _Middleware = SessionSecurityMiddleware,
) -> AbstractContextManager[None]:
    """Turn the signed-in actor's session into a session of ``user`` that names the actor.

    Use it around the code that signs the session in as the user, after your
    own authorization allowed it::

        with sessions.impersonate(request, customer, reason="ticket 4711"):
            login(request, customer, backend="django.contrib.auth.backends.ModelBackend")

    Evidence then names the actor (``request.session_assurance.impersonator``)
    and carries no authentication methods, and the session ends after
    ``SESSION_ARMOR_IMPERSONATION_LIFETIME`` seconds or the shorter
    ``lifetime``. See :meth:`SessionSecurityMiddleware.impersonate`.
    """

    return _instance(middleware).impersonate(request, user, reason=reason, lifetime=lifetime)


def end_impersonation(
    request: Any, actor: Any, *, middleware: _Middleware = SessionSecurityMiddleware
) -> AbstractContextManager[None]:
    """Return an impersonated session to the actor it names.

    Use it around the code that signs the session in as the actor again::

        with sessions.end_impersonation(request, actor):
            login(request, actor, backend="django.contrib.auth.backends.ModelBackend")

    The actor's session comes back as it was. Raises ``PermissionError`` when
    it is over in the meantime; the session is then ended. See
    :meth:`SessionSecurityMiddleware.end_impersonation`.
    """

    return _instance(middleware).end_impersonation(request, actor)


def impersonator(request: Any) -> str | None:
    """The subject of the person using this session in a user's place, or ``None``.

    Read from the evidence the middleware published for this request, so it
    is ``None`` for a request the middleware did not trust.
    """

    evidence = getattr(request, "session_assurance", None)
    return evidence.impersonator if isinstance(evidence, SessionAssurance) else None
