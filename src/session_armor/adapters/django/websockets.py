"""WebSockets of a Django site that open and close with the session of their user.

Django serves requests. WebSockets are served by an ASGI application next to
it, for which most sites use Channels, and nothing in ``MIDDLEWARE`` runs for
them: neither the check of the session, nor that of the page a handshake comes
from. What is here does both before that application hears of the handshake,
and closes the WebSocket when its session is over.
"""

from __future__ import annotations

import contextlib
import functools
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from dataclasses import dataclass
from importlib import import_module
from io import BytesIO
from typing import Any
from urllib.parse import urlsplit

from asgiref.sync import sync_to_async
from django.conf import settings
from django.core.exceptions import DisallowedHost
from django.core.handlers.asgi import ASGIRequest
from django.http.response import HttpResponseBase
from django.utils.http import is_same_domain
from django.utils.module_loading import import_string

from ... import _connections
from ..._live import CLOSE_CODE, LiveSocket, Receive, Send
from ..._primitives import sanitize_for_log
from ...assurance import SessionAssurance
from ...exceptions import SessionConfigurationError
from ._live import LiveConnection, as_stored, with_usable_connections
from .session import SessionSecurityMiddleware, _Limits, _read_limits
from .utils import get_client_ip, is_authenticated

__all__ = ["SessionSecurityWebSocketMiddleware"]

logger = logging.getLogger("session_armor.session")

Scope = MutableMapping[str, Any]
ASGIApplication = Callable[[Scope, Receive, Send], Awaitable[None]]

#: Why the handshake of a page of another site is refused.
FOREIGN_ORIGIN = "foreign_origin"


class SessionSecurityWebSocketMiddleware:
    """Opens WebSockets for users who are signed in, and closes them with their session.

    Put it around the application that serves your WebSockets, in ``asgi.py``,
    in place of the ``AuthMiddlewareStack`` and the
    ``AllowedHostsOriginValidator`` of Channels::

        application = ProtocolTypeRouter({
            "http": django_application,
            "websocket": SessionSecurityWebSocketMiddleware(URLRouter(urlpatterns)),
        })

    It verifies the session of the handshake's cookie as
    :class:`SessionSecurityMiddleware` does for a request, with the same
    settings, and with your subclass if ``MIDDLEWARE`` has one, or with the
    class you pass as ``middleware``. The application finds ``user``,
    ``session`` and ``cookies`` in its scope, and the evidence in
    ``scope["state"]["session_assurance"]``. A user or a session that is in the
    scope already is used: put this inside of a middleware of your own that
    signs users in differently.

    A handshake is refused, with an HTTP 403, when

    * a page of another site makes it. A browser says so in the ``Origin``
      header, and the rule is that of Django's CSRF protection: this site, or
      one of ``CSRF_TRUSTED_ORIGINS``;
    * nobody is signed in, unless ``allow_anonymous`` is set;
    * the session of the user cannot be used. It is neither ended nor changed.
      That is for the next request to do, whose answer the browser takes a
      cookie from. So a session that no request has bound is refused as well.

    When a user is signed in, that is audited as ``session.connection_refused``.
    Neither a handshake nor a message is activity of the user. On the paths
    that the middleware exempts, only the first of the rules holds.

    With ``SESSION_ARMOR_RECHECK_INTERVAL`` the session is looked at again
    while the WebSocket is open. When it is over, the WebSocket is closed with
    code 3000, and the application is told that the client has disconnected.
    What it still sends for up to ten seconds after that is dropped.
    """

    def __init__(
        self,
        app: ASGIApplication,
        *,
        allow_anonymous: bool = False,
        middleware: type[SessionSecurityMiddleware] | None = None,
    ) -> None:
        if not callable(app):
            raise TypeError("app must be an ASGI application.")
        if not isinstance(allow_anonymous, bool):
            raise SessionConfigurationError("allow_anonymous must be a boolean.")
        if middleware is not None and not (
            isinstance(middleware, type) and issubclass(middleware, SessionSecurityMiddleware)
        ):
            raise TypeError("middleware must be SessionSecurityMiddleware or a subclass.")
        self.app = app
        self.allow_anonymous = allow_anonymous
        self.middleware = middleware
        self._security: SessionSecurityMiddleware | None = None
        self._recorded = _Lately(seconds=600, most=10_000)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "websocket":
            raise SessionConfigurationError(
                "SessionSecurityWebSocketMiddleware is for WebSockets. Django's own handler "
                "serves requests, with SessionSecurityMiddleware in MIDDLEWARE."
            )
        # Before the session is loaded, so that nothing which ends it later is missed.
        since = _connections.calls()
        # In the thread where Channels uses the database, and a TestCase does.
        judge = functools.partial(self._judge, scope)
        opening = await sync_to_async(with_usable_connections)(judge)
        if opening is None:
            await send({"type": "websocket.close", "code": CLOSE_CODE})
            return
        request, assurance = opening.request, opening.assurance
        state = {**(scope.get("state") or {}), "session_assurance": assurance}
        inner = {
            **scope,
            "cookies": request.COOKIES,
            "session": request.session,
            "user": request.user,
            "state": state,
        }
        if opening.interval is None or not assurance.trusted:
            await self.app(inner, receive, send)
            return
        plan = _OpenSocket(
            opening.security,
            request,
            "websocket",
            opened_with=assurance,
            subjects=opening.security._rests_on(assurance),
            interval=opening.interval,
            until=opening.until,
            since=since,
            state=state,
        ).plan_beside()
        try:
            # Consumers of Channels take one message after the other, and clean
            # up when it is the turn of the disconnect.
            live = LiveSocket(receive, send, plan, lenient=True)
            await live.serve(functools.partial(self.app, inner), ())
        finally:
            plan.opened.close()

    def _installed(self) -> SessionSecurityMiddleware:
        """The middleware that verifies the requests of the same sessions."""

        found = self.middleware or _in_settings()
        security = self._security
        if type(security) is not found:
            security = self._security = found(lambda _request: HttpResponseBase())
        return security

    def _judge(self, scope: Scope) -> _Opening | None:
        """Load who asks for a WebSocket. ``None`` if they do not get it."""

        from django.contrib.auth.models import AnonymousUser

        security, limits = self._installed(), _read_limits()
        try:
            request = _as_request(scope)
        except UnicodeDecodeError:
            # Django does not serve a request like it either.
            return None
        given = scope.get("session")
        request.session = _stored_session(request) if given is None else given
        leaked = getattr(request.session, "presented_name", None)
        if leaked is not None:
            # It opens no session: the handshake goes on with an empty one.
            request.session.presented_name = None
            security._report_leak(request, request.session, leaked)
        request.user = AnonymousUser()
        asked = as_stored(request, just_loaded=given is None)
        # If the browser holds the session, this is what it sent just now. An
        # old copy opens nothing, as it gets no answer to a request.
        asked.session.held_by_client = False
        if "user" in scope:
            asked.user = scope["user"]
        elif asked.session.keys():
            asked.user = security.reload_user(asked)
        request.user = asked.user
        may_open = functools.partial(_Opening, security, request, limits.recheck_interval)
        refused = functools.partial(self._refused, security, asked, limits)

        origin = _foreign_origin(request)
        if origin is not None:
            refused(FOREIGN_ORIGIN, {}, origin)
            return None
        if security._is_exempt(request):
            return may_open(SessionAssurance.unverified("exempt_path"))
        if not is_authenticated(asked):
            if not self.allow_anonymous:
                return None
            return may_open(SessionAssurance.unverified("unauthenticated"))
        notes: dict[str, object] = {}
        try:
            found, assurance = security._look_at(asked, limits, notes)
        except SessionConfigurationError:
            raise
        except Exception:
            # Fail closed, but keep the cause diagnosable.
            logger.warning("SessionArmor session evaluation failed", exc_info=True)
            found, assurance = _connections.Found(_connections.FAILED), None
        if assurance is None:
            refused(str(found.violation), notes)
            return None
        return may_open(assurance, found.until or 0.0)

    def _refused(
        self,
        security: SessionSecurityMiddleware,
        asked: Any,
        limits: _Limits,
        reason: str,
        notes: dict[str, object],
        origin: str | None = None,
    ) -> None:
        """Record why a WebSocket is not opened.

        A page asks again and again, for as long as it is open and as often as
        its author liked. That is one event for a while.
        """

        # The hash, so that no key of a session is kept.
        if self._recorded.has(
            hash((asked.session.session_key, get_client_ip(asked), reason, origin))
        ):
            return
        if origin is not None:
            logger.warning(
                "SessionArmor refused a WebSocket to a page of %s. For Django this site is %s, "
                "and CSRF_TRUSTED_ORIGINS does not have the other one",
                origin,
                _own_origin(asked) or "one that ALLOWED_HOSTS does not have",
            )
        if is_authenticated(asked):
            if origin is not None:
                # Nobody has looked at the session, and the event says which it is.
                with contextlib.suppress(Exception):
                    security._look_at(asked, limits, notes)
            security._audit_connection_refused(asked, reason, "websocket", notes, origin)


@dataclass(frozen=True, slots=True)
class _Opening:
    """A WebSocket that may be opened."""

    security: SessionSecurityMiddleware
    #: The handshake, with the session and the user that the application gets.
    request: Any
    interval: int | None
    assurance: SessionAssurance
    #: When the session times out if nobody uses it.
    until: float = 0.0


@dataclass(frozen=True, slots=True)
class _OpenSocket(LiveConnection):
    #: ``scope["state"]`` of the application.
    state: dict[str, Any]

    def publish(self, assurance: SessionAssurance) -> None:
        self.state["session_assurance"] = assurance


class _Lately:
    """Remembers for a while what happened, by its hash."""

    def __init__(self, seconds: float, most: int) -> None:
        self._seconds = seconds
        self._most = most
        self._lock = threading.Lock()
        #: Until when each is remembered, the oldest first.
        self._known: OrderedDict[int, float] = OrderedDict()

    def has(self, what: int) -> bool:
        """Whether it happened lately. From now on it has."""

        now = time.monotonic()
        with self._lock:
            while self._known and next(iter(self._known.values())) <= now:
                self._known.popitem(last=False)
            if what in self._known:
                return True
            if len(self._known) >= self._most:
                self._known.popitem(last=False)
            self._known[what] = now + self._seconds
            return False


def _in_settings() -> type[SessionSecurityMiddleware]:
    for path in settings.MIDDLEWARE:
        try:
            found = import_string(path)
        except ImportError:
            # Django says so when it serves the first request.
            continue
        if isinstance(found, type) and issubclass(found, SessionSecurityMiddleware):
            return found
    raise SessionConfigurationError(
        "SessionSecurityWebSocketMiddleware opens WebSockets for sessions that requests have "
        "bound: add SessionSecurityMiddleware to MIDDLEWARE, or pass the class that serves "
        "your requests as middleware=."
    )


def _as_request(scope: Mapping[str, Any]) -> Any:
    """The handshake as the request that it is, for code that knows requests."""

    scheme = "https" if scope.get("scheme") in ("wss", "https") else "http"
    return ASGIRequest({**scope, "type": "http", "method": "GET", "scheme": scheme}, BytesIO())


def _stored_session(request: Any) -> Any:
    """The session of the request's cookie, as Django's own middleware finds it."""

    engine = import_module(settings.SESSION_ENGINE)
    return engine.SessionStore(request.COOKIES.get(settings.SESSION_COOKIE_NAME))


def _own_origin(request: Any) -> str | None:
    try:
        return f"{request.scheme}://{request.get_host()}"
    except DisallowedHost:
        return None


def _foreign_origin(request: Any) -> str | None:
    """The origin of the page that asks for a WebSocket, if it is of another site.

    A browser lets a page of any site open a WebSocket to this one, sends the
    cookies along that ``SameSite`` does not hold back, and lets the page read
    what comes. But it says which site the page is of. Django asks the same of
    a request with side effects, so the rule and the setting are those of its
    CSRF protection. Whoever sends no ``Origin`` is no browser.
    """

    origin = request.META.get("HTTP_ORIGIN")
    if origin is None or origin == _own_origin(request):
        return None
    if origin in settings.CSRF_TRUSTED_ORIGINS or _is_trusted_subdomain(origin):
        return None
    return sanitize_for_log(origin, max_length=200)


def _is_trusted_subdomain(origin: str) -> bool:
    try:
        page = urlsplit(origin)
    except ValueError:
        return False
    return any(
        page.scheme == site.scheme and is_same_domain(page.netloc, site.netloc.lstrip("*"))
        for site in (urlsplit(each) for each in settings.CSRF_TRUSTED_ORIGINS if "*" in each)
    )
