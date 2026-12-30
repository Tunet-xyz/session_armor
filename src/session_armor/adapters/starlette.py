"""SessionArmor for Starlette and FastAPI.

``SessionArmorMiddleware`` verifies the session of every signed-in request with
a :class:`~session_armor.SessionGuard` and publishes the result as
``request.state.session_assurance``. It needs a session mapping in
``scope["session"]``, which Starlette's ``SessionMiddleware`` (or any
server-side session middleware) provides, so it must run inside that
middleware. ``add_middleware`` wraps outwards: add this one first::

    app.add_middleware(SessionArmorMiddleware, guard=guard, identity_resolver=identity)
    app.add_middleware(SessionMiddleware, secret_key=..., https_only=True)

A cookie-backed session lives in the browser. Clearing it tells the browser to
forget it but cannot recall a copy someone else holds, so pair it with
``sessions_valid_after`` (revocation) or use a server-side session store.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from inspect import isawaitable
from typing import Any

from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect, HTTPConnection, Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from starlette.websockets import WebSocketDisconnect

from .._activity import (
    STATUS_METHODS,
    TimeLeft,
    check_passive_paths,
    check_status_path,
    got_events,
    is_passive,
    opens_events,
    page_status,
)
from .._connections import (
    LIVE_MEDIA_TYPES,
    Found,
    Opened,
    Plan,
    check_interval,
    check_media_types,
    media_type,
)
from .._handshakes import WebSocketOrigins
from .._live import LiveSocket, LiveStream, listening, require_asyncio
from .._primitives import clear_site_data_value, path_is_exempt
from .._served import Watch
from ..assurance import SessionAssurance
from ..authentication import method_names
from ..exceptions import SessionConfigurationError
from ..guard import ClientContext, SessionGuard, SessionIdentity, SessionVerdict
from ..identity_provider import (
    MAX_SIGNAL_BYTES,
    ProviderSession,
    ReceiverOrChooser,
    SignalReceiver,
    _check_receiver,
    _view_name,
)
from ..step_up import TRUSTED_SESSION_REQUIRED, StepUpRequirement

__all__ = [
    "SessionArmorMiddleware",
    "client_context",
    "end_impersonation",
    "establish_session",
    "impersonate_session",
    "record_authentication",
    "require_trusted_session",
    "sign_out_session",
    "signal_endpoint",
]

logger = logging.getLogger("session_armor.session")
step_up_logger = logging.getLogger("session_armor.step_up")
_SCOPE_KEY = "session_armor"
_POLICY_VIOLATION = 1008
# With what Starlette says that the client has disconnected.
_GONE = (ClientDisconnect, WebSocketDisconnect)

IdentityResolver = Callable[
    [HTTPConnection], "SessionIdentity | None | Awaitable[SessionIdentity | None]"
]
FactorsResolver = Callable[[HTTPConnection], "Mapping[str, str] | None"]
ViolationHandler = Callable[[HTTPConnection, str], "Response | None | Awaitable[Response | None]"]
BindingChangeHandler = Callable[[HTTPConnection, "tuple[str, ...]"], "Awaitable[None] | None"]


def client_context(
    connection: HTTPConnection,
    *,
    factors: Mapping[str, str] | None = None,
    client_ip_header: str | None = None,
    proxy_secret_header: str | None = None,
) -> ClientContext:
    """Read where a request came from: the socket peer, forwarded chain and User-Agent.

    The forwarded chain is only used when the guard's ``trusted_proxy_depth``
    is set. Leave it at ``0`` if the server already rewrites the client
    address (uvicorn's ``--proxy-headers``): trusting the chain twice would
    read a client-supplied entry. ``client_ip_header`` is the guard's
    ``client_ip_header``, when it has one; a header sent more than once is
    read as a list, which the guard refuses. ``proxy_secret_header`` is the
    guard's ``proxy_secret_header``, read the same way.
    """

    client = connection.scope.get("client")
    remote = client[0] if client else ""
    forwarded = ",".join(connection.headers.getlist("x-forwarded-for"))
    return ClientContext(
        remote_addr=remote if isinstance(remote, str) else "",
        forwarded_for=forwarded,
        user_agent=connection.headers.get("user-agent", ""),
        factors=factors,
        proxy_client_ip=(
            ",".join(connection.headers.getlist(client_ip_header)) if client_ip_header else ""
        ),
        proxy_secret=(
            ",".join(connection.headers.getlist(proxy_secret_header)) if proxy_secret_header else ""
        ),
    )


class SessionArmorMiddleware:
    """Verify signed-in sessions on every HTTP request and WebSocket handshake.

    ``identity_resolver(connection)`` says who is signed in: it returns a
    :class:`~session_armor.SessionIdentity`, or ``None`` for an anonymous
    request, which is passed through with ``unverified`` evidence. It may be
    ``async``. It usually reads the user id the login view stored in
    ``connection.session``.

    A violation clears the session and never reaches the application. The
    response is a redirect to ``login_url`` when one is set, otherwise ``401``.
    ``on_violation(connection, reason)`` may return a response to use instead.

    With ``binding_enforcement="observe"`` on the guard, a request from a
    client the session was not bound to is served, and
    ``on_binding_change(connection, factors)`` is called with the names of the
    factors that changed (empty when they cannot be told). It may be ``async``;
    the request continues whatever it returns or raises.

    A session that an endpoint cleared, or replaced with another user's,
    without calling :func:`sign_out_session` ends when the response starts:
    its registry record is removed and the audit log says so.

    A WebSocket handshake cannot store session changes (there is no response
    to carry a cookie), so it is accepted only for a session that an HTTP
    request or :func:`establish_session` already bound. A refused one is
    answered with a 403, and audited as ``session.connection_refused``. It ends
    nothing: that is for the next request of the session.

    A page of another site gets no WebSocket. A browser would let it have one,
    with the session of whoever looks at that page, and ``CORSMiddleware`` has
    no say in it. The page has to be of the scheme and host that the handshake
    was sent to, or of one of the ``websocket_origins``, such as
    ``["https://app.example.com"]``. A client that sends no ``Origin`` header
    is no browser. On the ``exempt_paths`` nobody asks, and with ``None`` in
    place of the list nowhere.

    ``recheck_interval`` ends connections with their session. Without it a
    WebSocket or an event stream is verified when it is opened, and goes on
    after the user has signed out. With it, their session and the identity are
    looked at again at least every so many seconds, when the session times
    out, and at once when this process ends it. The connection is closed when
    the session is over (a WebSocket with code 3000), and until then
    ``state.session_assurance`` is evidence of the last look. Other responses
    are finished: ``live_media_types`` are those that have no end of their own.

    ``passive_paths`` are the paths, and those below them, that a page asks by
    itself, such as one that shows how many messages are new. A request for one
    is verified like any other, but is no activity of the user: the session
    times out although the page goes on asking. A WebSocket handshake is none
    either, nor, with ``recheck_interval``, the request of an ``EventSource``:
    a page repeats both by itself whenever a connection is cut. Anybody can
    send a request that looks like the latter, so one that gets a page or data
    instead of an event stream does count.

    ``status_path`` is where a page can ask how long its session still lasts.
    The middleware answers there itself, in seconds: ``{"signed_in": true,
    "idle_timeout_in": 1650, "absolute_timeout_in": 27000}``, or
    ``{"signed_in": false}``. A ``GET`` is no activity. A ``POST`` is, and
    keeps the user signed in.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        guard: SessionGuard,
        identity_resolver: IdentityResolver,
        exempt_paths: Iterable[str] = (),
        login_url: str | None = None,
        on_violation: ViolationHandler | None = None,
        client_factors: FactorsResolver | None = None,
        no_store: bool = True,
        evaluate_in_thread: bool = False,
        on_binding_change: BindingChangeHandler | None = None,
        clear_site_data: Iterable[str] = (),
        recheck_interval: int | None = None,
        live_media_types: Iterable[str] = LIVE_MEDIA_TYPES,
        passive_paths: Iterable[str] = (),
        status_path: str | None = None,
        websocket_origins: Iterable[str] | None = (),
    ) -> None:
        if not isinstance(guard, SessionGuard):
            raise SessionConfigurationError("guard must be a SessionGuard.")
        if not callable(identity_resolver):
            raise SessionConfigurationError("identity_resolver must be callable.")
        for name, hook in (
            ("on_violation", on_violation),
            ("client_factors", client_factors),
            ("on_binding_change", on_binding_change),
        ):
            if hook is not None and not callable(hook):
                raise SessionConfigurationError(f"{name} must be callable.")
        if isinstance(exempt_paths, str):
            raise SessionConfigurationError("exempt_paths must be a sequence of path prefixes.")
        if login_url is not None and (not isinstance(login_url, str) or not login_url):
            raise SessionConfigurationError("login_url must be a non-empty string or None.")
        for name, flag in (("no_store", no_store), ("evaluate_in_thread", evaluate_in_thread)):
            if not isinstance(flag, bool):
                raise SessionConfigurationError(f"{name} must be a boolean.")
        try:
            self._clear_site_data = clear_site_data_value(clear_site_data)
        except ValueError as error:
            raise SessionConfigurationError(str(error)) from None
        self.app = app
        self.guard = guard
        self.identity_resolver = identity_resolver
        self.exempt_paths = tuple(exempt_paths)
        # Validates the prefixes once, at start-up.
        path_is_exempt("/", self.exempt_paths)
        self.login_url = login_url
        self.on_violation = on_violation
        self.on_binding_change = on_binding_change
        self.client_factors = client_factors
        self.no_store = no_store
        self.evaluate_in_thread = evaluate_in_thread
        self.recheck_interval = check_interval(recheck_interval)
        self.live_media_types = check_media_types(live_media_types)
        self.passive_paths = check_passive_paths(passive_paths)
        self.status_path = check_status_path(status_path)
        self._origins = WebSocketOrigins(websocket_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            # A WebSocket stores nothing the application does to the session.
            if scope["type"] == "websocket":
                await self._serve(scope, receive, send)
            else:
                await self.app(scope, receive, send)
            return
        watch = Watch(lambda: scope.get("session"))

        async def send_when_settled(message: Message) -> None:
            # The session middleware stores the session as it is now.
            if message["type"] == "http.response.start" and watch.dropped():
                connection = HTTPConnection(scope)

                def settle() -> None:
                    self.guard._end_dropped(watch, lambda: self._origin(connection))

                await run_in_threadpool(settle) if self.evaluate_in_thread else settle()
            await send(message)

        try:
            await self._serve(scope, receive, send_when_settled)
        finally:
            watch.close()

    async def _serve(self, scope: Scope, receive: Receive, send: Send) -> None:
        state = scope.setdefault("state", {})
        state["session_assurance"] = SessionAssurance.unverified("not_evaluated")
        scope[_SCOPE_KEY] = self
        path = scope.get("path", "")
        asks = scope["type"] == "http" and self.status_path is not None and path == self.status_path
        if asks and scope["method"] not in STATUS_METHODS:
            refused = Response(status_code=405, headers={"Allow": ", ".join(STATUS_METHODS)})
            await refused(scope, receive, send)
            return
        if not asks and path_is_exempt(path, self.exempt_paths):
            state["session_assurance"] = SessionAssurance.unverified("exempt_path")
            await self.app(scope, receive, send)
            return
        if "session" not in scope:
            raise SessionConfigurationError(
                "SessionArmorMiddleware must run inside a session middleware: add it "
                "before SessionMiddleware, because add_middleware wraps outwards."
            )
        connection = HTTPConnection(scope)
        identity = await self._identity(connection)
        if identity is None:
            if self._foreign_origin(connection) is not None:
                await send(_refusal())
                return
            state["session_assurance"] = SessionAssurance.unverified("unauthenticated")
            await (_status(None) if asks else self.app)(scope, receive, send)
            return
        if self.recheck_interval is None or asks:
            await self._serve_signed_in(connection, identity, receive, send, None, asks=asks)
            return
        require_asyncio()
        # Before the session is verified, so that nothing which ends it later is missed.
        opened = Opened(self.guard._rests_on(scope["session"], identity), self.recheck_interval)
        try:
            await self._serve_signed_in(connection, identity, receive, send, opened)
        finally:
            opened.close()

    async def _identity(self, connection: HTTPConnection) -> SessionIdentity | None:
        identity = self.identity_resolver(connection)
        if isawaitable(identity):
            identity = await identity
        if identity is not None and not isinstance(identity, SessionIdentity):
            raise SessionConfigurationError(
                "identity_resolver must return a SessionIdentity or None."
            )
        return identity

    async def _serve_signed_in(
        self,
        connection: HTTPConnection,
        identity: SessionIdentity,
        receive: Receive,
        send: Send,
        opened: Opened | None,
        *,
        asks: bool = False,
    ) -> None:
        scope = connection.scope
        state = scope["state"]
        websocket = scope["type"] == "websocket"
        # To ask at the status path is no activity, and to POST there is one.
        passive = scope["method"] != "POST" if asks else self._is_passive(connection)
        events = not asks and not passive and self._opens_events(connection)
        client = self.context(connection)

        def evaluate() -> SessionVerdict:
            session, now = scope["session"], time.time()
            if websocket:
                origin = self._foreign_origin(connection)
                return self.guard.evaluate_handshake(
                    session, identity, client, foreign_origin=origin, now=now
                )
            return self.guard.evaluate(
                session, identity, client, now=now, passive=passive or events
            )

        verdict = await run_in_threadpool(evaluate) if self.evaluate_in_thread else evaluate()
        state["session_assurance"] = verdict.assurance
        if verdict.violation is not None:
            if websocket:
                await send(_refusal())
                return
            response = await self._violation_response(connection, verdict.violation)
            if asks:
                response = self._cleared(_status(None))
            await response(scope, receive, send)
            return
        if verdict.binding_changed and self.on_binding_change is not None:
            try:
                told = self.on_binding_change(connection, verdict.changed_factors)
                if isawaitable(told):
                    await told
            except Exception:
                logger.exception("SessionArmor binding-change hook failed")
        if asks:
            left = self.guard.time_left(verdict.assurance, now=verdict.assurance.verified_at)
            await _status(left)(scope, receive, send)
            return
        if events:
            send = self._unless_events(
                send,
                lambda: self.guard._was_used(scope["session"], identity, client, time.time()),
            )

        async def application(receive: Receive, send: Send) -> None:
            await self.app(scope, receive, self._with_headers(scope, send))

        if opened is None:
            await application(receive, send)
        else:
            live = self._live(connection, client, verdict.assurance, receive, send, opened)
            await live.serve(application, _GONE)

    def _foreign_origin(self, connection: HTTPConnection) -> str | None:
        """The origin of the page that asks for a WebSocket, if it is of another site."""

        scope, headers = connection.scope, connection.headers
        if scope["type"] != "websocket":
            return None
        return self._origins.foreign(
            headers.getlist("origin"), scope.get("scheme", "ws"), headers.getlist("host")
        )

    def _is_passive(self, connection: HTTPConnection) -> bool:
        """Whether a page sends this by itself, so that it is no activity of its user."""

        scope = connection.scope
        return scope["type"] == "websocket" or is_passive(scope.get("path", ""), self.passive_paths)

    def _opens_events(self, connection: HTTPConnection) -> bool:
        """Whether an ``EventSource`` sends this, as far as the request says."""

        return self.recheck_interval is not None and opens_events(
            connection.scope["method"], connection.headers.get("accept", "")
        )

    def _unless_events(self, send: Send, count: Callable[[], None]) -> Send:
        """Have such a request count as activity if it is given something else."""

        async def send_and_count(message: Message) -> None:
            if message["type"] == "http.response.start" and not got_events(
                message["status"], _content_type(message)
            ):
                await run_in_threadpool(count) if self.evaluate_in_thread else count()
            await send(message)

        return send_and_count

    def _live(
        self,
        connection: HTTPConnection,
        client: ClientContext,
        assurance: SessionAssurance,
        receive: Receive,
        send: Send,
        opened: Opened,
    ) -> LiveSocket | LiveStream:
        """The connection, which is closed when the session it was opened with is over."""

        scope = connection.scope
        websocket = scope["type"] == "websocket"

        async def look() -> Found:
            identity = await self._identity(connection)
            if identity is None:
                return Found("unauthenticated")

            def recheck() -> tuple[SessionVerdict, float | None]:
                return self.guard._recheck(scope["session"], identity, client, time.time())

            verdict, until = (
                await run_in_threadpool(recheck) if self.evaluate_in_thread else recheck()
            )
            if verdict.ok:
                scope["state"]["session_assurance"] = verdict.assurance
            return Found(verdict.violation, until)

        def closed(reason: str) -> None:
            scope["state"]["session_assurance"] = SessionAssurance.unverified(reason)
            self.guard._audit_closed(
                assurance, client, reason, "websocket" if websocket else "stream"
            )

        plan = Plan(opened, look, closed, self.guard._times_out(assurance))
        if websocket:
            return LiveSocket(receive, send, plan)
        scope["asgi"] = listening(scope.get("asgi") or {})
        return LiveStream(receive, send, plan, endless=self._has_no_end)

    def _has_no_end(self, message: Message) -> bool:
        """Whether a response that starts like this goes on until somebody ends it."""

        return media_type(_content_type(message)) in self.live_media_types

    def _with_headers(self, scope: Scope, send: Send) -> Send:
        clear = self._clear_site_data
        if scope["type"] == "websocket" or not (self.no_store or clear):
            return send

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or ())
                names = {name.lower() for name, _value in headers}
                if self.no_store and b"cache-control" not in names:
                    headers.append((b"cache-control", b"private, no-store"))
                if (
                    clear
                    and b"clear-site-data" not in names
                    and "_sa_version" not in scope["session"]
                ):
                    # The request arrived with a verified session and leaves without one.
                    headers.append((b"clear-site-data", clear.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        return send_with_headers

    def context(self, connection: HTTPConnection) -> ClientContext:
        return self._origin(
            connection, None if self.client_factors is None else self.client_factors(connection)
        )

    def _origin(
        self, connection: HTTPConnection, factors: Mapping[str, str] | None = None
    ) -> ClientContext:
        return client_context(
            connection,
            factors=factors,
            client_ip_header=self.guard.config.client_ip_header,
            proxy_secret_header=self.guard.config.proxy_secret_header,
        )

    async def _violation_response(self, connection: HTTPConnection, reason: str) -> Response:
        if self.on_violation is not None:
            try:
                custom = self.on_violation(connection, reason)
                if isawaitable(custom):
                    custom = await custom
            except Exception:
                logger.exception("SessionArmor violation hook failed")
            else:
                if isinstance(custom, Response):
                    return self._cleared(custom)
                if custom is not None:
                    logger.error("SessionArmor ignored an invalid violation-hook response")
        if self.login_url is not None:
            return self._cleared(RedirectResponse(self.login_url, status_code=303))
        return self._cleared(JSONResponse({"detail": "Session terminated."}, status_code=401))

    def _cleared(self, response: Response) -> Response:
        if self._clear_site_data is not None:
            response.headers.setdefault("Clear-Site-Data", self._clear_site_data)
        return response


def _refusal() -> Message:
    """Before a WebSocket is accepted, servers make a 403 of it."""

    return {"type": "websocket.close", "code": _POLICY_VIOLATION}


def _content_type(start: Message) -> str:
    """What the first message of a response says of its content."""

    for name, value in start.get("headers") or ():
        if name.lower() == b"content-type":
            return str(value.decode("latin-1"))
    return ""


def _status(left: TimeLeft | None) -> JSONResponse:
    """What a page is told that asks how long its session still lasts."""

    return JSONResponse(page_status(left), headers={"Cache-Control": "private, no-store"})


def _middleware(connection: HTTPConnection) -> SessionArmorMiddleware:
    middleware = connection.scope.get(_SCOPE_KEY)
    if not isinstance(middleware, SessionArmorMiddleware):
        raise SessionConfigurationError("SessionArmorMiddleware is not installed for this request.")
    return middleware


def establish_session(
    connection: HTTPConnection,
    identity: SessionIdentity,
    *,
    authentication_methods: Iterable[str] = (),
    provider: ProviderSession | None = None,
) -> None:
    """Bind the session to this client and identity. Call it in the login view.

    Call it after storing the signed-in user in the session. It replaces any
    earlier binding, so it also restarts the clock that ``max_age`` measures.
    The response to this request publishes no trusted evidence yet: the next
    request is the first that is verified.

    ``authentication_methods`` names how the user just signed in, such as
    ``["pwd"]``: pass only what the login verified. ``provider`` says which
    sign-in at an identity provider the session comes from, so that the
    provider can end it (see :func:`signal_endpoint`).
    """

    middleware = _middleware(connection)
    if "session" not in connection.scope:
        raise SessionConfigurationError("establish_session needs a session middleware.")
    middleware.guard.establish(
        connection.scope["session"],
        identity,
        middleware.context(connection),
        now=time.time(),
        authentication_methods=authentication_methods,
        provider=provider,
    )


def impersonate_session(
    connection: HTTPConnection,
    actor: SessionIdentity,
    target: SessionIdentity,
    *,
    reason: str,
    lifetime: int | None = None,
) -> None:
    """Turn the actor's session into a session of ``target`` that names the actor.

    Call it after your own authorization allowed it and before you store the
    user in the session, so that a refusal changes nothing::

        impersonate_session(request, staff, customer, reason="ticket 4711")
        request.session["user_id"] = customer_id

    Evidence then names the actor (``request.state.session_assurance.impersonator``)
    from the next request and carries no authentication methods, and the
    session ends after ``impersonation_lifetime`` seconds or the shorter
    ``lifetime``. See :meth:`session_armor.SessionGuard.impersonate`.
    """

    middleware = _middleware(connection)
    if "session" not in connection.scope:
        raise SessionConfigurationError("impersonate_session needs a session middleware.")
    middleware.guard.impersonate(
        connection.scope["session"],
        actor,
        target,
        middleware.context(connection),
        reason=reason,
        lifetime=lifetime,
        now=time.time(),
    )


def end_impersonation(
    connection: HTTPConnection, target: SessionIdentity, actor: SessionIdentity
) -> SessionVerdict:
    """Return an impersonated session to the actor it names.

    Call it before you store the actor in the session again. The verdict is
    of the actor's own session, which comes back as it was; when it is over
    in the meantime the session is cleared and ``verdict.ok`` is false. See
    :meth:`session_armor.SessionGuard.end_impersonation`.
    """

    middleware = _middleware(connection)
    if "session" not in connection.scope:
        raise SessionConfigurationError("end_impersonation needs a session middleware.")
    return middleware.guard.end_impersonation(
        connection.scope["session"], target, actor, middleware.context(connection), now=time.time()
    )


def record_authentication(
    connection: HTTPConnection, identity: SessionIdentity, methods: Iterable[str]
) -> None:
    """Record that the user has just proven ``methods`` in this session.

    Call it in the endpoint that verified them, for example after checking a
    one-time code. Requirements such as
    ``require_trusted_session(authentication_methods=["otp"])`` are met from
    the next request. SessionArmor verifies nothing about the method itself.

    Raises ``PermissionError`` when this request's session was not verified:
    nothing is recorded then.
    """

    middleware = _middleware(connection)
    assurance = getattr(connection.state, "session_assurance", None)
    if (
        not isinstance(assurance, SessionAssurance)
        or not assurance.trusted
        or assurance.subject_identifier != identity.subject
        or "session" not in connection.scope
    ):
        raise PermissionError("record_authentication requires a verified session.")
    middleware.guard.record_authentication(
        connection.scope["session"],
        identity,
        middleware.context(connection),
        methods,
        now=time.time(),
    )


def sign_out_session(connection: HTTPConnection, identity: SessionIdentity) -> bool:
    """Forget this session's binding and its registry record. Call it at logout.

    Call it before clearing the session: it needs the state to find the
    record. Clearing the rest of the session is the application's job. The
    audit log says that the user signed out. Returns False when the registry
    failed and the record could not be removed: a copy of a cookie-held
    session then stays valid until it expires.
    """

    middleware = _middleware(connection)
    if "session" not in connection.scope:
        raise SessionConfigurationError("sign_out_session needs a session middleware.")
    return middleware.guard.sign_out(
        connection.scope["session"], identity, middleware._origin(connection)
    )


def require_trusted_session(
    *,
    max_age: float | None = None,
    binding_factors: Iterable[str] = (),
    claims_bound: bool = False,
    authentication_methods: Iterable[str] = (),
    max_authentication_age: float | None = None,
    allow_impersonation: bool | None = None,
) -> Callable[[HTTPConnection], Awaitable[SessionAssurance]]:
    """Return a FastAPI dependency that admits only a session verified on this request.

    ``max_age`` adds "sudo mode": the user must have signed in within that
    many seconds (call :func:`establish_session` at login so a new login
    restarts the clock). A request with no trusted session gets ``401``; one
    whose session does not meet the extra requirements gets ``403``. The
    response's ``detail`` names which requirement failed (one of
    ``session_armor.step_up.STEP_UP_REASONS``) so a client can ask the user to
    sign in again; it carries nothing about the session itself.

    ``authentication_methods`` requires methods recorded with
    ``establish_session`` or :func:`record_authentication`, and
    ``max_authentication_age`` that they were proven within that many seconds:
    the detail is then ``authentication_method_required`` or
    ``recent_authentication_required``, which the user clears by proving the
    method again, without signing out.

    An impersonated session (:func:`impersonate_session`) meets none of
    ``max_age``, ``authentication_methods`` and ``max_authentication_age``;
    ``allow_impersonation=False`` refuses it whatever else is asked, and
    ``True`` judges it like any session. The detail is then
    ``impersonation_not_allowed``.
    """

    requirement = StepUpRequirement(
        max_age=max_age,
        binding_factors=frozenset(binding_factors),
        claims_bound=claims_bound,
        # Validated here: frozenset("otp") would require the letters o, t and p.
        authentication_methods=frozenset(method_names(authentication_methods)),
        max_authentication_age=max_authentication_age,
        allow_impersonation=allow_impersonation,
    )

    async def dependency(request: HTTPConnection) -> SessionAssurance:
        assurance = getattr(request.state, "session_assurance", None)
        decision = requirement.check(assurance, now=time.time())
        if not decision.passed or not isinstance(assurance, SessionAssurance):
            reason = decision.reason or TRUSTED_SESSION_REQUIRED
            step_up_logger.info("Step-up required: %s", reason)
            raise HTTPException(
                status_code=401 if reason == TRUSTED_SESSION_REQUIRED else 403,
                # A string, so plain Starlette can render it too.
                detail=reason,
            )
        return assurance

    return dependency


def signal_endpoint(
    receiver: ReceiverOrChooser,
) -> Callable[[Request], Awaitable[Response]]:
    """An endpoint that answers an identity provider's requests with ``receiver``::

        Route("/oidc/logout", signal_endpoint(BackChannelLogout(guard, ...)), methods=["POST"])

    With FastAPI, ``app.add_api_route(path, signal_endpoint(...), methods=["POST"])``.
    Pass a function instead to pick the receiver for each request, such as the
    one for a customer's own provider: it is called with the request, may be
    ``async``, and returns ``None`` for one it does not know (404). The
    receiver runs in the thread pool, so ``verify`` may wait for the
    provider's keys.
    """

    _check_receiver(receiver)

    async def endpoint(request: Request) -> Response:
        if request.method != "POST":
            return Response(status_code=405, headers={"Allow": "POST"})
        chosen: Any = receiver
        if not isinstance(receiver, SignalReceiver):
            chosen = receiver(request)
            if isawaitable(chosen):
                chosen = await chosen
            if chosen is None:
                raise HTTPException(status_code=404)
        body = bytearray()
        try:
            async for chunk in request.stream():
                body += chunk
                if len(body) > MAX_SIGNAL_BYTES:
                    # Long enough to be refused: read no more of it.
                    break
        except ClientDisconnect:
            return Response(status_code=400)
        answer = await run_in_threadpool(
            chosen.handle,
            request.headers.get("content-type"),
            bytes(body),
            authorization=request.headers.get("authorization"),
        )
        return Response(answer.body, status_code=answer.status, headers=dict(answer.headers))

    endpoint.__name__ = _view_name(receiver)
    return endpoint
