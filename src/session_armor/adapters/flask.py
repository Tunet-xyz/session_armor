"""SessionArmor for Flask.

``FlaskSessionArmor`` verifies the session of every signed-in request with a
:class:`~session_armor.SessionGuard` before any other ``before_request``
function runs, and publishes the result as ``flask.g.session_assurance``::

    armor = FlaskSessionArmor(guard, identity_resolver=current_identity)
    armor.init_app(app)

Flask's default session is a signed cookie that lives in the browser. Clearing
it tells the browser to forget it but cannot recall a copy someone else holds,
so pair it with ``sessions_valid_after`` (revocation) or use a server-side
session extension.
"""

from __future__ import annotations

import functools
import logging
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from io import BytesIO
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from flask import (
    Flask,
    abort,
    current_app,
    g,
    has_request_context,
    jsonify,
    redirect,
    request,
    session,
)
from flask.wrappers import Response as FlaskResponse
from werkzeug.wrappers import Response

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
    CHECK_FAILED,
    FAILED,
    LIVE_MEDIA_TYPES,
    Found,
    Opened,
    Plan,
    calls,
    check_interval,
    check_media_types,
    media_type,
    parts_until_over,
    recheck,
)
from .._handshakes import FOREIGN_ORIGIN, WebSocketOrigins
from .._primitives import (
    _stored_timestamp,
    clear_site_data_value,
    path_is_exempt,
    require_plain,
)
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

if TYPE_CHECKING:
    from flask.ctx import AppContext, RequestContext

__all__ = ["FlaskSessionArmor", "signal_view"]

logger = logging.getLogger("session_armor.session")
step_up_logger = logging.getLogger("session_armor.step_up")
_EXTENSION_KEY = "session_armor"
_VERIFIED_FLAG = "_session_armor_verified"
# What this adapter writes to ``g``.
_ON_G = ("session_assurance", _VERIFIED_FLAG)
_KEPT = "_session_armor_kept"

IdentityResolver = Callable[[], "SessionIdentity | None"]
FactorsResolver = Callable[[], "Mapping[str, str] | None"]
ViolationHandler = Callable[[str], "Response | None"]
BindingChangeHandler = Callable[["tuple[str, ...]"], None]


@dataclass(frozen=True, slots=True)
class _Served:
    """How a request was verified that the application is serving now."""

    identity: SessionIdentity
    client: ClientContext
    assurance: SessionAssurance
    #: Tells the session from another one that takes its place.
    nonce: object
    #: Whether the session came without a state, and was bound to this client now.
    first_use: bool
    #: What ``_connections.calls()`` returned before the session was verified.
    since: int
    #: Whether it was taken for a request of an ``EventSource``.
    events: bool


@dataclass(slots=True)
class _Kept:
    """What the adapter keeps on a request. ``g`` is no place for it: a request
    that a view makes to its own application shares that with the view's."""

    watch: Watch
    #: For such a request: what ``g`` says about the one that goes on after it.
    outer: dict[str, object]
    served: _Served | None = None
    #: For a WebSocket: SessionArmor's part of the session when it was opened.
    handshake: dict[str, object] | None = None


# -- a request once more ----------------------------------------------------------------------


@contextmanager
def _context(make: Callable[[], AppContext | RequestContext]) -> Iterator[None]:
    """A context of Flask's, of which a teardown function cannot spoil the look."""

    context = make()
    try:
        context.push()
        yield
    finally:
        try:
            context.pop()
        except Exception:
            logger.warning(
                "A teardown function failed after SessionArmor had looked at a session",
                exc_info=True,
            )


@contextmanager
def _asked_again(app: Flask, environ: Mapping[str, Any]) -> Iterator[None]:
    """The request as if it came now, for whoever has to find its user again.

    ``session`` is the one that is stored now, and what is done to it is not
    stored. ``g`` is empty: Flask-Login loads the user again, and
    Flask-SQLAlchemy opens a database session and closes it. No
    ``before_request`` function is called.
    """

    # The body has been read. To read on would be to wait for the client.
    again = {**environ, "wsgi.input": BytesIO(), "CONTENT_LENGTH": "0"}
    # A request takes the application context that it finds, with its ``g``:
    # that of the application's generator, if it streams with its context.
    with _context(app.app_context), _context(lambda: app.request_context(again)):
        yield


@dataclass(frozen=True, slots=True)
class _Asked:
    """A request whose session is to be looked at again."""

    app: Flask
    environ: Mapping[str, Any]
    client: ClientContext
    #: Its session as it is now, or was when the request was done.
    held: Mapping[str, object]
    first_use: bool


def _is_websocket() -> bool:
    """Whether the request is the handshake of a WebSocket. Flask leads nothing
    else to a rule for one, and no such request to another rule."""

    rule = request.url_rule
    return rule is not None and bool(rule.websocket)


def _state(session: Mapping[str, object]) -> dict[str, object]:
    """SessionArmor's part of a session."""

    return {key: value for key, value in session.items() if str(key).startswith("_sa_")}


def _last_used(session: Mapping[str, object]) -> float:
    return _stored_timestamp(session.get("_sa_seen_at")) or 0.0


def _refused(reason: str) -> SessionVerdict:
    return SessionVerdict(SessionAssurance.unverified(reason), reason)


class FlaskSessionArmor:
    """Verify signed-in sessions on every request of a Flask application.

    ``identity_resolver()`` says who is signed in: it returns a
    :class:`~session_armor.SessionIdentity`, or ``None`` for an anonymous
    request, which is passed through with ``unverified`` evidence. It usually
    reads the user id the login view stored in ``flask.session``.

    A violation clears the session and never reaches the view. The response is
    a redirect to ``login_url`` when one is set, otherwise ``401``.
    ``on_violation(reason)`` may return a response to use instead.

    With ``binding_enforcement="observe"`` on the guard, a request from a
    client the session was not bound to is served, and
    ``on_binding_change(factors)`` is called with the names of the factors that
    changed (empty when they cannot be told). The request continues whatever
    it returns or raises.

    A session that a view cleared, or replaced with another user's, without
    calling :meth:`sign_out` ends when the request is answered: its registry
    record is removed and the audit log says so.

    ``passive_paths`` are the paths, and those below them, that a page asks by
    itself, such as one that shows how many messages are new. A request for one
    is verified like any other, but is no activity of the user: the session
    times out although the page goes on asking. A WebSocket handshake is none
    either, nor, with ``recheck_interval``, the request of an ``EventSource``:
    a page repeats both by itself whenever a connection is cut. Anybody can
    send a request that looks like the latter, so one that gets a page or data
    instead of an event stream does count.

    ``status_path`` is where a page can ask how long its session still lasts.
    The extension answers there itself, in seconds: ``{"signed_in": true,
    "idle_timeout_in": 1650, "absolute_timeout_in": 27000}``, or
    ``{"signed_in": false}``. A ``GET`` is no activity. A ``POST`` is, and
    keeps the user signed in.

    ``recheck_interval`` ends the event streams of a session when it is over.
    A stream goes on after its request was verified; with a number of seconds
    here, 20 for example, the session is looked at again when that has passed,
    at the moment it times out, and at once when something in this process
    ended it. Each look asks ``identity_resolver`` again. Nobody can interrupt
    a view that waits for something to send, so the stream ends when it has
    something, which is not sent. That applies to the responses that have no
    end of their own, those of ``live_media_types``. For a WebSocket, call
    :meth:`recheck` in its loop, with or without this option.

    The handshake of a WebSocket is accepted only for a session that a request
    or :meth:`establish` already bound. A refused one is answered with a 401,
    and audited as ``session.connection_refused``. It ends nothing: that is for
    the next request of the session.

    A page of another site gets a 403 and no WebSocket. A browser would let it
    have one, with the session of whoever looks at that page. The page has to
    be of the scheme and host that the handshake was sent to, or of one of the
    ``websocket_origins``, such as ``["https://app.example.com"]``. A client
    that sends no ``Origin`` header is no browser. On the ``exempt_paths``
    nobody asks, and with ``None`` in place of the list nowhere.
    """

    def __init__(
        self,
        guard: SessionGuard,
        *,
        identity_resolver: IdentityResolver,
        exempt_paths: Iterable[str] = (),
        login_url: str | None = None,
        on_violation: ViolationHandler | None = None,
        client_factors: FactorsResolver | None = None,
        no_store: bool = True,
        on_binding_change: BindingChangeHandler | None = None,
        clear_site_data: Iterable[str] = (),
        passive_paths: Iterable[str] = (),
        status_path: str | None = None,
        recheck_interval: int | None = None,
        live_media_types: Iterable[str] = LIVE_MEDIA_TYPES,
        websocket_origins: Iterable[str] | None = (),
    ) -> None:
        if not isinstance(guard, SessionGuard):
            raise SessionConfigurationError("guard must be a SessionGuard.")
        if not callable(identity_resolver):
            raise SessionConfigurationError("identity_resolver must be callable.")
        require_plain("identity_resolver", identity_resolver)
        for name, hook in (
            ("on_violation", on_violation),
            ("client_factors", client_factors),
            ("on_binding_change", on_binding_change),
        ):
            if hook is not None and not callable(hook):
                raise SessionConfigurationError(f"{name} must be callable.")
            require_plain(name, hook)
        if isinstance(exempt_paths, str):
            raise SessionConfigurationError("exempt_paths must be a sequence of path prefixes.")
        if login_url is not None and (not isinstance(login_url, str) or not login_url):
            raise SessionConfigurationError("login_url must be a non-empty string or None.")
        if not isinstance(no_store, bool):
            raise SessionConfigurationError("no_store must be a boolean.")
        try:
            self._clear_site_data = clear_site_data_value(clear_site_data)
        except ValueError as error:
            raise SessionConfigurationError(str(error)) from None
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
        self.passive_paths = check_passive_paths(passive_paths)
        self.status_path = check_status_path(status_path)
        self.recheck_interval = check_interval(recheck_interval)
        self.live_media_types = check_media_types(live_media_types)
        self._origins = WebSocketOrigins(websocket_origins)

    def init_app(self, app: Flask) -> None:
        """Install the check on ``app``, ahead of every other ``before_request`` function."""

        if _EXTENSION_KEY in app.extensions:
            raise SessionConfigurationError("SessionArmor is already installed on this app.")
        app.extensions[_EXTENSION_KEY] = self
        # First, so no other before_request function sees an unverified session.
        app.before_request_funcs.setdefault(None, []).insert(0, self._before_request)
        # Flask runs these from the last to the first: this one sees the session
        # as it is stored, whatever the application's own functions did to it.
        app.after_request_funcs.setdefault(None, []).insert(0, self._after_request)
        app.teardown_request(self._teardown_request)

    def context(self) -> ClientContext:
        """Read where the current request came from.

        The forwarded chain is only used when the guard's
        ``trusted_proxy_depth`` is set. Leave it at ``0`` behind Werkzeug's
        ``ProxyFix``, which already rewrites the client address. With the
        guard's ``client_ip_header``, the address that connected is used even
        behind ``ProxyFix``: the address it puts in its place comes from
        ``X-Forwarded-For``, which a client that reaches the application
        directly can write.
        """

        return self._origin(None if self.client_factors is None else self.client_factors())

    def _origin(self, factors: Mapping[str, str] | None = None) -> ClientContext:
        header = self.guard.config.client_ip_header
        secret = self.guard.config.proxy_secret_header
        remote = request.remote_addr or ""
        if header:
            original = request.environ.get("werkzeug.proxy_fix.orig")
            if isinstance(original, dict):
                peer = original.get("REMOTE_ADDR")
                remote = peer if isinstance(peer, str) else ""
        return ClientContext(
            remote_addr=remote,
            forwarded_for=",".join(request.headers.getlist("X-Forwarded-For")),
            user_agent=request.headers.get("User-Agent", ""),
            factors=factors,
            # A header sent more than once reads as a list, which the guard refuses.
            proxy_client_ip=",".join(request.headers.getlist(header)) if header else "",
            proxy_secret=",".join(request.headers.getlist(secret)) if secret else "",
        )

    def establish(
        self,
        identity: SessionIdentity,
        *,
        authentication_methods: Iterable[str] = (),
        provider: ProviderSession | None = None,
    ) -> None:
        """Bind the session to this client and identity. Call it in the login view.

        Call it after storing the signed-in user in the session. It replaces
        any earlier binding, so it also restarts the clock that ``max_age``
        measures. The response to this request publishes no trusted evidence
        yet: the next request is the first that is verified.

        ``authentication_methods`` names how the user just signed in, such as
        ``["pwd"]``: pass only what the login verified. ``provider`` says which
        sign-in at an identity provider the session comes from, so that the
        provider can end it (see :func:`signal_view`).
        """

        self.guard.establish(
            session,
            identity,
            self.context(),
            now=time.time(),
            authentication_methods=authentication_methods,
            provider=provider,
        )

    def impersonate(
        self,
        actor: SessionIdentity,
        target: SessionIdentity,
        *,
        reason: str,
        lifetime: int | None = None,
    ) -> None:
        """Turn the actor's session into a session of ``target`` that names the actor.

        Call it after your own authorization allowed it and before you store
        the user in the session, so that a refusal changes nothing::

            ext.impersonate(staff, customer, reason="ticket 4711")
            session["user_id"] = customer_id

        Evidence then names the actor (``g.session_assurance.impersonator``)
        from the next request and carries no authentication methods, and the
        session ends after ``impersonation_lifetime`` seconds or the shorter
        ``lifetime``. See :meth:`session_armor.SessionGuard.impersonate`.
        """

        self.guard.impersonate(
            session,
            actor,
            target,
            self.context(),
            reason=reason,
            lifetime=lifetime,
            now=time.time(),
        )

    def end_impersonation(self, target: SessionIdentity, actor: SessionIdentity) -> SessionVerdict:
        """Return an impersonated session to the actor it names.

        Call it before you store the actor in the session again. The verdict
        is of the actor's own session, which comes back as it was; when it is
        over in the meantime the session is cleared and ``verdict.ok`` is
        false. See :meth:`session_armor.SessionGuard.end_impersonation`.
        """

        return self.guard.end_impersonation(
            session, target, actor, self.context(), now=time.time()
        )

    def record_authentication(self, identity: SessionIdentity, methods: Iterable[str]) -> None:
        """Record that the user has just proven ``methods`` in this session.

        Call it in the view that verified them, for example after checking a
        one-time code. Requirements such as
        ``require_trusted_session(authentication_methods=["otp"])`` are met
        from the next request. SessionArmor verifies nothing about the method
        itself.

        Raises ``PermissionError`` when this request's session was not
        verified: nothing is recorded then.
        """

        assurance = g.get("session_assurance")
        if (
            not isinstance(assurance, SessionAssurance)
            or not assurance.trusted
            or assurance.subject_identifier != identity.subject
        ):
            raise PermissionError("record_authentication requires a verified session.")
        self.guard.record_authentication(
            session, identity, self.context(), methods, now=time.time()
        )

    def sign_out(self, identity: SessionIdentity) -> bool:
        """Forget this session's binding and its registry record. Call it at logout.

        Call it before clearing the session: it needs the state to find the
        record. Clearing the rest of the session is the application's job.
        The audit log says that the user signed out. Returns False when the
        registry failed and the record could not be removed: a copy of a
        cookie-held session then stays valid until it expires.
        """

        return self.guard.sign_out(session, identity, self._origin())

    def require_trusted_session(
        self,
        *,
        max_age: float | None = None,
        binding_factors: Iterable[str] = (),
        claims_bound: bool = False,
        authentication_methods: Iterable[str] = (),
        max_authentication_age: float | None = None,
        allow_impersonation: bool | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Run a view only for a session verified on this request.

        ``max_age`` adds "sudo mode": the user must have signed in within that
        many seconds. ``authentication_methods`` requires methods recorded
        with :meth:`establish` or :meth:`record_authentication`, and
        ``max_authentication_age`` that they were proven within that many
        seconds. A request with no trusted session gets ``401``; one whose
        session does not meet the extra requirements gets ``403``, whose
        description is the reason (one of
        ``session_armor.step_up.STEP_UP_REASONS``). The view does not run in
        either case.

        An impersonated session (:meth:`impersonate`) meets none of
        ``max_age``, ``authentication_methods`` and
        ``max_authentication_age``; ``allow_impersonation=False`` refuses it
        whatever else is asked, and ``True`` judges it like any session. The
        reason is then ``impersonation_not_allowed``.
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

        def decorator(view: Callable[..., Any]) -> Callable[..., Any]:
            if not callable(view):
                raise TypeError("require_trusted_session decorates a view.")

            @functools.wraps(view)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                assurance = g.get("session_assurance")
                decision = requirement.check(assurance, now=time.time())
                if not decision.passed or not isinstance(assurance, SessionAssurance):
                    reason = decision.reason or TRUSTED_SESSION_REQUIRED
                    step_up_logger.info("Step-up required: %s", reason)
                    if reason == TRUSTED_SESSION_REQUIRED:
                        abort(401)
                    # The reason names a requirement, nothing about the session.
                    abort(403, description=reason)
                return current_app.ensure_sync(view)(*args, **kwargs)

            return wrapper

        return decorator

    # -- one request -----------------------------------------------------------

    def _identity(self) -> SessionIdentity | None:
        identity = self.identity_resolver()
        if identity is not None and not isinstance(identity, SessionIdentity):
            raise SessionConfigurationError(
                "identity_resolver must return a SessionIdentity or None."
            )
        return identity

    def _is_passive(self) -> bool:
        """Whether a page sends this by itself, so that it is no activity of its user."""

        return _is_websocket() or is_passive(request.path, self.passive_paths)

    def _foreign_origin(self) -> str | None:
        """The origin of the page that asks for a WebSocket, if it is of another site."""

        headers = request.headers
        return self._origins.foreign(
            headers.getlist("Origin"), request.scheme, headers.getlist("Host")
        )

    def _opens_events(self) -> bool:
        """Whether an ``EventSource`` sends this, as far as the request says."""

        return self.recheck_interval is not None and opens_events(
            request.method, request.headers.get("Accept", "")
        )

    def _before_request(self) -> Response | None:
        environ = request.environ

        def mapping() -> Mapping[str, object] | None:
            # A proxy: in a request inside this one it is another session.
            return session if has_request_context() and request.environ is environ else None

        watch = Watch(mapping)
        outer = {name: g.get(name) for name in _ON_G if name in g} if watch.nested else {}
        kept = _Kept(watch, outer)
        if _is_websocket():
            kept.handshake = _state(session)
        setattr(request, _KEPT, kept)
        setattr(g, _VERIFIED_FLAG, False)
        g.session_assurance = SessionAssurance.unverified("not_evaluated")
        handshake = kept.handshake is not None
        asks = not handshake and self.status_path is not None and request.path == self.status_path
        if asks and request.method not in STATUS_METHODS:
            return current_app.response_class(
                status=405, headers={"Allow": ", ".join(STATUS_METHODS)}
            )
        if not asks and path_is_exempt(request.path, self.exempt_paths):
            g.session_assurance = SessionAssurance.unverified("exempt_path")
            return None
        # Before the session is verified, so that nothing which ends it later is missed.
        since = calls()
        identity = self._identity()
        origin = self._foreign_origin() if handshake else None
        if identity is None:
            if origin is not None:
                g.session_assurance = SessionAssurance.unverified(FOREIGN_ORIGIN)
                return current_app.response_class(status=403)
            g.session_assurance = SessionAssurance.unverified("unauthenticated")
            return self._status(None) if asks else None
        first_use = not self.guard.has_state(session)
        client = self.context()
        # To ask at the status path is no activity, and to POST there is one.
        passive = request.method != "POST" if asks else self._is_passive()
        events = not asks and not passive and self._opens_events()
        now = time.time()
        if handshake:
            # Its answer is that of the WebSocket, which stores no cookie.
            verdict = self.guard.evaluate_handshake(
                session, identity, client, foreign_origin=origin, now=now
            )
        else:
            verdict = self.guard.evaluate(
                session, identity, client, now=now, passive=passive or events
            )
        g.session_assurance = verdict.assurance
        if verdict.violation is None:
            setattr(g, _VERIFIED_FLAG, True)
            kept.served = _Served(
                identity,
                client,
                verdict.assurance,
                session.get("_sa_nonce"),
                first_use,
                since,
                events,
            )
            if verdict.binding_changed and self.on_binding_change is not None:
                try:
                    self.on_binding_change(verdict.changed_factors)
                except Exception:
                    logger.exception("SessionArmor binding-change hook failed")
            if not asks:
                return None
            return self._status(
                self.guard.time_left(verdict.assurance, now=verdict.assurance.verified_at)
            )
        if handshake:
            return current_app.response_class(status=401 if origin is None else 403)
        answer = self._violation_response(verdict.violation)
        return self._cleared(self._status(None)) if asks else answer

    def _teardown_request(self, _error: BaseException | None) -> None:
        kept = getattr(request, _KEPT, None)
        if isinstance(kept, _Kept):
            kept.watch.close()
            if kept.watch.ended:
                # A registry has seen to it when the record went. A session that
                # is only stored on the server is gone from there now.
                recheck(kept.watch.ended)
            for name, value in kept.outer.items():
                setattr(g, name, value)

    def _after_request(self, response: FlaskResponse) -> FlaskResponse:
        kept = getattr(request, _KEPT, None)
        if isinstance(kept, _Kept):
            self.guard._end_dropped(kept.watch, self._origin)
            if kept.handshake is not None:
                self._store_nothing_old(kept.handshake)
            # Not the answer of a sign-in, which is no more verified than that
            # of one that came without a session.
            if kept.served is not None and session.get("_sa_nonce") == kept.served.nonce:
                self._after_serving(response, kept.served, nested=kept.watch.nested)
        if not g.get(_VERIFIED_FLAG, False):
            return response
        if self.no_store:
            response.headers.setdefault("Cache-Control", "private, no-store")
        if self._clear_site_data is not None and "_sa_version" not in session:
            # The request arrived with a verified session and leaves without one.
            response.headers.setdefault("Clear-Site-Data", self._clear_site_data)
        return response

    @staticmethod
    def _store_nothing_old(handshake: Mapping[str, object]) -> None:
        """A WebSocket is over, and its request has the session as it was at the
        handshake, however long ago that is. An extension that keeps sessions on
        the server stores that now: one that was signed out would be back, and
        with one that goes on, what was done to it since would be undone.

        ``handshake`` is SessionArmor's part of the session as it was then.
        """

        if session.get("_sa_nonce") != handshake.get("_sa_nonce"):
            # The application signed somebody in or out over the WebSocket.
            return
        app: Flask = current_app._get_current_object()  # type: ignore[attr-defined]
        try:
            found = app.session_interface.open_session(
                app,
                request._get_current_object(),  # type: ignore[attr-defined]
            )
        except Exception:
            logger.warning("SessionArmor could not look for a WebSocket's session", exc_info=True)
            return
        stored = {} if found is None else dict(found)
        if stored.get("_sa_nonce") != handshake.get("_sa_nonce") or not session.modified:
            if stored != dict(session):
                session.clear()
                session.update(stored)
        elif _state(session) == handshake:
            # The application has put something of its own in it.
            session.update(_state(stored))

    def _after_serving(self, response: FlaskResponse, served: _Served, *, nested: bool) -> None:
        content_type = response.headers.get("Content-Type", "")
        if served.events and not got_events(response.status_code, content_type):
            self.guard._was_used(session, served.identity, served.client, time.time())
        if (
            self.recheck_interval is not None
            and response.is_streamed
            and media_type(content_type) in self.live_media_types
        ):
            self._end_with_session(response, served, self.recheck_interval, nested=nested)

    # -- after the request -----------------------------------------------------

    def _look(self, asked: _Asked) -> tuple[SessionVerdict, float | None]:
        """Verify the session of a request as it is stored now, and when it
        times out if nobody uses it before. It changes nothing."""

        with _asked_again(asked.app, asked.environ):
            stored = dict(session)
            nonce = stored.get("_sa_nonce")
            if nonce != asked.held.get("_sa_nonce") and not (nonce is None and asked.first_use):
                # Signed out, expired, or another session has taken its place.
                return _refused("session_ended"), None
            identity = self._identity()
            if identity is None:
                return _refused("unauthenticated"), None
            # A session that the browser holds is here as it was sent with the
            # request, and knows nothing of what was done to it since.
            latest = stored if _last_used(stored) >= _last_used(asked.held) else asked.held
            return self.guard._recheck(latest, identity, asked.client, time.time())

    def recheck(self) -> SessionVerdict:
        """Verify the session of this request again, as it is stored now.

        For what goes on after its request was verified, or never was: in the
        loop of a WebSocket, and in the handlers of Flask-SocketIO, for which
        Flask calls no ``before_request`` function::

            @sock.route("/ws/chat")
            def chat(ws):
                message = None
                while armor.recheck().ok:
                    if message is not None:
                        ws.send(answer(message))
                    message = ws.receive(timeout=20)
                ws.close(3000, "Session ended.")

        ``identity_resolver`` is asked again, with an empty ``flask.g``. If
        ``verdict.ok`` is true, ``flask.g.session_assurance`` is evidence of
        this moment. Otherwise the session is over, or nobody is signed in,
        and ``verdict.violation`` says why. Close the connection then: the
        next request ends the session.

        Nothing is changed, the audit log says nothing, and it is no activity
        of the user. A failure of the check itself is
        ``session_evaluation_error``.
        """

        kept = getattr(request, _KEPT, None)
        served = kept.served if isinstance(kept, _Kept) else None
        asked = self._asked(served)
        try:
            verdict, _until = self._look(asked)
        except SessionConfigurationError:
            raise
        except Exception:
            logger.warning(CHECK_FAILED, exc_info=True)
            verdict = _refused(FAILED)
        g.session_assurance = verdict.assurance
        return verdict

    def _asked(self, served: _Served | None) -> _Asked:
        """The current request, to be looked at again now or later."""

        return _Asked(
            current_app._get_current_object(),  # type: ignore[attr-defined]
            request.environ,
            self.context() if served is None else served.client,
            dict(session),
            served is not None and served.first_use,
        )

    def _end_with_session(
        self, response: FlaskResponse, served: _Served, interval: int, *, nested: bool
    ) -> None:
        """Have a response end when the session of its request is over."""

        asked = self._asked(served)
        rests_on = {*self.guard._rests_on(session, served.identity), str(served.nonce)}
        # A generator that streams with its context goes on reading the evidence
        # there. What a request inside another one has is that of the other.
        shown = None if nested else g._get_current_object()

        def publish(assurance: SessionAssurance) -> None:
            if shown is not None:
                shown.session_assurance = assurance

        def look() -> Found:
            verdict, until = self._look(asked)
            if verdict.ok:
                publish(verdict.assurance)
            return Found(verdict.violation, until)

        def closed(reason: str) -> None:
            publish(SessionAssurance.unverified(reason))
            # For an audit log that is written to the application's database.
            with _context(asked.app.app_context):
                self.guard._audit_closed(served.assurance, asked.client, reason, "stream")

        def start() -> Plan[Found]:
            return Plan(
                Opened(rests_on, interval, since=served.since),
                look,
                closed,
                self.guard._times_out(served.assurance),
            )

        response.response = parts_until_over(response.response, start)

    @staticmethod
    def _status(left: TimeLeft | None) -> Response:
        """What a page is told that asks how long its session still lasts."""

        response = jsonify(page_status(left))
        response.headers["Cache-Control"] = "private, no-store"
        return response

    def _cleared(self, response: Response) -> Response:
        if self._clear_site_data is not None:
            response.headers.setdefault("Clear-Site-Data", self._clear_site_data)
        return response

    def _violation_response(self, reason: str) -> Response:
        if self.on_violation is not None:
            try:
                custom = self.on_violation(reason)
            except Exception:
                logger.exception("SessionArmor violation hook failed")
            else:
                if isinstance(custom, Response):
                    return self._cleared(custom)
                if custom is not None:
                    logger.error("SessionArmor ignored an invalid violation-hook response")
        if self.login_url is not None:
            return self._cleared(redirect(self.login_url, code=303))
        return self._cleared(
            current_app.response_class(
                '{"detail":"Session terminated."}\n', status=401, mimetype="application/json"
            )
        )


def signal_view(receiver: ReceiverOrChooser) -> Callable[..., Response]:
    """A view that answers an identity provider's requests with ``receiver``::

        app.add_url_rule(
            "/oidc/logout",
            view_func=signal_view(BackChannelLogout(guard, issuer=..., ...)),
        )

    It answers ``POST`` only. Pass a function instead to pick the receiver for
    each request, such as the one for a customer's own provider: it is called
    with the URL's arguments, and returns ``None`` for one it does not know
    (404). If the application checks CSRF tokens on every ``POST``, exempt the
    view: the request comes from a server, and its token is its proof.
    """

    _check_receiver(receiver)

    def view(**arguments: Any) -> Response:
        chosen = receiver if isinstance(receiver, SignalReceiver) else receiver(**arguments)
        if chosen is None:
            abort(404)
        length = request.content_length
        if length is not None and length <= MAX_SIGNAL_BYTES:
            body = request.get_data()
        else:
            # One byte more than is allowed says enough.
            body = request.stream.read(MAX_SIGNAL_BYTES + 1)
        if not body and request.form:
            # Something read the form before this view did, and took the body.
            body = urlencode(list(request.form.items(multi=True))).encode("ascii")
        answer = chosen.handle(
            request.headers.get("Content-Type"),
            body,
            authorization=request.headers.get("Authorization"),
        )
        return FlaskResponse(answer.body, status=answer.status, headers=dict(answer.headers))

    view.__name__ = _view_name(receiver)
    view.methods = ("POST",)  # type: ignore[attr-defined]  # read by add_url_rule
    return view
