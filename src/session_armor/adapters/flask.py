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
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any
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
    is_passive,
    page_status,
)
from .._primitives import clear_site_data_value, path_is_exempt, require_plain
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


@dataclass(slots=True)
class _Kept:
    """What the adapter keeps on a request. ``g`` is no place for it: a request
    that a view makes to its own application shares that with the view's."""

    watch: Watch
    #: For such a request: what ``g`` says about the one that goes on after it.
    outer: dict[str, object]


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
    times out although the page goes on asking.

    ``status_path`` is where a page can ask how long its session still lasts.
    The extension answers there itself, in seconds: ``{"signed_in": true,
    "idle_timeout_in": 1650, "absolute_timeout_in": 27000}``, or
    ``{"signed_in": false}``. A ``GET`` is no activity. A ``POST`` is, and
    keeps the user signed in.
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

    def _before_request(self) -> Response | None:
        environ = request.environ

        def mapping() -> Mapping[str, object] | None:
            # A proxy: in a request inside this one it is another session.
            return session if has_request_context() and request.environ is environ else None

        watch = Watch(mapping)
        outer = {name: g.get(name) for name in _ON_G if name in g} if watch.nested else {}
        setattr(request, _KEPT, _Kept(watch, outer))
        setattr(g, _VERIFIED_FLAG, False)
        g.session_assurance = SessionAssurance.unverified("not_evaluated")
        asks = self.status_path is not None and request.path == self.status_path
        if asks and request.method not in STATUS_METHODS:
            return current_app.response_class(
                status=405, headers={"Allow": ", ".join(STATUS_METHODS)}
            )
        if not asks and path_is_exempt(request.path, self.exempt_paths):
            g.session_assurance = SessionAssurance.unverified("exempt_path")
            return None
        identity = self.identity_resolver()
        if identity is None:
            g.session_assurance = SessionAssurance.unverified("unauthenticated")
            return self._status(None) if asks else None
        if not isinstance(identity, SessionIdentity):
            raise SessionConfigurationError(
                "identity_resolver must return a SessionIdentity or None."
            )
        verdict = self.guard.evaluate(
            session,
            identity,
            self.context(),
            now=time.time(),
            # To ask at the status path is no activity, and to POST there is one.
            passive=(
                request.method != "POST" if asks else is_passive(request.path, self.passive_paths)
            ),
        )
        g.session_assurance = verdict.assurance
        if verdict.violation is None:
            setattr(g, _VERIFIED_FLAG, True)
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
        answer = self._violation_response(verdict.violation)
        return self._cleared(self._status(None)) if asks else answer

    def _teardown_request(self, _error: BaseException | None) -> None:
        kept = getattr(request, _KEPT, None)
        if isinstance(kept, _Kept):
            kept.watch.close()
            for name, value in kept.outer.items():
                setattr(g, name, value)

    def _after_request(self, response: FlaskResponse) -> FlaskResponse:
        kept = getattr(request, _KEPT, None)
        if isinstance(kept, _Kept):
            self.guard._end_dropped(kept.watch, self._origin)
        if not g.get(_VERIFIED_FLAG, False):
            return response
        if self.no_store:
            response.headers.setdefault("Cache-Control", "private, no-store")
        if self._clear_site_data is not None and "_sa_version" not in session:
            # The request arrived with a verified session and leaves without one.
            response.headers.setdefault("Clear-Site-Data", self._clear_site_data)
        return response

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
