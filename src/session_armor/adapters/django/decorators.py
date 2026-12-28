"""View decorators that require more of the session than being signed in."""

from __future__ import annotations

import functools
import logging
import time
from collections.abc import Callable, Iterable
from inspect import isawaitable, iscoroutinefunction
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from django.conf import settings
from django.http import HttpResponseForbidden, HttpResponseRedirect, QueryDict
from django.http.response import HttpResponseBase
from django.shortcuts import resolve_url

from ...authentication import method_names
from ...decisions import GateDecision
from ...exceptions import SessionConfigurationError
from ...step_up import IMPERSONATION_NOT_ALLOWED, STEP_UP_BY_AUTHENTICATION, StepUpRequirement

logger = logging.getLogger("session_armor.step_up")
_SAFE_METHODS = frozenset({"GET", "HEAD"})
# django.contrib.auth's name for it. Not imported from there: its views need
# the auth app's models, and this module loads while apps are still loading.
REDIRECT_FIELD_NAME = "next"

StepUpHandler = Callable[[Any, GateDecision], HttpResponseBase]


def _login_redirect(request: Any, login_url: str | None, field: str | None) -> HttpResponseBase:
    target = resolve_url(login_url or settings.LOGIN_URL)
    if field:
        parts = urlsplit(target)
        query = QueryDict(parts.query, mutable=True)
        # The request's own path and query: never a client-supplied destination.
        query[field] = request.get_full_path()
        target = urlunsplit(parts._replace(query=query.urlencode(safe="/")))
    return HttpResponseRedirect(target)


def require_trusted_session(
    *,
    max_age: float | None = None,
    binding_factors: Iterable[str] = (),
    claims_bound: bool = False,
    on_fail: StepUpHandler | None = None,
    login_url: str | None = None,
    redirect_field_name: str | None = REDIRECT_FIELD_NAME,
    authentication_methods: Iterable[str] = (),
    max_authentication_age: float | None = None,
    step_up_url: str | None = None,
    allow_impersonation: bool | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Run a view only for a session SessionArmor verified on this request.

    ``max_age`` adds "sudo mode": the user must have logged in within that many
    seconds, or is sent to log in again. It measures from when the session was
    established, so connect ``SessionSecurityMiddleware.establish_on_login`` to
    ``user_logged_in``; without it a second login does not restart the clock.

    A request that does not qualify never reaches the view. By default a GET or
    HEAD is redirected to the login page and returns to the same URL afterwards;
    any other method gets ``403``, because its body cannot be replayed after a
    login. ``on_fail(request, decision)`` replaces both; ``decision.reason`` is
    one of ``session_armor.step_up.STEP_UP_REASONS``.

    ``authentication_methods`` requires methods the session has proven, as
    recorded by ``establish()`` or ``record_authentication()``, and
    ``max_authentication_age`` that they were proven within that many seconds.
    A user who is signed in clears these by proving the method again, so a GET
    or HEAD that fails only them is redirected to ``step_up_url`` when one is
    given (a view of yours that verifies the method and calls
    ``record_authentication()``), and to the login page otherwise.

    An impersonated session (``sessions.impersonate()``) meets none of
    ``max_age``, ``authentication_methods`` and ``max_authentication_age``:
    the user did not authenticate in it. ``allow_impersonation=False`` refuses
    it for this view whatever else is asked, and ``True`` judges it like any
    session. A refused impersonator gets ``403`` for every method, since there
    is nothing they could do at a login page.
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
    if step_up_url is not None and (not isinstance(step_up_url, str) or not step_up_url):
        raise SessionConfigurationError("step_up_url must be a non-empty string or None.")
    if on_fail is not None and not callable(on_fail):
        raise SessionConfigurationError("on_fail must be callable.")
    if login_url is not None and (not isinstance(login_url, str) or not login_url):
        raise SessionConfigurationError("login_url must be a non-empty string or None.")
    if redirect_field_name is not None and (
        not isinstance(redirect_field_name, str) or not redirect_field_name
    ):
        raise SessionConfigurationError("redirect_field_name must be a non-empty string or None.")

    def refusal(request: Any) -> HttpResponseBase | None:
        decision = requirement.check(getattr(request, "session_assurance", None), now=time.time())
        if decision.passed:
            return None
        logger.info("Step-up required: %s", decision.reason)
        if on_fail is not None:
            response = on_fail(request, decision)
            if not isinstance(response, HttpResponseBase):
                if isawaitable(response):
                    close = getattr(response, "close", None)
                    if callable(close):
                        close()
                # A handler that returns nothing must never let the view run.
                raise SessionConfigurationError("on_fail must return an HttpResponse.")
            return response
        if decision.reason == IMPERSONATION_NOT_ALLOWED:
            return HttpResponseForbidden(
                "Not available while impersonating.", content_type="text/plain"
            )
        by_authentication = decision.reason in STEP_UP_BY_AUTHENTICATION
        if getattr(request, "method", None) in _SAFE_METHODS:
            target = step_up_url if by_authentication and step_up_url else login_url
            return _login_redirect(request, target, redirect_field_name)
        return HttpResponseForbidden(
            "Additional authentication required."
            if by_authentication
            else "Recent sign-in required.",
            content_type="text/plain",
        )

    def decorator(view: Callable[..., Any]) -> Callable[..., Any]:
        if not callable(view):
            raise TypeError("require_trusted_session decorates a view.")
        if iscoroutinefunction(view):

            @functools.wraps(view)
            async def async_wrapper(request: Any, *args: Any, **kwargs: Any) -> Any:
                refused = refusal(request)
                if refused is not None:
                    return refused
                return await view(request, *args, **kwargs)

            return async_wrapper

        @functools.wraps(view)
        def wrapper(request: Any, *args: Any, **kwargs: Any) -> Any:
            refused = refusal(request)
            if refused is not None:
                return refused
            return view(request, *args, **kwargs)

        return wrapper

    return decorator
