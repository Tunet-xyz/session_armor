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

from ...decisions import GateDecision
from ...exceptions import SessionConfigurationError
from ...step_up import StepUpRequirement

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
    """

    requirement = StepUpRequirement(
        max_age=max_age, binding_factors=frozenset(binding_factors), claims_bound=claims_bound
    )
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
        if getattr(request, "method", None) in _SAFE_METHODS:
            return _login_redirect(request, login_url, redirect_field_name)
        return HttpResponseForbidden("Recent sign-in required.", content_type="text/plain")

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
