"""Test helpers for projects that use the Django adapter.

For tests only. Application code must not import this module.
"""

from __future__ import annotations

from typing import Any

from django.conf import settings
from django.contrib.auth import get_backends, login
from django.http import HttpRequest

from .session import SessionSecurityMiddleware

__all__ = ["force_login"]


def force_login(
    client: Any,
    user: Any,
    *,
    backend: str | None = None,
    remote_addr: str = "127.0.0.1",
    user_agent: str = "",
    middleware: type[SessionSecurityMiddleware] = SessionSecurityMiddleware,
    authentication_methods: Any = None,
) -> None:
    """Sign ``user`` in on a Django test client and bind the session, as a real sign-in does.

    Django's own ``client.force_login()`` and ``client.login()`` sign in with a
    request that has no client address, so SessionArmor cannot bind the session,
    and with ``SESSION_ARMOR_REQUIRE_ESTABLISH`` the next request is refused
    with ``session_not_established``. This helper signs in with a request from
    ``remote_addr`` and ``user_agent`` and establishes the session for it.

    The defaults match what the test client sends: ``127.0.0.1`` and no
    User-Agent. If your client sends a User-Agent header, pass the same value.
    Pass your subclass as ``middleware`` if ``MIDDLEWARE`` lists one.
    ``authentication_methods`` names how the user signed in (``["pwd"]``,
    ``["pwd", "otp"]``) for views that require a method; without it the
    middleware's ``get_authentication_methods()`` is asked.
    """

    if backend is None:
        for candidate in get_backends():
            if hasattr(candidate, "get_user"):
                backend = f"{candidate.__module__}.{candidate.__class__.__name__}"
                break
    request = HttpRequest()
    request.META["REMOTE_ADDR"] = remote_addr
    if user_agent:
        request.META["HTTP_USER_AGENT"] = user_agent
    request.session = client.session
    user.backend = backend
    login(request, user, backend)
    # Bind here as well, so the helper does not depend on the receiver for
    # user_logged_in being connected. A second binding replaces the first.
    middleware(lambda _request: None).establish(  # type: ignore[arg-type,return-value]
        request, user, authentication_methods=authentication_methods
    )
    request.session.save()
    name = settings.SESSION_COOKIE_NAME
    client.cookies[name] = request.session.session_key
    client.cookies[name].update(
        {
            "max-age": None,
            "path": "/",
            "domain": settings.SESSION_COOKIE_DOMAIN,
            "secure": settings.SESSION_COOKIE_SECURE or None,
            "expires": None,
        }
    )
