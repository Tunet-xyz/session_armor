"""A view for the sign-outs an identity provider orders."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from django.db import connections, transaction
from django.http import HttpResponse, HttpResponseNotAllowed
from django.http.request import UnreadablePostError

from ...identity_provider import (
    MAX_SIGNAL_BYTES,
    ReceiverOrChooser,
    SignalReceiver,
    _check_receiver,
    _view_name,
)

__all__ = ["signal_view"]


def signal_view(receiver: ReceiverOrChooser) -> Callable[..., HttpResponse]:
    """A view that answers an identity provider's requests with ``receiver``::

        from session_armor.adapters.django import sessions, signal_view
        from session_armor.identity_provider import BackChannelLogout

        urlpatterns = [
            path("oidc/logout/", signal_view(BackChannelLogout(sessions, issuer=..., ...))),
        ]

    It answers ``POST`` only. Pass a function instead to pick the receiver for
    each request, such as the one for a customer's own provider: it is called
    with the request and the URL's arguments, and returns ``None`` for one it
    does not know (404).

    The request comes from a server: the view is exempt from Django's CSRF
    check and from ``LoginRequiredMiddleware``, because its token is its proof.
    It is not wrapped in a transaction (``ATOMIC_REQUESTS``): what a signal
    ended stays ended, and other requests see it at once.
    """

    _check_receiver(receiver)

    def view(request: Any, *args: Any, **kwargs: Any) -> HttpResponse:
        if request.method != "POST":
            return HttpResponseNotAllowed(["POST"])
        chosen = (
            receiver
            if isinstance(receiver, SignalReceiver)
            else receiver(request, *args, **kwargs)
        )
        if chosen is None:
            return HttpResponse(status=404)
        try:
            # One byte more than is allowed says enough.
            body = request.read(MAX_SIGNAL_BYTES + 1)
        except UnreadablePostError:
            return HttpResponse(status=400)
        answer = chosen.handle(
            request.META.get("CONTENT_TYPE"),
            body,
            authorization=request.META.get("HTTP_AUTHORIZATION"),
        )
        return HttpResponse(answer.body, status=answer.status, headers=dict(answer.headers))

    view.__name__ = view.__qualname__ = _view_name(receiver)
    view.csrf_exempt = True  # type: ignore[attr-defined]
    # What login_not_required() sets, which Django 4.2 does not have.
    view.login_required = False  # type: ignore[attr-defined]
    for alias in connections:
        view = transaction.non_atomic_requests(using=alias)(view)
    return view
