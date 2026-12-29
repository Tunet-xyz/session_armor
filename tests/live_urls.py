"""URLs of a site that sends event streams, for the tests of open connections."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterable, Iterator
from typing import Any

from django.contrib.auth import login, logout
from django.http import HttpResponse, StreamingHttpResponse
from django.urls import path

from session_armor.adapters.django import SessionSecurityMiddleware, sessions
from session_armor.adapters.django.decorators import require_trusted_session
from tests import lifecycle_urls

EVENTS = "text/event-stream"
HELLO = b"data: hello\n\n"


class Feed:
    """What the site has to send, and what became of the generator that sends it."""

    def __init__(self) -> None:
        self.parts: asyncio.Queue[Any] = asyncio.Queue()
        #: For :func:`listed`.
        self.listed: list[Any] = [HELLO]
        self.log: list[str] = []
        self.request: Any = None

    async def stream(self, request: Any) -> AsyncIterator[Any]:
        self.request = request
        try:
            yield HELLO
            while (part := await self.parts.get()) is not None:
                yield part
        except asyncio.CancelledError:
            self.log.append("cancelled")
            raise
        finally:
            self.log.append("cleaned up")


#: Set by each test.
feed: Any = None


def listed(request: Any, parts: Iterable[Any]) -> Iterator[Any]:
    """The same for a server with a thread for each request: a part can be a
    function, which is called when it is its turn."""

    feed.request = request
    try:
        for part in parts:
            yield part() if callable(part) else part
    finally:
        feed.log.append("cleaned up")


def events(request):
    response = StreamingHttpResponse(feed.stream(request), content_type=EVENTS)
    if "type" in request.GET:
        response.headers["Content-Type"] = request.GET["type"]
    return response


async def asynchronous_events(request):
    return StreamingHttpResponse(feed.stream(request), content_type=EVENTS)


def listed_events(request):
    return StreamingHttpResponse(listed(request, feed.listed), content_type=EVENTS)


def whole(request):
    """Of the same type, and complete."""

    return HttpResponse(HELLO, content_type=EVENTS)


def sign_in_and_tell(request, username):
    """As a site does whose pages take every answer as a short event stream."""

    login(request, lifecycle_urls.find(username), backend=lifecycle_urls.BACKEND)
    return listed_events(request)


def sign_out_and_tell(request):
    logout(request)
    return listed_events(request)


def step_up_and_tell(request):
    sessions.record_authentication(request, ["otp"])
    return listed_events(request)


class Watching(SessionSecurityMiddleware):
    """A second one, below the first."""


urlpatterns = [
    *lifecycle_urls.urlpatterns,
    path("events/", events),
    path("trusted-events/", require_trusted_session()(events)),
    path("asynchronous-events/", asynchronous_events),
    path("listed-events/", listed_events),
    path("whole/", whole),
    path("sign-in-and-tell/<str:username>/", sign_in_and_tell),
    path("sign-out-and-tell/", sign_out_and_tell),
    path("step-up-and-tell/", step_up_and_tell),
    path("open/events/", events),
]
