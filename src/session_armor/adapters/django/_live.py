"""Responses of Django that end with the session of their request.

The middleware verifies a session when a request arrives, and the answer can
be a stream that goes on for hours. What is here has the session looked at
again while such an answer is being sent, as :mod:`session_armor._connections`
describes: in the thread of the request where a server has one for each, and
beside the event loop with an ASGI server.
"""

from __future__ import annotations

import asyncio
import contextvars
import functools
import os
from collections.abc import Awaitable, Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar

from django.conf import settings
from django.contrib.sessions.backends.base import SessionBase
from django.contrib.sessions.backends.signed_cookies import SessionStore as SignedCookies
from django.db import connections

from ..._connections import (
    LIVE_MEDIA_TYPES,
    Found,
    Opened,
    Plan,
    check_interval,
    check_media_types,
    media_type,
    parts_until_over,
)
from ..._live import LiveParts
from ...assurance import SessionAssurance

if TYPE_CHECKING:
    from .session import SessionSecurityMiddleware

_Result = TypeVar("_Result")
# On a response that already ends with its session: a middleware can be
# listed twice, or call another one.
_WATCHED = "_session_armor_watched"
# Sessions are looked at in threads of their own. Each may open a database
# connection, so there are few of them, however many streams there are.
_THREADS = 4


def _new_pool() -> None:
    global _pool
    _pool = ThreadPoolExecutor(_THREADS, thread_name_prefix="session-armor")


_pool: ThreadPoolExecutor
_new_pool()
if hasattr(os, "register_at_fork"):
    # A forked process has the pool of its parent without the threads.
    os.register_at_fork(after_in_child=_new_pool)


def recheck_interval() -> int | None:
    name = "SESSION_ARMOR_RECHECK_INTERVAL"
    return check_interval(getattr(settings, name, None), name)


def live_media_types() -> frozenset[str]:
    name = "SESSION_ARMOR_LIVE_MEDIA_TYPES"
    return check_media_types(getattr(settings, name, LIVE_MEDIA_TYPES), name)


# -- a session as it is stored now -------------------------------------------------------------


class StoredSession(SessionBase):
    """What is stored of a session, to look at. Nothing done to it is stored.

    Django's ``get_user()`` can give a session another key, or flush it. That
    is for the next request to do, whose answer can tell the browser.
    """

    #: Whether the browser holds the data. Then this is what it sent with the
    #: request, and knows nothing of what the session did since.
    held_by_client = False

    def __init__(self, data: dict[str, Any], session_key: str | None) -> None:
        super().__init__(session_key)
        self.update(data)

    def load(self) -> dict[str, Any]:
        return {}

    def exists(self, session_key: str) -> bool:
        return False

    def create(self) -> None:
        pass

    def save(self, must_create: bool = False) -> None:
        pass

    def delete(self, session_key: str | None = None) -> None:
        pass


def as_stored(request: Any, *, just_loaded: bool = False) -> Any:
    """A copy of a request that holds its session as it is stored now.

    With ``just_loaded`` that is what the request has.
    """

    session = request.session
    key = getattr(session, "session_key", None)
    # Not type(session): it can be a wrapper that loads the session when it is used.
    stored = session if key is None or just_loaded else session.__class__(key)
    copy = StoredSession(dict(stored.items()), key)
    copy.held_by_client = key is None or isinstance(stored, SignedCookies)
    # copy.copy() leaves things out that a request cannot be pickled with.
    asked = request.__class__.__new__(request.__class__)
    asked.__dict__.update(request.__dict__)
    for remembered in ("_cached_user", "_acached_user"):
        asked.__dict__.pop(remembered, None)
    asked.session = copy
    return asked


# -- connections -------------------------------------------------------------------------------


@contextmanager
def _database_connections_as_they_are() -> Iterator[None]:
    """Leave each database connection of this thread open or closed, as it was.

    An application that streams for long may have closed its own, so that the
    database has one connection less to keep.
    """

    before = {each.alias for each in _connected()}
    try:
        yield
    finally:
        for each in _connected():
            if each.alias not in before or (
                # The next look, and the application, must not run into the
                # same broken connection. Django replaces one between requests.
                each.errors_occurred and not each.in_atomic_block and not each.is_usable()
            ):
                each.close()


def _connected() -> list[Any]:
    return [each for each in connections.all(initialized_only=True) if each.connection is not None]


def with_usable_connections(work: Callable[[], _Result]) -> _Result:
    """Do it outside of a request, for which Django would look after the
    database connections of the thread."""

    _close_old_connections()
    try:
        return work()
    finally:
        _close_old_connections()


def _close_old_connections() -> None:
    """What Django does between two requests, except in a transaction.

    That is of a ``TestCase``, or of the code that waits for this. Django's own
    function would close the connection under it, save with SQLite.
    """

    for each in connections.all(initialized_only=True):
        if not each.in_atomic_block:
            each.close_if_unusable_or_obsolete()


def _beside(work: Callable[[], _Result]) -> Awaitable[_Result]:
    """Do it where it can wait for the database without keeping others waiting.

    Not in the thread that Django has for the request: the application may be
    waiting there for something to send.
    """

    context = contextvars.copy_context()
    return asyncio.get_running_loop().run_in_executor(
        _pool, context.run, with_usable_connections, work
    )


@dataclass(frozen=True, slots=True)
class LiveConnection:
    """A connection that stays open after its request was verified."""

    middleware: SessionSecurityMiddleware
    request: Any
    #: What it is, for the audit log: ``stream`` or ``websocket``.
    kind: str
    #: The evidence it was opened with.
    opened_with: SessionAssurance
    #: Whose sessions it rests on.
    subjects: Iterable[str]
    interval: int
    #: When its session times out, as far as is known now.
    until: float
    #: What ``_connections.calls()`` returned before the session was verified.
    since: int

    def look(self) -> tuple[Found, SessionAssurance | None]:
        return self.middleware._look_again(self.request, self.opened_with)

    def publish(self, assurance: SessionAssurance) -> None:
        self.request.session_assurance = assurance

    def record(self, reason: str) -> None:
        self.middleware._audit_closed(self.request, self.opened_with, reason, self.kind)

    def _opened(self) -> Opened:
        return Opened(self.subjects, self.interval, since=self.since)

    def plan(self) -> Plan[Found]:
        """For a server that keeps a thread for each request."""

        def look() -> Found:
            with _database_connections_as_they_are():
                found, assurance = self.look()
            if assurance is not None:
                self.publish(assurance)
            return found

        def closed(reason: str) -> None:
            self.publish(SessionAssurance.unverified(reason))
            with _database_connections_as_they_are():
                self.record(reason)

        return Plan(self._opened(), look, closed, self.until)

    def plan_beside(self) -> Plan[Awaitable[Found]]:
        """For an event loop."""

        async def look() -> Found:
            found, assurance = await _beside(self.look)
            if assurance is not None:
                self.publish(assurance)
            return found

        def closed(reason: str) -> Awaitable[None]:
            self.publish(SessionAssurance.unverified(reason))
            return _beside(functools.partial(self.record, reason))

        return Plan(self._opened(), look, closed, self.until)


def goes_on(response: Any) -> bool:
    """Whether a response has no end of its own, and nothing ends it yet."""

    return (
        bool(getattr(response, "streaming", False))
        and not getattr(response, _WATCHED, False)
        and media_type(str(response.get("Content-Type", ""))) in live_media_types()
    )


def end_with_session(response: Any, connection: LiveConnection) -> None:
    """Have a response end when the session of its request is over."""

    setattr(response, _WATCHED, True)
    # What ``streaming_content`` returns refers to the response, which would
    # refer to it: when a client goes away in the middle of a part, the
    # application's generator would be left for the garbage collector to close.
    parts = getattr(response, "_iterator", None)
    if parts is None:
        parts = response.streaming_content
    if getattr(response, "is_async", False):
        response.streaming_content = LiveParts(parts, connection.plan_beside)
    else:
        response.streaming_content = parts_until_over(parts, connection.plan)
