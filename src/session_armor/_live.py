"""Connections that stay open, and the end of the sessions they were opened with.

A WebSocket or an event stream is verified when it is opened, and can go on
for hours. A request is verified each time; what is sent over such a connection
rests on that one look, although the user may have signed out since, been
signed out by an administrator, or gone home. So its session is looked at
again: at an interval, at the moment it times out, and at once when something
in this process ended it. When it is over, so is the connection.

This module knows no framework and no session. An adapter tells it how to look,
and what to record when a connection is closed. It needs asyncio.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import sys
import weakref
from collections.abc import AsyncIterable, Awaitable, Callable, Mapping, MutableMapping
from inspect import isawaitable
from typing import Any, cast

from ._connections import CHECK_FAILED, FAILED, Found, Plan, Schedule
from .exceptions import SessionConfigurationError

logger = logging.getLogger("session_armor.session")

#: The code that IANA has registered for "Unauthorized", and the words that go
#: with it. They tell the client that its session is over and not why. A code
#: below 3000 would be one for the server alone: daphne refuses to send it.
CLOSE_CODE = 3000
CLOSE_REASON = "Session ended."
CLOSING_FAILED = "SessionArmor could not close a connection whose session is over"
# How long a check may take, in seconds, before it counts as failed.
_PATIENCE = 10
# How long whoever listens for the end of a response has to stop it, in
# seconds, before the end is an error of whoever goes on sending.
_LAST_PART = 1
# The same for a WebSocket whose application may finish what it is doing, and
# how long each message takes it then: sending without end must not keep the
# event loop busy.
_LAST_MESSAGES = 10
_LATE_MESSAGE = 0.01

Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]


class ConnectionOver(OSError):
    """The application sends to a connection that was closed because its session ended.

    ASGI asks for an ``OSError`` where the connection is gone.
    """


def require_asyncio() -> None:
    """Refuse an event loop that this module cannot use."""

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        raise SessionConfigurationError(
            "Open connections are checked on asyncio only: run the server on it, or "
            "leave recheck_interval out."
        ) from None


# -- looking again -----------------------------------------------------------------------------


class _Looker:
    """Looks at the session of one connection, with one look at a time."""

    def __init__(self, plan: Plan[Awaitable[Found]], answered: Callable[[], None]) -> None:
        self.schedule = Schedule(plan)
        #: The look that is running.
        self.running: asyncio.Future[Found] | None = None
        self._plan = plan
        self._answered = answered

    async def look(self) -> str | None:
        """Why the connection has to be closed, or ``None`` until the next look."""

        self.schedule.begin()
        return self.schedule.judge(await self._find())

    async def _find(self) -> Found:
        """What a look finds, or that the check failed: also when it takes too long."""

        if self.running is None:
            self.running = asyncio.ensure_future(self._plan.look())
            # If it took too long, its answer is still of use when it comes.
            self.running.add_done_callback(lambda _looked: self._answered())
        else:
            # It took too long. It began before whatever made this look
            # necessary, so another one follows at once.
            self._plan.opened.woken = True
        done, _ = await asyncio.wait({self.running}, timeout=_PATIENCE)
        if not done:
            logger.warning(
                "SessionArmor has waited %d seconds for the check of an open connection's session",
                _PATIENCE,
            )
            return Found(FAILED)
        looked, self.running = self.running, None
        error = asyncio.CancelledError() if looked.cancelled() else looked.exception()
        if error is None:
            return looked.result()
        logger.warning(CHECK_FAILED, exc_info=error)
        return Found(FAILED)


def _release(waiter: asyncio.Future[None], _done: object = None) -> None:
    if not waiter.done():
        waiter.set_result(None)


class _Watcher:
    """Looks at the session of one connection until it is over, then calls ``end``."""

    def __init__(self, plan: Plan[Awaitable[Found]], end: Callable[[str], Awaitable[None]]) -> None:
        self._end = end
        self._loop = asyncio.get_running_loop()
        self._resting: asyncio.Future[None] | None = None
        self._looker = _Looker(plan, self._rouse)
        plan.opened.on_wake(lambda: self._loop.call_soon_threadsafe(self._rouse))
        self.task = self._loop.create_task(self._run())

    def tasks(self) -> list[asyncio.Future[Any]]:
        """What is still running, for whoever has to stop it."""

        looking = self._looker.running
        return [self.task] if looking is None else [self.task, looking]

    def _rouse(self) -> None:
        if self._resting is not None:
            _release(self._resting)

    async def _rest(self) -> None:
        pause = self._looker.schedule.pause()
        if not pause:
            return
        self._resting = self._loop.create_future()
        timer = self._loop.call_later(pause, _release, self._resting)
        try:
            await self._resting
        finally:
            timer.cancel()
            self._resting = None

    async def _until_over(self) -> str:
        while True:
            await self._rest()
            violation = await self._looker.look()
            if violation is not None:
                return violation

    async def _run(self) -> None:
        try:
            violation = await self._until_over()
        except Exception:
            # Nobody would look at the connection any more.
            logger.exception("SessionArmor could not go on checking an open connection")
            violation = FAILED
        if self._looker.running is not None:
            # Whatever it finds, it is too late.
            self._looker.running.cancel()
        try:
            await self._end(violation)
        except Exception:
            logger.exception(CLOSING_FAILED)


# -- an asynchronous iterator ------------------------------------------------------------------

_NOTHING = object()


def _weakly(method: Callable[[], object]) -> Callable[[], None]:
    """Calls ``method`` as long as its object is in use, and does not keep it in use."""

    reference = weakref.WeakMethod(method)

    def call() -> None:
        alive = reference()
        if alive is not None:
            alive()

    return call


def _cancel_requests(task: asyncio.Task[Any]) -> int:
    if sys.version_info >= (3, 11):
        return task.cancelling()
    # It does not count them. Two at the same moment look like one.
    return 0


class LiveParts:
    """The parts of a response that goes on, until its session is over.

    For a framework that sends what an asynchronous iterator gives it. When
    the session is over there are no more parts. The application's own
    iterator learns of it as it does when the client goes away: it is
    cancelled while it waits for something to send, in the task it runs in.
    ``start`` is called when the first part is asked for.

    Nothing happens while nobody asks for one. A reader may go without a word,
    and no connection is recorded as closed that was gone before.
    """

    def __init__(
        self, parts: AsyncIterable[Any], start: Callable[[], Plan[Awaitable[Found]]]
    ) -> None:
        self._parts = aiter(parts)
        self._start = start
        self._plan: Plan[Awaitable[Found]] | None = None
        self._violation: str | None = None
        self._closing: object = None
        self._done = False
        # The task that waits for a part, and whether it was stopped from here.
        self._reader: asyncio.Task[Any] | None = None
        self._stopped = False
        self._timer: asyncio.TimerHandle | None = None
        self._looking: asyncio.Task[str | None] | None = None

    def __aiter__(self) -> LiveParts:
        return self

    async def __anext__(self) -> Any:
        if self._done:
            raise StopAsyncIteration
        part = _NOTHING
        try:
            if self._violation is None:
                part = await self._next_part()
            else:
                # It was found while the last part was being sent.
                self._close()
        finally:
            if part is _NOTHING or self._violation is not None:
                self._finish()
        if self._violation is not None:
            await self._clean_up()
        elif part is not _NOTHING:
            return part
        raise StopAsyncIteration

    async def aclose(self) -> None:
        """For a reader that wants no more parts."""

        self._finish()
        await self._clean_up()

    def close(self) -> None:
        """The response is done with. From any thread."""

        if self._plan is None or self._done:
            self._done = True
            return
        self._done = True
        self._plan.opened.close()
        try:
            self._loop.call_soon_threadsafe(self._finish)
        except RuntimeError:
            # The event loop is closed, with all that it was to do.
            logger.debug("SessionArmor found an event loop already closed", exc_info=True)

    async def _next_part(self) -> Any:
        """The application's next part, or ``_NOTHING`` when there is none or
        the session is over."""

        if self._plan is None:
            self._begin()
        elif self._loop is not asyncio.get_running_loop():
            raise RuntimeError("The parts of a response belong to one event loop.")
        if self._looking is None and not self._looker.schedule.pause():
            # A look became due while nobody asked, perhaps long ago: a slow
            # client keeps its reader waiting. No part is sent before it.
            await asyncio.wait({self._look()})
            if self._violation is not None:
                self._close()
                return _NOTHING
        reader = cast("asyncio.Task[Any]", asyncio.current_task())
        before = _cancel_requests(reader)
        self._reader, self._stopped = reader, False
        if self._timer is None:
            self._check()
        try:
            return await self._parts.__anext__()
        except StopAsyncIteration:
            return _NOTHING
        except asyncio.CancelledError:
            if not self._stopped or _cancel_requests(reader) > before + 1:
                # The client has gone, or the server is being stopped.
                raise
            return _NOTHING
        finally:
            self._reader = None
            if self._stopped and sys.version_info >= (3, 11):
                reader.uncancel()

    def _begin(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._plan = self._start()
        self._looker = _Looker(self._plan, _weakly(self._check))
        self._plan.opened.on_wake(_weakly(self._wake))
        weakref.finalize(self, self._plan.opened.close).atexit = False

    def _wake(self) -> None:
        self._loop.call_soon_threadsafe(self._check)

    def _check(self) -> None:
        """While somebody waits for a part: look at the session if that is due,
        or see to it that this is called again when it is."""

        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._reader is None or self._looking is not None or self._violation is not None:
            return
        pause = self._looker.schedule.pause()
        if pause:
            self._timer = self._loop.call_later(pause, _weakly(self._check))
        else:
            self._look()

    def _look(self) -> asyncio.Task[str | None]:
        self._looking = self._loop.create_task(self._looker.look())
        self._looking.add_done_callback(self._looked)
        return self._looking

    def _looked(self, looking: asyncio.Task[str | None]) -> None:
        self._looking = None
        if looking.cancelled():
            return
        error = looking.exception()
        if error is not None:
            # Nobody would look at the connection any more.
            logger.error("SessionArmor could not go on checking a response", exc_info=error)
        self._violation = FAILED if error is not None else looking.result()
        if self._violation is None:
            self._check()
        elif self._reader is not None:
            self._close()
            self._stopped = True
            self._reader.cancel()

    def _close(self) -> None:
        """Record that the connection is closed. The rest follows at once."""

        try:
            self._closing = cast(Any, self._plan).closed(self._violation)
        except Exception:
            logger.exception(CLOSING_FAILED)

    def _finish(self) -> None:
        """No more parts are asked for."""

        self._done = True
        if self._plan is None:
            return
        self._plan.opened.close()
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        for looking in (self._looking, self._looker.running):
            if looking is not None:
                looking.cancel()

    async def _clean_up(self) -> None:
        try:
            if isawaitable(self._closing):
                await self._closing
        except Exception:
            logger.exception(CLOSING_FAILED)
        aclose = getattr(self._parts, "aclose", None)
        if aclose is not None:
            await aclose()


# -- ASGI --------------------------------------------------------------------------------------


class _Live:
    """What an application is given in place of the server's ``receive`` and ``send``.

    When the session is over, the application is told that the client is gone:
    it knows what to do then. The server is told to close the connection.
    """

    #: With what the server is told.
    _closing: Message

    def __init__(self, receive: Receive, send: Send, plan: Plan[Awaitable[Found]]) -> None:
        self._server_receive = receive
        self._server_send = send
        self._plan = plan
        self._loop = asyncio.get_running_loop()
        #: Whether the session is over, and the connection with it.
        self.over = False
        self._closed = False
        # Whether the application is done with it.
        self._served = False
        self._watcher: _Watcher | None = None
        # A message that is on its way to an application that stopped waiting.
        self._arriving: list[asyncio.Future[Message]] = []
        self._waiting: set[asyncio.Future[None]] = set()

    async def serve(
        self,
        application: Callable[[Receive, Send], Awaitable[None]],
        gone: tuple[type[Exception], ...],
    ) -> None:
        """Run the application. ``gone`` are the exceptions with which a
        framework says that the client has disconnected: after the end of the
        session they are no error."""

        try:
            await application(self.receive, self.send)
        except Exception as error:
            if not self.over or not _is_only(error, (ConnectionOver, *gone)):
                raise
        finally:
            await self._finish()

    async def receive(self) -> Message:
        raise NotImplementedError

    async def send(self, message: Message) -> None:
        raise NotImplementedError

    def _gone(self) -> Message:
        """What the application receives when the client is gone."""

        raise NotImplementedError

    async def _close(self) -> None:
        """Have the server close the connection."""

        if self._closed:
            return
        self._closed = True
        try:
            # A copy: a middleware may write to the message.
            await self._server_send({**self._closing})
        except OSError:
            # The client was faster.
            logger.debug("SessionArmor found a connection already closed", exc_info=True)

    def _watch(self) -> None:
        if self._watcher is None:
            self._watcher = _Watcher(self._plan, self._end)

    def _unwatch(self) -> None:
        """The connection ends by itself. Not called once ``over`` is set."""

        if self._watcher is not None:
            for task in self._watcher.tasks():
                task.cancel()

    async def _end(self, violation: str) -> None:
        self.over = True
        for waiter in self._waiting:
            _release(waiter)
        recording = None
        try:
            recording = self._plan.closed(violation)
        finally:
            await self._close()
        if isawaitable(recording):
            await recording

    async def _receive_or_end(self) -> Message:
        """The server's next message, or that the connection is gone."""

        if self.over:
            return self._gone()
        arriving = (
            self._arriving.pop()
            if self._arriving
            else asyncio.ensure_future(self._server_receive())
        )
        if not arriving.done():
            waiter = self._loop.create_future()
            self._waiting.add(waiter)
            release = functools.partial(_release, waiter)
            arriving.add_done_callback(release)
            try:
                await waiter
            except asyncio.CancelledError:
                # The application waited for something else as well. The
                # message is there when it asks again.
                self._arriving.append(arriving)
                if self._served:
                    # It stopped waiting only when it had returned.
                    arriving.cancel()
                raise
            finally:
                self._waiting.discard(waiter)
                arriving.remove_done_callback(release)
        if self.over:
            self._arriving.append(arriving)
            return self._gone()
        return arriving.result()

    async def _finish(self) -> None:
        """The application is done with the connection."""

        self._served = True
        self._plan.opened.close()
        running: list[asyncio.Future[Any]] = list(self._arriving)
        for task in running:
            task.cancel()
        if self._watcher is not None:
            watching = self._watcher.tasks()
            if not self.over:
                for task in watching:
                    task.cancel()
            running += watching
        if running:
            # Also when it is the watcher that ends the connection right now.
            await asyncio.wait(running)
            for task in running:
                if not task.cancelled():
                    task.exception()


class LiveSocket(_Live):
    """A WebSocket. It is watched from the moment the application accepts it.

    With ``lenient`` what the application sends after the end is dropped for a
    while, and an error only later. That is for one that is told of the end
    when it has finished what it is doing, and would be torn out of it by an
    error without having cleaned up. Without, the first message is an error:
    an application that only sends has no other way to notice.
    """

    _closing = {"type": "websocket.close", "code": CLOSE_CODE, "reason": CLOSE_REASON}

    def __init__(
        self,
        receive: Receive,
        send: Send,
        plan: Plan[Awaitable[Found]],
        *,
        lenient: bool = False,
    ) -> None:
        super().__init__(receive, send, plan)
        self._lenient = lenient
        #: Until when it is no error to send, once the session is over.
        self._late_until = 0.0

    async def _end(self, violation: str) -> None:
        if self._lenient:
            self._late_until = self._loop.time() + _LAST_MESSAGES
        await super()._end(violation)

    async def _close(self) -> None:
        try:
            await super()._close()
        except Exception:
            # It has to be closed, whatever the server has against the code.
            logger.warning(
                "SessionArmor closes a WebSocket without saying why, because the server "
                "does not send code %d",
                CLOSE_CODE,
                exc_info=True,
            )
            await self._server_send({"type": "websocket.close"})

    async def receive(self) -> Message:
        message = await self._receive_or_end()
        if message["type"] == "websocket.disconnect" and not self.over:
            self._unwatch()
        return message

    async def send(self, message: Message) -> None:
        kind = message["type"]
        if self.over:
            if kind == "websocket.close":
                return
            if self._loop.time() < self._late_until:
                await asyncio.sleep(_LATE_MESSAGE)
                return
            raise ConnectionOver("The session of this connection is over.")
        if kind == "websocket.close":
            self._unwatch()
        await self._server_send(message)
        if kind == "websocket.accept":
            self._watch()

    def _gone(self) -> Message:
        return {"type": "websocket.disconnect", "code": CLOSE_CODE, "reason": CLOSE_REASON}


class LiveStream(_Live):
    """An HTTP request. Its response is watched if ``endless`` says so of its start.

    To the application it follows version 2.3 of ASGI's HTTP specification, in
    which a disconnect is something to listen for. See :func:`listening`.
    """

    _closing = {"type": "http.response.body", "body": b"", "more_body": False}

    def __init__(
        self,
        receive: Receive,
        send: Send,
        plan: Plan[Awaitable[Found]],
        *,
        endless: Callable[[Message], bool],
    ) -> None:
        super().__init__(receive, send, plan)
        self._endless = endless
        self._body_received = False
        self._sending = 0
        self._late = False

    async def receive(self) -> Message:
        if self._body_received or self._watcher is not None:
            return await self._receive_or_end()
        # The body of the request comes first, and no response has started.
        message = await self._server_receive()
        if message["type"] != "http.request" or not message.get("more_body", False):
            self._body_received = True
        return self._gone() if self.over else message

    async def send(self, message: Message) -> None:
        kind = message["type"]
        last = kind == "http.response.body" and not message.get("more_body", False)
        if self.over:
            if last:
                return
            if not self._late:
                # It was on its way. Whoever made it goes back to work, is
                # stopped there, and can clean up: a generator that is stopped
                # while its part is being sent has to wait for Python to do it.
                self._late = True
                return
            await asyncio.sleep(_LAST_PART)
            raise ConnectionOver("The session of this connection is over.")
        if last:
            self._unwatch()
        self._sending += 1
        try:
            await self._server_send(message)
        finally:
            self._sending -= 1
        if self.over:
            await self._close()
        elif kind == "http.response.start" and self._endless(message):
            self._watch()

    def _gone(self) -> Message:
        return {"type": "http.disconnect"}

    async def _close(self) -> None:
        # Not in the middle of a part that is being sent: then after it.
        if not self._sending:
            await super()._close()

    async def _finish(self) -> None:
        await super()._finish()
        if self.over:
            # The application stopped in the middle of a part.
            await self._close()


def listening(asgi: Mapping[str, Any]) -> dict[str, Any]:
    """``scope["asgi"]`` for an application behind :class:`LiveStream`.

    From version 2.4 on a framework may wait for an error when it next sends,
    and not listen for a disconnect. A stream that has nothing to send would
    not learn that it is over, and some servers let the client's next request
    wait until the application is done with this one.
    """

    try:
        version = tuple(map(int, str(asgi["spec_version"]).split(".")))
    except (KeyError, ValueError):
        version = (2, 0)
    return {**asgi, "spec_version": "2.3"} if version > (2, 3) else dict(asgi)


def _is_only(error: BaseException, kinds: tuple[type[Exception], ...]) -> bool:
    """Whether ``error`` is one of ``kinds``, or a group of nothing else."""

    inner = getattr(error, "exceptions", None)
    if isinstance(inner, tuple) and inner:
        return all(_is_only(each, kinds) for each in inner)
    return isinstance(error, kinds)
