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
import random
import time
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from typing import Any, NamedTuple

from ._connections import Opened
from .exceptions import SessionConfigurationError

logger = logging.getLogger("session_armor.session")

#: What a check that failed says, in place of why the session is over.
FAILED = "session_evaluation_error"
#: The code for "policy violation" of RFC 6455, and the words that go with it.
#: They tell the client that its session is over and not why.
CLOSE_CODE = 1008
CLOSE_REASON = "Session ended."
# How often in a row a session that cannot be checked is given another chance.
_CHANCES = 1
# How long a check may take, in seconds, before it counts as failed.
_PATIENCE = 10
# A clock that runs a little ahead of the event loop's must not make it spin.
_SHORTEST_PAUSE = 0.05
# How long whoever listens for the end of a response has to stop it, in
# seconds, before the end is an error of whoever goes on sending.
_LAST_PART = 1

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


class Found(NamedTuple):
    """What a look at a session found."""

    #: Why it is over, or ``None``.
    violation: str | None
    #: The moment it times out if nobody uses it until then.
    until: float | None = None


# -- looking again -----------------------------------------------------------------------------


class Plan(NamedTuple):
    """How a connection is looked after."""

    opened: Opened
    #: Looks at the session again. Whatever it raises is a check that failed.
    look: Callable[[], Awaitable[Found]]
    #: Records that the connection is closed, and why.
    closed: Callable[[str], object]
    #: When the session times out, as far as is known when the connection opens.
    until: float | None


def _release(waiter: asyncio.Future[None], _done: object = None) -> None:
    if not waiter.done():
        waiter.set_result(None)


class _Watcher:
    """Looks at the session of one connection until it is over, then calls ``end``."""

    def __init__(self, plan: Plan, end: Callable[[str], Awaitable[None]]) -> None:
        self._plan = plan
        self._end = end
        self._loop = asyncio.get_running_loop()
        self._resting: asyncio.Future[None] | None = None
        self._looking: asyncio.Future[Found] | None = None
        plan.opened.on_wake(lambda: self._loop.call_soon_threadsafe(self._rouse))
        self.task = self._loop.create_task(self._run())

    def tasks(self) -> list[asyncio.Future[Any]]:
        """What is still running, for whoever has to stop it."""

        running: list[asyncio.Future[Any]] = [self.task]
        if self._looking is not None:
            running.append(self._looking)
        return running

    def _rouse(self, _looked: object = None) -> None:
        if self._resting is not None:
            _release(self._resting)

    async def _rest(self, until: float | None) -> None:
        # Not all at the same moment: many clients come back together when a
        # server has been restarted. Nothing secret depends on the number.
        pause = self._plan.opened.interval * random.uniform(0.8, 1.0)  # nosec B311
        if until is not None:
            pause = min(pause, until - time.time())
        self._resting = self._loop.create_future()
        timer = self._loop.call_later(max(pause, _SHORTEST_PAUSE), _release, self._resting)
        try:
            if not self._plan.opened.woken:
                await self._resting
        finally:
            timer.cancel()
            self._resting = None

    async def _look(self) -> Found:
        """What a look finds, or that the check failed: also when it takes too long."""

        if self._looking is None:
            self._looking = asyncio.ensure_future(self._plan.look())
            # If it took too long, its answer is still of use when it comes.
            self._looking.add_done_callback(self._rouse)
        else:
            # It took too long. It began before whatever made this look
            # necessary, so another one follows at once.
            self._plan.opened.woken = True
        done, _ = await asyncio.wait({self._looking}, timeout=_PATIENCE)
        if not done:
            logger.warning(
                "SessionArmor has waited %d seconds for the check of an open connection's session",
                _PATIENCE,
            )
            return Found(FAILED)
        looked, self._looking = self._looking, None
        error = asyncio.CancelledError() if looked.cancelled() else looked.exception()
        if error is None:
            return looked.result()
        logger.warning(
            "SessionArmor could not check the session of an open connection", exc_info=error
        )
        return Found(FAILED)

    async def _until_over(self) -> str:
        until, chances = self._plan.until, _CHANCES
        while True:
            await self._rest(until)
            self._plan.opened.woken = False
            violation, until = await self._look()
            if violation is None:
                chances = _CHANCES
            elif violation == FAILED and chances:
                # One failure may be a database that is being restarted.
                chances -= 1
            else:
                return violation

    async def _run(self) -> None:
        try:
            violation = await self._until_over()
        except Exception:
            # Nobody would look at the connection any more.
            logger.exception("SessionArmor could not go on checking an open connection")
            violation = FAILED
        if self._looking is not None:
            # Whatever it finds, it is too late.
            self._looking.cancel()
        try:
            await self._end(violation)
        except Exception:
            logger.exception("SessionArmor could not close a connection whose session is over")


# -- ASGI --------------------------------------------------------------------------------------


class _Live:
    """What an application is given in place of the server's ``receive`` and ``send``.

    When the session is over, the application is told that the client is gone:
    it knows what to do then. The server is told to close the connection.
    """

    #: With what the server is told.
    _closing: Message

    def __init__(self, receive: Receive, send: Send, plan: Plan) -> None:
        self._server_receive = receive
        self._server_send = send
        self._plan = plan
        self._loop = asyncio.get_running_loop()
        #: Whether the session is over, and the connection with it.
        self.over = False
        self._closed = False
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
        try:
            self._plan.closed(violation)
        finally:
            await self._close()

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
    """A WebSocket. It is watched from the moment the application accepts it."""

    _closing = {"type": "websocket.close", "code": CLOSE_CODE, "reason": CLOSE_REASON}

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
        plan: Plan,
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
