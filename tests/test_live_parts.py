"""The parts of a response that goes on, for frameworks that iterate over them."""

from __future__ import annotations

import asyncio
import gc
import logging
import os
import sys
import threading
import time
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from typing import Any

import pytest

from session_armor import _connections, _live
from session_armor._connections import FAILED, Found, Opened, Plan, parts_until_over
from session_armor._live import LiveParts

#: Longer than any test takes: what happens before is not the interval's doing.
LONG = 3_600


class Session:
    """One user's session, and what became of the connection that rests on it."""

    def __init__(self, subject: str = "alice", interval: int = LONG) -> None:
        self.subject = subject
        self.interval = interval
        #: What a look finds, or raises.
        self.found: Any = Found(None)
        self.looks = 0
        self.closed: list[str] = []
        self.until: float | None = None
        self.since: int | None = None
        #: Whether recording the end is something to wait for.
        self.recorded: asyncio.Event | None = None

    def end(self, reason: str = "session_ended") -> None:
        """As whoever ends a session does."""

        self.found = Found(reason)
        _connections.recheck((self.subject,))

    def look(self) -> Found:
        self.looks += 1
        if isinstance(self.found, BaseException):
            raise self.found
        return self.found

    def plan(self) -> Plan[Found]:
        return Plan(
            Opened((self.subject,), self.interval, since=self.since),
            self.look,
            self.closed.append,
            self.until,
        )

    def awaited_plan(self) -> Plan[Awaitable[Found]]:
        async def look() -> Found:
            await asyncio.sleep(0)
            return self.look()

        def closed(reason: str) -> Awaitable[None] | None:
            self.closed.append(reason)
            if self.recorded is None:
                return None

            async def record() -> None:
                await asyncio.sleep(0.01)
                assert self.recorded is not None
                self.recorded.set()

            return record()

        return Plan(
            Opened((self.subject,), self.interval, since=self.since), look, closed, self.until
        )


@pytest.fixture(autouse=True)
def nothing_is_left_behind() -> Iterator[None]:
    yield
    gc.collect()
    _connections.recheck(())
    assert _connections._open == {}


# --- without asyncio --------------------------------------------------------------------------


class Feed:
    """An application's generator that can be watched."""

    def __init__(self, *parts: Any) -> None:
        self.parts = list(parts)
        self.asked = 0
        self.closed = 0

    def __iter__(self) -> Feed:
        return self

    def __next__(self) -> Any:
        self.asked += 1
        if not self.parts:
            raise StopIteration
        part = self.parts.pop(0)
        if callable(part):
            part = part()
        return part

    def close(self) -> None:
        self.closed += 1


def test_the_parts_come_as_they_are_while_the_session_goes_on() -> None:
    session, feed = Session(), Feed(b"1", "2", b"3")

    assert list(parts_until_over(feed, session.plan)) == [b"1", "2", b"3"]

    assert session.looks == 0
    assert session.closed == []
    assert feed.closed == 1


def test_a_part_that_is_ready_after_the_end_is_not_sent() -> None:
    session = Session()
    feed = Feed(b"1", lambda: session.end() or b"2", b"3")

    assert list(parts_until_over(feed, session.plan)) == [b"1"]

    assert session.looks == 1
    assert session.closed == ["session_ended"]
    assert (feed.asked, feed.closed) == (2, 1)


def test_a_part_goes_out_after_a_look_that_finds_the_session_in_order() -> None:
    session = Session()

    def woken() -> bytes:
        _connections.recheck((session.subject,))
        return b"2"

    assert list(parts_until_over(Feed(b"1", woken, b"3"), session.plan)) == [b"1", b"2", b"3"]
    assert session.looks == 1


def test_a_session_is_looked_at_when_the_interval_has_passed(monkeypatch) -> None:
    clock = [1_000.0]
    monkeypatch.setattr(_connections.time, "monotonic", lambda: clock[0])
    session = Session(interval=100)

    def after(seconds: float) -> Callable[[], bytes]:
        def part() -> bytes:
            clock[0] += seconds
            return b"."

        return part

    feed = Feed(after(49), after(51), after(79), after(21), after(1), after(100))
    looks = []
    for _part in parts_until_over(feed, session.plan):
        looks.append(session.looks)

    # The first between 50 and 100 seconds after the connection was opened,
    # and each of the others between 80 and 100 seconds after the last one.
    assert looks == [0, 1, 1, 2, 2, 3]


def test_a_look_that_was_asked_for_and_fails_is_made_again_soon(monkeypatch) -> None:
    clock = [1_000.0]
    monkeypatch.setattr(_connections.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(_connections.time, "time", lambda: clock[0])
    session = Session(interval=1_000)
    session.found = RuntimeError("no database")

    def after(seconds: float, asked: bool = False) -> Callable[[], bytes]:
        def part() -> bytes:
            clock[0] += seconds
            if asked:
                _connections.recheck((session.subject,))
            return b"."

        return part

    looks = []
    for _part in parts_until_over(Feed(after(1, True), after(4), after(2), after(9)), session.plan):
        looks.append((clock[0], session.looks))

    assert looks == [(1_001.0, 1), (1_005.0, 1)]
    assert session.closed == [FAILED]


def test_a_session_is_looked_at_when_it_times_out(monkeypatch) -> None:
    clock = [1_000.0]
    monkeypatch.setattr(_connections.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(_connections.time, "time", lambda: clock[0])
    session = Session(interval=100)
    session.until = 1_010.0

    def late() -> bytes:
        clock[0] = 1_010.5
        session.found = Found("idle_timeout")
        return b"2"

    assert list(parts_until_over(Feed(b"1", late), session.plan)) == [b"1"]
    assert session.closed == ["idle_timeout"]


def test_the_first_look_comes_at_once_if_a_session_ended_since_the_request_came() -> None:
    session = Session()
    session.since = _connections.calls()
    # Of anybody: whose, a connection that is not open yet cannot be asked.
    _connections.recheck(("bob",))
    session.found = Found("session_ended")

    assert list(parts_until_over(Feed(b"1"), session.plan)) == []

    assert session.closed == ["session_ended"]


def test_no_look_comes_early_if_nothing_ended() -> None:
    session = Session()
    session.since = _connections.calls()

    assert list(parts_until_over(Feed(b"1"), session.plan)) == [b"1"]

    assert session.looks == 0


def test_one_look_that_fails_is_forgiven(caplog) -> None:
    session = Session()
    session.found = RuntimeError("no database")

    def again() -> bytes:
        _connections.recheck((session.subject,))
        return b"."

    parts = parts_until_over(Feed(again, again, again), session.plan)

    assert next(parts) == b"."
    assert session.closed == []
    assert list(parts) == []
    assert session.closed == [FAILED]
    failures = [item for item in caplog.records if item.name == "session_armor.session"]
    assert [item.getMessage() for item in failures] == [_connections.CHECK_FAILED] * 2
    assert all(item.levelno == logging.WARNING and item.exc_info for item in failures)


def test_failures_with_a_good_look_between_them_are_forgiven_each() -> None:
    session = Session()

    def failing() -> bytes:
        session.found = RuntimeError("no database")
        _connections.recheck((session.subject,))
        return b"."

    def fine() -> bytes:
        session.found = Found(None)
        _connections.recheck((session.subject,))
        return b"."

    assert len(list(parts_until_over(Feed(*[failing, fine] * 4), session.plan))) == 8
    assert session.closed == []


def test_a_reader_that_stops_closes_everything() -> None:
    session, feed = Session(), Feed(b"1", b"2")
    parts = parts_until_over(feed, session.plan)
    assert next(parts) == b"1"
    assert "alice" in _connections._open

    parts.close()  # type: ignore[attr-defined]

    assert _connections._open == {}
    assert feed.closed == 1
    assert session.closed == []


def test_nothing_begins_before_the_first_part_is_asked_for() -> None:
    session, feed = Session(), Feed(b"1")

    parts = parts_until_over(feed, session.plan)

    assert _connections._open == {}
    parts.close()  # type: ignore[attr-defined]
    assert feed.asked == 0


def test_the_application_is_closed_also_if_nobody_asked_for_a_part() -> None:
    # The answer to a HEAD request, for one.
    session, feed = Session(), Feed(b"1")

    parts_until_over(feed, session.plan).close()  # type: ignore[attr-defined]

    assert (feed.asked, feed.closed) == (0, 1)
    assert session.looks == 0


def test_parts_that_cannot_be_closed_are_fine() -> None:
    assert list(parts_until_over([b"1", b"2"], Session().plan)) == [b"1", b"2"]


def test_an_error_of_the_application_passes_through() -> None:
    session = Session()

    def broken() -> bytes:
        raise ValueError("a fault of the application")

    parts = parts_until_over(Feed(b"1", broken), session.plan)

    assert next(parts) == b"1"
    with pytest.raises(ValueError, match="a fault of the application"):
        next(parts)
    assert session.closed == []


# --- what is open -----------------------------------------------------------------------------


def test_every_call_for_a_look_changes_the_number() -> None:
    before = _connections.calls()

    _connections.recheck(())

    assert _connections.calls() != before


def test_a_connection_can_be_closed_while_the_same_thread_looks_for_connections() -> None:
    """Python may drop an abandoned connection at any moment."""

    first, second = Opened(("alice",), LONG), Opened(("alice",), LONG)

    with _connections._lock:
        first.close()
        # It is still there, until somebody has the lock.
        assert _connections._open == {"alice": {first, second}}

    assert _connections.recheck(("alice",)) == 1
    assert not first.woken
    assert second.woken
    second.close()
    second.close()


def test_a_connection_that_is_closed_wakes_nobody() -> None:
    calls: list[str] = []
    opened = Opened(("alice",), LONG)
    opened.on_wake(lambda: calls.append("woken"))
    assert _connections.recheck(("alice", "bob")) == 1
    opened.close()

    assert _connections.recheck(("alice",)) == 0
    assert calls == ["woken"]


def test_a_connection_that_rests_on_two_subjects_is_counted_once() -> None:
    opened = Opened(("alice", "support"), LONG)

    assert _connections.recheck(("support", "alice")) == 1
    assert _connections.recheck(("support",)) == 1

    opened.close()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="processes are not forked here")
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_a_forked_process_has_no_connections_and_no_lock_of_its_parent() -> None:
    opened = Opened(("alice",), LONG)
    held, done = threading.Event(), threading.Event()

    def hold() -> None:
        with _connections._lock:
            held.set()
            done.wait(20)

    holder = threading.Thread(target=hold)
    holder.start()
    held.wait(20)
    child = os.fork()
    if not child:  # pragma: no cover - another process
        code = 1
        try:
            code = 0 if _connections.recheck(("alice",)) == 0 and not _connections._open else 2
        finally:
            os._exit(code)
    done.set()
    holder.join(20)
    deadline = time.monotonic() + 20
    found = (0, 0)
    while found[0] == 0 and time.monotonic() < deadline:
        found = os.waitpid(child, os.WNOHANG)
        time.sleep(0.01)
    if found[0] == 0:
        os.kill(child, 9)
        os.waitpid(child, 0)
    assert found == (child, 0)
    assert _connections.recheck(("alice",)) == 1
    opened.close()


# --- with asyncio -----------------------------------------------------------------------------


def run(scenario: Callable[[], Awaitable[None]]) -> None:
    async def scene() -> None:
        await asyncio.wait_for(scenario(), 20)
        await asyncio.sleep(0)
        others = asyncio.all_tasks() - {asyncio.current_task()}
        assert not others, others

    asyncio.run(scene())


class Source:
    """An application's asynchronous generator, and what happened to it."""

    def __init__(self) -> None:
        self.queue: asyncio.Queue[Any] = asyncio.Queue()
        self.log: list[str] = []
        self.task: asyncio.Task[Any] | None = None

    async def parts(self) -> AsyncIterator[Any]:
        self.task = asyncio.current_task()
        try:
            while True:
                part = await self.queue.get()
                if part is None:
                    return
                yield part
        except asyncio.CancelledError:
            self.log.append("cancelled")
            raise
        finally:
            assert asyncio.current_task() is self.task
            self.log.append("cleaned up")

    def put(self, *parts: Any) -> None:
        for part in parts:
            self.queue.put_nowait(part)


async def until(true: Callable[[], bool]) -> None:
    while not true():
        await asyncio.sleep(0.001)


def test_parts_come_as_they_are_from_an_asynchronous_iterator() -> None:
    async def scenario() -> None:
        session, source = Session(), Source()
        source.put(b"1", "2", b"3", None)

        assert [part async for part in LiveParts(source.parts(), session.awaited_plan)] == [
            b"1",
            "2",
            b"3",
        ]

        assert session.looks == 0
        assert session.closed == []
        assert source.log == ["cleaned up"]

    run(scenario)


def test_the_end_of_the_session_reaches_an_application_that_waits() -> None:
    async def scenario() -> None:
        session, source = Session(), Source()
        source.put(b"1")
        parts = LiveParts(source.parts(), session.awaited_plan)
        received = []

        async def read() -> str:
            async for part in parts:
                received.append(part)
            # The task is as it was: whoever stopped it has taken that back.
            await asyncio.sleep(0)
            return "read to the end"

        reader = asyncio.ensure_future(read())
        await until(lambda: received == [b"1"] and "alice" in _connections._open)
        await asyncio.sleep(0.02)

        session.end()

        assert await reader == "read to the end"
        assert received == [b"1"]
        assert session.closed == ["session_ended"]
        assert source.log == ["cancelled", "cleaned up"]
        if sys.version_info >= (3, 11):
            assert reader.cancelling() == 0

    run(scenario)


def test_the_connection_is_recorded_as_closed_before_the_application_is_done() -> None:
    async def scenario() -> None:
        session = Session()
        session.recorded = asyncio.Event()
        waiting, order = asyncio.Event(), []

        async def slow() -> AsyncIterator[bytes]:
            try:
                waiting.set()
                await asyncio.sleep(LONG)
                yield b"never"
            finally:
                order.append(list(session.closed))
                await asyncio.sleep(0.02)
                order.append("cleaned up")

        parts = LiveParts(slow(), session.awaited_plan)
        reader = asyncio.ensure_future(anext(parts, "no more"))
        await waiting.wait()

        session.end()

        assert await reader == "no more"
        assert order == [["session_ended"], "cleaned up"]
        assert session.recorded.is_set()

    run(scenario)


def test_the_end_between_two_parts_is_seen_when_the_next_is_asked_for() -> None:
    async def scenario() -> None:
        session, source = Session(), Source()
        source.put(b"1", b"2")
        parts = LiveParts(source.parts(), session.awaited_plan)
        assert await anext(parts) == b"1"

        session.end()
        await asyncio.sleep(0.02)

        # Nobody has asked: the reader may have gone without a word.
        assert session.closed == []
        assert session.looks == 0
        assert [part async for part in parts] == []
        assert session.closed == ["session_ended"]
        assert source.log[-1] == "cleaned up"

    run(scenario)


def test_a_part_that_is_ready_when_a_look_is_due_waits_for_the_look() -> None:
    """Nothing is sent that was made after the session ended."""

    async def scenario() -> None:
        session = Session()

        async def ready() -> AsyncIterator[bytes]:
            for number in range(50):
                yield b"%d" % number

        parts = LiveParts(ready(), session.awaited_plan)
        assert await anext(parts) == b"0"
        session.end()

        assert [part async for part in parts] == []

        assert session.closed == ["session_ended"]

    run(scenario)


def test_a_part_that_comes_while_the_session_is_looked_at_is_not_held_back() -> None:
    async def scenario() -> None:
        session, source = Session(), Source()
        looking, answer = asyncio.Event(), asyncio.Event()

        def plan() -> Plan[Awaitable[Found]]:
            async def look() -> Found:
                looking.set()
                await answer.wait()
                return session.look()

            return Plan(Opened(("alice",), LONG), look, session.closed.append, None)

        parts, received = LiveParts(source.parts(), plan), []
        sent = asyncio.Event()

        async def read() -> None:
            async for part in parts:
                received.append(part)
                await sent.wait()

        reader = asyncio.ensure_future(read())
        await until(lambda: "alice" in _connections._open)
        session.end()
        await looking.wait()

        source.put(b"1")

        await until(lambda: received == [b"1"])
        # The answer comes while the part is being sent.
        answer.set()
        await until(lambda: session.looks == 1)
        await asyncio.sleep(0.01)
        assert session.closed == []
        source.put(b"2")
        sent.set()
        await reader
        assert received == [b"1"]
        assert session.closed == ["session_ended"]

    run(scenario)


def test_a_session_that_goes_on_is_looked_at_again_when_the_interval_has_passed(
    monkeypatch,
) -> None:
    async def scenario() -> None:
        session, source = Session(interval=1), Source()
        # A look every 0.05 seconds, for one second would be long to wait.
        monkeypatch.setattr(_connections.random, "uniform", lambda _low, _high: 0.0)
        parts = LiveParts(source.parts(), session.awaited_plan)
        reader = asyncio.ensure_future(anext(parts, "no more"))

        await until(lambda: session.looks == 3)
        assert not reader.done()
        session.found = Found("idle_timeout")

        assert await reader == "no more"
        assert session.closed == ["idle_timeout"]
        assert session.looks == 4

    run(scenario)


def test_a_client_that_goes_away_is_not_the_end_of_a_session() -> None:
    """The server stops whoever reads, and closes the response."""

    async def scenario() -> None:
        session, source = Session(), Source()
        source.put(b"1")
        parts = LiveParts(source.parts(), session.awaited_plan)

        async def read() -> None:
            async for _part in parts:
                pass

        reader = asyncio.ensure_future(read())
        await until(lambda: source.queue.empty() and "alice" in _connections._open)
        await asyncio.sleep(0.01)

        reader.cancel()

        with pytest.raises(asyncio.CancelledError):
            await reader
        assert reader.cancelled()
        assert source.log == ["cancelled", "cleaned up"]
        assert _connections._open == {}
        parts.close()
        session.end()
        await asyncio.sleep(0.01)
        assert session.closed == []
        assert session.looks == 0

    run(scenario)


def test_a_client_that_goes_away_during_a_look_that_was_due_ends_the_look() -> None:
    async def scenario() -> None:
        stopped = asyncio.Event()
        session, source = Session(), Source()
        source.put(b"1", b"2")

        def plan() -> Plan[Awaitable[Found]]:
            async def look() -> Found:
                try:
                    await asyncio.sleep(LONG)
                finally:
                    stopped.set()
                raise AssertionError("not reached")

            return Plan(Opened(("alice",), LONG), look, session.closed.append, None)

        parts = LiveParts(source.parts(), plan)
        assert await anext(parts) == b"1"
        _connections.recheck(("alice",))
        reader = asyncio.ensure_future(anext(parts))
        await asyncio.sleep(0.01)

        reader.cancel()

        with pytest.raises(asyncio.CancelledError):
            await reader
        await stopped.wait()
        assert session.closed == []
        await parts.aclose()
        assert source.log[-1] == "cleaned up"

    run(scenario)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="requests to cancel are not counted here")
def test_a_reader_that_is_stopped_at_the_same_moment_stays_stopped() -> None:
    """The server goes down at the moment the session ends."""

    async def scenario() -> None:
        session, source = Session(), Source()
        parts = LiveParts(source.parts(), session.awaited_plan)
        stopped = []

        def closed(reason: str) -> None:
            # Between the end that was found and the application that is stopped.
            stopped.append(reason)
            reader.cancel()

        def plan() -> Plan[Awaitable[Found]]:
            found = session.awaited_plan()
            return Plan(found.opened, found.look, closed, None)

        parts = LiveParts(source.parts(), plan)
        reader = asyncio.ensure_future(anext(parts, "no more"))
        await until(lambda: "alice" in _connections._open)

        session.end()

        with pytest.raises(asyncio.CancelledError):
            await reader
        assert stopped == ["session_ended"]
        assert source.log == ["cancelled", "cleaned up"]

    run(scenario)


def test_a_timeout_around_a_part_is_still_a_timeout() -> None:
    async def scenario() -> None:
        session, source = Session(), Source()
        parts = LiveParts(source.parts(), session.awaited_plan)

        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(anext(parts), 0.01)

        assert session.closed == []
        assert source.log == ["cancelled", "cleaned up"]

    run(scenario)


def test_an_application_may_send_no_more_when_it_is_stopped() -> None:
    """What it has to say when it is cancelled is not sent."""

    async def scenario() -> None:
        session = Session()

        async def goodbye() -> AsyncIterator[bytes]:
            try:
                await asyncio.sleep(LONG)
            except asyncio.CancelledError:
                yield b"goodbye"

        parts = LiveParts(goodbye(), session.awaited_plan)
        reader = asyncio.ensure_future(anext(parts, "no more"))
        await until(lambda: "alice" in _connections._open)

        session.end()

        assert await reader == "no more"
        assert [part async for part in parts] == []
        assert session.closed == ["session_ended"]

    run(scenario)


@pytest.mark.parametrize("wrong", ["raises", "raises while cleaning up"])
def test_an_application_that_fails_when_it_is_stopped_says_so(wrong: str) -> None:
    async def scenario() -> None:
        session = Session()

        async def failing() -> AsyncIterator[bytes]:
            try:
                await asyncio.sleep(LONG)
                yield b"never"
            except asyncio.CancelledError:
                if wrong == "raises":
                    raise ValueError("a fault of the application") from None
                raise
            finally:
                if wrong != "raises":
                    raise ValueError("a fault of the application")

        parts = LiveParts(failing(), session.awaited_plan)
        reader = asyncio.ensure_future(anext(parts, "no more"))
        await until(lambda: "alice" in _connections._open)

        session.end()

        with pytest.raises(ValueError, match="a fault of the application"):
            await reader
        assert session.closed == ["session_ended"]
        assert _connections._open == {}
        assert [part async for part in parts] == []

    run(scenario)


def test_an_error_of_an_asynchronous_application_passes_through() -> None:
    async def scenario() -> None:
        session = Session()

        async def broken() -> AsyncIterator[bytes]:
            yield b"1"
            raise ValueError("a fault of the application")

        parts = LiveParts(broken(), session.awaited_plan)
        assert await anext(parts) == b"1"

        with pytest.raises(ValueError, match="a fault of the application"):
            await anext(parts)

        assert session.closed == []
        assert _connections._open == {}

    run(scenario)


def test_the_response_can_be_closed_from_another_thread() -> None:
    """As Django does, while nobody asks for a part."""

    async def scenario() -> None:
        session, source = Session(), Source()
        source.put(b"1")
        parts = LiveParts(source.parts(), session.awaited_plan)
        assert await anext(parts) == b"1"
        assert "alice" in _connections._open

        await asyncio.get_running_loop().run_in_executor(None, parts.close)

        assert _connections._open == {}
        session.end()
        await asyncio.sleep(0.01)
        assert session.looks == 0
        assert [part async for part in parts] == []
        await parts.aclose()
        assert source.log == ["cleaned up"]
        await asyncio.get_running_loop().shutdown_default_executor()

    run(scenario)


def test_a_response_that_was_never_sent_can_be_closed() -> None:
    async def scenario() -> None:
        session, source = Session(), Source()
        parts = LiveParts(source.parts(), session.awaited_plan)

        parts.close()

        assert _connections._open == {}
        assert [part async for part in parts] == []
        await parts.aclose()
        assert source.log == []

    run(scenario)


def test_a_response_can_be_closed_after_its_event_loop() -> None:
    session, source = Session(), Source()
    held = []

    async def scenario() -> None:
        source.put(b"1")
        parts = LiveParts(source.parts(), session.awaited_plan)
        held.append(parts)
        assert await anext(parts) == b"1"

    asyncio.run(scenario())
    held.pop().close()

    assert _connections._open == {}


def test_the_parts_belong_to_one_event_loop() -> None:
    session, source = Session(), Source()
    held = []

    async def first() -> None:
        source.put(b"1", b"2")
        parts = LiveParts(source.parts(), session.awaited_plan)
        held.append(parts)
        assert await anext(parts) == b"1"

    async def second() -> None:
        with pytest.raises(RuntimeError, match="one event loop"):
            await anext(held[0])

    asyncio.run(first())
    asyncio.run(second())
    held.clear()


def test_a_reader_that_goes_without_a_word_leaves_nothing_behind() -> None:
    """Some versions of Django stop asking when a client is gone, and close nothing."""

    async def scenario() -> None:
        session, source = Session(), Source()
        source.put(b"1")
        parts = LiveParts(source.parts(), session.awaited_plan)
        assert await anext(parts) == b"1"
        gone = weakref.ref(parts)

        del parts
        gc.collect()
        await asyncio.sleep(0)

        assert gone() is None
        assert _connections._open == {}
        # Python has the application clean up in a task of its own.
        source.task = None
        await asyncio.sleep(0.01)

    async def scene() -> None:
        await scenario()

    asyncio.run(scene())


def test_a_connection_that_cannot_be_recorded_is_closed_all_the_same(caplog) -> None:
    async def scenario(broken: Callable[[str], object]) -> None:
        session, source = Session(), Source()

        def plan() -> Plan[Awaitable[Found]]:
            found = session.awaited_plan()
            return Plan(found.opened, found.look, broken, None)

        parts = LiveParts(source.parts(), plan)
        reader = asyncio.ensure_future(anext(parts, "no more"))
        await until(lambda: "alice" in _connections._open)
        session.end()
        assert await reader == "no more"
        assert source.log == ["cancelled", "cleaned up"]

    def at_once(_reason: str) -> None:
        raise OSError("the disk is full")

    async def later(_reason: str) -> None:
        raise OSError("the disk is full")

    for broken in (at_once, later):
        caplog.clear()
        run(lambda broken=broken: scenario(broken))
        assert [item.getMessage() for item in caplog.records] == [_live.CLOSING_FAILED]


def test_a_look_that_takes_too_long_counts_as_failed(monkeypatch, caplog) -> None:
    async def scenario() -> None:
        monkeypatch.setattr(_live, "_PATIENCE", 0.02)
        session, source = Session(), Source()
        looks = []

        def plan() -> Plan[Awaitable[Found]]:
            async def look() -> Found:
                looks.append(None)
                await asyncio.sleep(LONG)
                raise AssertionError("not reached")

            return Plan(Opened(("alice",), LONG), look, session.closed.append, None)

        parts = LiveParts(source.parts(), plan)
        reader = asyncio.ensure_future(anext(parts, "no more"))
        await until(lambda: "alice" in _connections._open)

        _connections.recheck(("alice",))
        await until(lambda: len(caplog.records) == 1)
        assert session.closed == []
        _connections.recheck(("alice",))

        assert await reader == "no more"
        assert session.closed == [FAILED]
        # The one that hangs is not joined by others.
        assert len(looks) == 1

    run(scenario)


def test_something_wrong_with_the_checks_themselves_closes_the_connection(
    monkeypatch, caplog
) -> None:
    async def scenario() -> None:
        session, source = Session(), Source()
        parts = LiveParts(source.parts(), session.awaited_plan)
        reader = asyncio.ensure_future(anext(parts, "no more"))
        await until(lambda: "alice" in _connections._open)
        monkeypatch.setattr(_connections.Schedule, "judge", lambda *_: 1 / 0)

        _connections.recheck(("alice",))

        assert await reader == "no more"
        assert session.closed == [FAILED]
        assert "could not go on checking" in caplog.records[-1].getMessage()

    run(scenario)


def test_an_iterator_without_an_end_of_its_own_is_fine() -> None:
    class Bare:
        def __init__(self) -> None:
            self.left = 2

        def __aiter__(self) -> Bare:
            return self

        async def __anext__(self) -> int:
            if not self.left:
                raise StopAsyncIteration
            self.left -= 1
            return self.left

    async def scenario() -> None:
        assert [part async for part in LiveParts(Bare(), Session().awaited_plan)] == [1, 0]

    run(scenario)


def test_an_error_while_the_connection_is_set_up_passes_through() -> None:
    async def scenario() -> None:
        def plan() -> Plan[Awaitable[Found]]:
            raise ValueError("no registry")

        parts = LiveParts(Source().parts(), plan)

        with pytest.raises(ValueError, match="no registry"):
            await anext(parts)
        assert [part async for part in parts] == []

    run(scenario)


def test_a_session_ended_by_another_thread_ends_the_response() -> None:
    async def scenario() -> None:
        session, source = Session(), Source()
        parts = LiveParts(source.parts(), session.awaited_plan)
        reader = asyncio.ensure_future(anext(parts, "no more"))
        await until(lambda: "alice" in _connections._open)

        thread = threading.Thread(target=session.end)
        thread.start()

        assert await reader == "no more"
        thread.join()
        assert session.closed == ["session_ended"]

    run(scenario)
