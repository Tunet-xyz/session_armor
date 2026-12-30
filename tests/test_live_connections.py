"""Connections that stay open end with the session they were opened with."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import json
import logging
import threading
import time
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("itsdangerous")

from starlette.applications import Starlette  # noqa: E402
from starlette.middleware.base import BaseHTTPMiddleware  # noqa: E402
from starlette.middleware.gzip import GZipMiddleware  # noqa: E402
from starlette.requests import ClientDisconnect, Request  # noqa: E402
from starlette.responses import StreamingResponse  # noqa: E402
from starlette.routing import Route, WebSocketRoute  # noqa: E402
from starlette.websockets import WebSocket, WebSocketDisconnect  # noqa: E402

from session_armor import (  # noqa: E402
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
    _connections,
    _live,
)
from session_armor.adapters.starlette import SessionArmorMiddleware  # noqa: E402
from session_armor.registry import InMemorySessionRegistry, SessionRecord  # noqa: E402

ALICE = SessionIdentity("alice")
AGENT = "Agent/1.0"
LAPTOP = ClientContext(remote_addr="10.0.0.1", user_agent=AGENT)
OVER = {"type": "websocket.close", "code": 3000, "reason": "Session ended."}
LAST = {"type": "http.response.body", "body": b"", "more_body": False}
#: Longer than any test takes: what happens before is not the interval's doing.
LONG = 3_600


class Registry(InMemorySessionRegistry):
    """Can be out of order, and counts how often it was asked."""

    def __init__(self) -> None:
        super().__init__()
        self.broken: Callable[[], object] | None = None
        self.asked = 0

    def get(self, subject: str, session_identifier: str) -> SessionRecord | None:
        self.asked += 1
        if self.broken is not None:
            self.broken()
        return super().get(subject, session_identifier)


def engine(registry: InMemorySessionRegistry | None = None, **options: Any) -> SessionGuard:
    config = SessionArmorConfig(state_key="k" * 32, require_establish=True, **options)
    return SessionGuard(config, registry=registry or Registry())


class Server:
    """A server with one connection open, and what it was told."""

    def __init__(self, app: Any, kind: str, session: dict[str, object], **scope: Any) -> None:
        self.sent: list[dict[str, Any]] = []
        self.incoming: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.on_send: Callable[[dict[str, Any]], Awaitable[None]] | None = None
        self._changed = asyncio.Event()
        self.scope: dict[str, Any] = {
            "type": kind,
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "method": "GET",
            "path": "/",
            "query_string": b"",
            "headers": [(b"user-agent", AGENT.encode())],
            "client": ("10.0.0.1", 50_000),
            "session": session,
            **scope,
        }
        self.incoming.put_nowait(
            {"type": "websocket.connect"}
            if kind == "websocket"
            else {"type": "http.request", "body": b"", "more_body": False}
        )
        self.task = asyncio.ensure_future(app(self.scope, self.incoming.get, self.send))

    async def send(self, message: dict[str, Any]) -> None:
        self.sent.append(message)
        self._changed.set()
        if self.on_send is not None:
            await self.on_send(message)

    async def until(self, count: int) -> dict[str, Any]:
        """The ``count``-th message the application sent."""

        async def sent() -> None:
            while len(self.sent) < count:
                self._changed.clear()
                await self._changed.wait()

        await asyncio.wait_for(sent(), 5)
        return self.sent[count - 1]

    async def done(self) -> None:
        """Wait for the application, with whatever it raises."""

        await asyncio.wait_for(asyncio.shield(self.task), 5)

    @property
    def evidence(self) -> Any:
        return self.scope["state"]["session_assurance"]


class World:
    """An application, and a session of alice's that connections are opened with."""

    def __init__(self, app: Any, *, guard: SessionGuard | None = None, **options: Any) -> None:
        self.registry = Registry()
        self.guard = guard or engine(self.registry)
        self.session: dict[str, object] = {"user": "alice"}
        self.guard.establish(self.session, ALICE, LAPTOP)
        self.app = SessionArmorMiddleware(
            app,
            **{
                "guard": self.guard,
                "identity_resolver": lambda connection: (
                    SessionIdentity(connection.session["user"])
                    if "user" in connection.session
                    else None
                ),
                "recheck_interval": LONG,
                **options,
            },
        )

    def websocket(self, **scope: Any) -> Server:
        return Server(self.app, "websocket", dict(self.session), **scope)

    def request(self, **scope: Any) -> Server:
        return Server(self.app, "http", dict(self.session), **scope)

    def end(self) -> None:
        assert self.guard.end_all_sessions("alice") == 1


def run(scenario: Callable[[], Awaitable[None]]) -> None:
    """Run it, and see that nothing was left behind."""

    async def scene() -> None:
        await scenario()
        others = asyncio.all_tasks() - {asyncio.current_task()}
        assert not others, others
        assert _connections._open == {}

    asyncio.run(scene())


def closed(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    """The audit events of closed connections."""

    entries = [
        json.loads(record.getMessage().partition(" ")[2])
        for record in caplog.records
        if record.name == "security.audit"
    ]
    return [entry for entry in entries if entry["event"] == "session.connection_closed"]


def errors(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        record.getMessage()
        for record in caplog.records
        if record.name != "security.audit" and record.levelno >= logging.WARNING
    ]


@pytest.fixture(autouse=True)
def _logged(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)


# -- WebSockets ---------------------------------------------------------------


async def echo(scope: Any, receive: Any, send: Any) -> None:
    websocket = WebSocket(scope, receive, send)
    await websocket.accept()
    while True:
        await websocket.send_text(await websocket.receive_text())


def test_a_websocket_is_closed_when_its_session_ends(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario() -> None:
        world = World(echo)
        connection = world.websocket()
        await connection.until(1)
        connection.incoming.put_nowait({"type": "websocket.receive", "text": "hello"})
        assert (await connection.until(2))["text"] == "hello"
        identifier = connection.evidence.session_identifier

        world.end()

        assert await connection.until(3) == OVER
        await connection.done()
        assert len(connection.sent) == 3
        assert not connection.evidence.trusted
        assert connection.evidence.reason == "session_ended"
        assert closed(caplog) == [
            {
                "event": "session.connection_closed",
                "reason": "session_ended",
                "connection": "websocket",
                "uid": "alice",
                "sid": identifier[:16],
                "ip_hash": world.guard.hash_ip("10.0.0.1", length=32),
            }
        ]
        assert errors(caplog) == []

    run(scenario)


@pytest.mark.parametrize("last", ["close", "send"])
def test_it_is_told_what_a_client_that_left_would_tell_it(last: str) -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()
        with pytest.raises(WebSocketDisconnect) as told:
            await websocket.receive_text()
        assert (told.value.code, told.value.reason) == (3000, "Session ended.")
        if last == "close":
            await websocket.close(4000)
            return
        with pytest.raises(WebSocketDisconnect) as told:
            await websocket.send_text("more")
        assert told.value.code == 1006
        assert (await receive())["type"] == "websocket.disconnect"

    async def scenario() -> None:
        world = World(app)
        connection = world.websocket()
        await connection.until(1)
        world.end()
        await connection.done()
        assert connection.sent[1:] == [OVER]

    run(scenario)


def test_an_application_that_only_sends_learns_of_it_too(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def ticker(scope: Any, receive: Any, send: Any) -> None:
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()
        while True:
            await websocket.send_text("tick")
            await asyncio.sleep(0.001)

    async def scenario() -> None:
        world = World(ticker)
        connection = world.websocket()
        await connection.until(5)
        world.end()
        await connection.done()
        assert connection.sent[-1] == OVER
        assert connection.sent.count(OVER) == 1
        assert errors(caplog) == []

    run(scenario)


def test_both_halves_of_an_application_may_say_that_the_client_is_gone() -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        anyio = pytest.importorskip("anyio")
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()

        async def sending() -> None:
            while True:
                await websocket.send_text("tick")
                await asyncio.sleep(0)

        async def receiving() -> None:
            try:
                await websocket.receive_text()
            finally:
                # Both are there before the group is cancelled.
                with anyio.CancelScope(shield=True):
                    await asyncio.sleep(0.02)

        async with anyio.create_task_group() as group:
            group.start_soon(sending)
            group.start_soon(receiving)

    async def scenario() -> None:
        world = World(app)
        connection = world.websocket()
        await connection.until(3)
        world.end()
        await connection.done()
        assert connection.sent[-1] == OVER

    run(scenario)


@pytest.mark.parametrize("over", [True, False])
def test_an_error_of_the_application_is_its_own(over: bool) -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()
        try:
            await websocket.receive_text()
        except WebSocketDisconnect:
            if over:
                raise LookupError("while cleaning up") from None
            raise

    async def scenario() -> None:
        world = World(app)
        connection = world.websocket()
        await connection.until(1)
        if over:
            world.end()
        else:
            connection.incoming.put_nowait({"type": "websocket.disconnect", "code": 1001})
        with pytest.raises(LookupError if over else WebSocketDisconnect):
            await connection.done()

    run(scenario)


def test_only_the_connections_of_the_session_that_ended_are_closed() -> None:
    async def scenario() -> None:
        world = World(echo)
        phone: dict[str, object] = {"user": "alice"}
        world.guard.establish(phone, ALICE, LAPTOP)
        ending, going_on = world.websocket(), Server(world.app, "websocket", phone)
        await ending.until(1)
        await going_on.until(1)
        asked = world.registry.asked

        assert world.guard.end_session("alice", ending.evidence.session_identifier)

        assert await ending.until(2) == OVER
        await ending.done()
        # The other one was looked at as well, and is as it was.
        assert world.registry.asked == asked + 2
        going_on.incoming.put_nowait({"type": "websocket.receive", "text": "still here"})
        assert (await going_on.until(2))["text"] == "still here"
        going_on.incoming.put_nowait({"type": "websocket.disconnect", "code": 1000})
        with pytest.raises(WebSocketDisconnect):
            await going_on.done()

    run(scenario)


def test_a_session_that_ends_during_the_handshake_is_not_missed() -> None:
    async def scenario() -> None:
        reached, go_on = asyncio.Event(), asyncio.Event()

        async def app(scope: Any, receive: Any, send: Any) -> None:
            reached.set()
            await go_on.wait()
            await echo(scope, receive, send)

        world = World(app)
        connection = world.websocket()
        await reached.wait()
        world.end()
        go_on.set()

        assert (await connection.until(1))["type"] == "websocket.accept"
        assert await connection.until(2) == OVER
        await connection.done()

    run(scenario)


def test_a_message_that_nobody_waited_for_is_there_when_somebody_asks_again() -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()
        for _ in range(3):
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(websocket.receive_text(), 0.01)
        await websocket.send_text("ready")
        for _ in range(3):
            await websocket.send_text(await websocket.receive_text())

    async def scenario() -> None:
        connection = World(app).websocket()
        await connection.until(2)
        for text in ("one", "two", "three"):
            connection.incoming.put_nowait({"type": "websocket.receive", "text": text})
        await connection.until(5)
        assert [message["text"] for message in connection.sent[2:]] == ["one", "two", "three"]
        await connection.done()

    run(scenario)


def test_what_arrives_with_the_end_is_not_delivered() -> None:
    received: list[str] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()
        while True:
            received.append(await websocket.receive_text())

    async def scenario() -> None:
        world = World(app)
        connection = world.websocket()
        await connection.until(1)

        async def late(message: dict[str, Any]) -> None:
            assert message == OVER
            connection.incoming.put_nowait({"type": "websocket.receive", "text": "late"})
            await asyncio.sleep(0.01)

        connection.on_send = late
        world.end()
        await connection.done()
        assert received == []

    run(scenario)


def test_a_long_conversation_takes_no_more_room_than_a_short_one() -> None:
    waiting: list[int] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()
        for _ in range(3):
            await websocket.send_text(await websocket.receive_text())
            waiting.append(len(receive.__self__._waiting))
        await websocket.close()

    async def scenario() -> None:
        connection = World(app).websocket()
        for index in range(3):
            await connection.until(index + 1)
            connection.incoming.put_nowait({"type": "websocket.receive", "text": "hello"})
        await connection.done()
        assert waiting == [0, 0, 0]

    run(scenario)


@pytest.mark.parametrize("who", ["client", "application"])
def test_a_connection_that_ends_by_itself_leaves_nothing(
    who: str, caplog: pytest.LogCaptureFixture
) -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()
        if who == "application":
            await websocket.close(4000)
        else:
            with pytest.raises(WebSocketDisconnect):
                await websocket.receive_text()
        # The session ends while the application clears up.
        world.end()
        await asyncio.sleep(0.02)

    async def scenario() -> None:
        connection = world.websocket()
        await connection.until(1)
        if who == "client":
            connection.incoming.put_nowait({"type": "websocket.disconnect", "code": 1001})
        await connection.done()
        kinds = [message["type"] for message in connection.sent]
        assert kinds == ["websocket.accept", "websocket.close"][: 1 + (who == "application")]
        assert closed(caplog) == []
        assert errors(caplog) == []

    world = World(app)
    run(scenario)


def test_a_server_that_already_lost_the_client_does_not_matter(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def scenario() -> None:
        world = World(echo)
        connection = world.websocket()
        await connection.until(1)

        async def gone(message: dict[str, Any]) -> None:
            raise OSError("the client is gone")

        connection.on_send = gone
        world.end()
        await connection.done()
        assert len(closed(caplog)) == 1
        assert errors(caplog) == []

    run(scenario)


def test_a_server_that_cannot_close_is_reported(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario() -> None:
        world = World(echo)
        connection = world.websocket()
        await connection.until(1)

        async def broken(message: dict[str, Any]) -> None:
            raise LookupError("no such connection")

        connection.on_send = broken
        world.end()
        await connection.done()
        assert errors(caplog)[-1] == (
            "SessionArmor could not close a connection whose session is over"
        )

    run(scenario)


def test_a_server_that_does_not_send_the_code_closes_without(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """As daphne does not send those that RFC 6455 has for servers."""

    async def scenario() -> None:
        world = World(echo)
        connection = world.websocket()
        await connection.until(1)

        async def particular(message: dict[str, Any]) -> None:
            if "code" in message:
                raise ValueError(f"invalid close code {message['code']}")

        connection.on_send = particular
        world.end()
        await connection.done()
        assert connection.sent[-1] == {"type": "websocket.close"}
        (said,) = errors(caplog)
        assert said.endswith("because the server does not send code 3000")
        assert len(closed(caplog)) == 1

    run(scenario)


def test_the_code_is_one_that_every_server_sends() -> None:
    """Autobahn, and daphne with it, has the rule of ``close()`` in a browser."""

    assert 3_000 <= _live.CLOSE_CODE <= 4_999


def test_a_connection_is_closed_although_the_audit_log_fails(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        world = World(echo)
        connection = world.websocket()
        await connection.until(1)

        def broken(*args: object) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(world.guard, "_audit_closed", broken)
        world.end()
        assert await connection.until(2) == OVER
        await connection.done()

    run(scenario)


# -- when a session is looked at ----------------------------------------------


def test_a_session_is_looked_at_again_and_again_and_gives_fresh_evidence() -> None:
    async def scenario() -> None:
        world = World(echo, recheck_interval=1)
        connection = world.websocket()
        await connection.until(1)
        first, asked = connection.evidence, world.registry.asked
        started = time.monotonic()
        while world.registry.asked < asked + 2:
            await asyncio.sleep(0.01)
        # The first after half of the interval at the earliest, the second after most of it.
        assert 1.25 < time.monotonic() - started < 5
        assert connection.evidence.trusted
        assert connection.evidence.verified_at > first.verified_at + 0.45
        assert connection.evidence.last_activity_at == first.last_activity_at

        # Ended by another server: nobody tells this one.
        for record in world.registry.records("alice"):
            world.registry.remove("alice", record.session_identifier)
        assert await connection.until(2) == OVER
        await connection.done()

    run(scenario)


def test_a_connection_ends_when_its_session_times_out(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario() -> None:
        world = World(echo, guard=engine(absolute_timeout=1, idle_timeout=1))
        connection = world.websocket()
        started = time.monotonic()
        assert (await connection.until(1))["type"] == "websocket.accept"
        assert await connection.until(2) == OVER
        assert 0.8 < time.monotonic() - started < 3
        await connection.done()
        (entry,) = closed(caplog)
        assert entry["reason"] == "absolute_timeout"

    run(scenario)


@pytest.mark.parametrize("kind", ["websocket", "stream"])
def test_a_page_that_connects_again_and_again_times_out(
    kind: str, caplog: pytest.LogCaptureFixture
) -> None:
    """As it does when something cuts its connections every minute."""

    async def events() -> Any:
        yield "data: 1\n\n"
        await asyncio.sleep(LONG)

    async def scenario() -> None:
        world = World(
            echo if kind == "websocket" else stream(events),
            guard=engine(idle_timeout=1, registry_touch_interval=0),
        )

        async def connect() -> Server:
            if kind == "websocket":
                connection = world.websocket()
            else:
                accept = [(b"user-agent", AGENT.encode()), (b"accept", b"text/event-stream")]
                connection = world.request(headers=accept)
            await connection.until(1)
            return connection

        started = time.monotonic()
        while time.monotonic() - started < 0.7:
            connection = await connect()
            gone = "websocket.disconnect" if kind == "websocket" else "http.disconnect"
            connection.incoming.put_nowait({"type": gone, "code": 1006})
            with contextlib.suppress(WebSocketDisconnect, ClientDisconnect):
                await connection.done()
        connection = await connect()
        count = len(connection.sent)

        last = OVER if kind == "websocket" else LAST
        assert await connection.until(count + 1) == last
        assert 0.9 < time.monotonic() - started < 2.5
        await connection.done()
        (entry,) = closed(caplog)
        assert entry["reason"] == "idle_timeout"

    run(scenario)


@pytest.mark.parametrize("asynchronous", [True, False])
def test_the_user_is_asked_for_again(asynchronous: bool, caplog: pytest.LogCaptureFixture) -> None:
    identity: list[SessionIdentity | None] = [SessionIdentity("alice")]

    async def later(_connection: object) -> SessionIdentity | None:
        await asyncio.sleep(0)
        return identity[0]

    async def scenario() -> None:
        resolver = later if asynchronous else lambda _connection: identity[0]
        for now, reason in (
            (None, "unauthenticated"),
            (SessionIdentity("alice", ("another role",)), "claim_drift"),
            (SessionIdentity("bob"), "state_integrity_failure"),
        ):
            identity[0] = SessionIdentity("alice")
            world = World(echo, identity_resolver=resolver)
            connection = world.websocket()
            await connection.until(1)
            identity[0] = now
            assert world.guard.recheck_connections("alice") == 1
            assert await connection.until(2) == OVER
            await connection.done()
            assert connection.evidence.reason == reason
            assert closed(caplog)[-1]["reason"] == reason

    run(scenario)


def test_one_check_may_fail_and_not_two_in_a_row(caplog: pytest.LogCaptureFixture) -> None:
    def fail() -> None:
        raise ConnectionError("the database is being restarted")

    async def scenario() -> None:
        world = World(echo)
        connection = world.websocket()
        await connection.until(1)

        async def look() -> None:
            asked = world.registry.asked
            assert world.guard.recheck_connections("alice") == 1
            while world.registry.asked == asked:
                await asyncio.sleep(0.001)
            await asyncio.sleep(0.01)

        for _ in range(2):
            world.registry.broken = fail
            await look()
            world.registry.broken = None
            await look()
        assert len(connection.sent) == 1
        assert connection.evidence.trusted

        world.registry.broken = fail
        await look()
        assert len(connection.sent) == 1
        await look()
        assert await connection.until(2) == OVER
        await connection.done()
        (entry,) = closed(caplog)
        assert entry["reason"] == "session_evaluation_error"
        (record,) = [each for each in caplog.records if "connection_closed" in each.getMessage()]
        assert record.levelno == logging.WARNING

    run(scenario)


def test_a_resolver_that_fails_is_a_check_that_fails(caplog: pytest.LogCaptureFixture) -> None:
    broken = False

    def resolver(_connection: object) -> SessionIdentity:
        if broken:
            raise LookupError("no such table")
        return SessionIdentity("alice")

    async def scenario() -> None:
        nonlocal broken
        world = World(echo, identity_resolver=resolver)
        connection = world.websocket()
        await connection.until(1)
        broken = True
        for _ in range(2):
            world.guard.recheck_connections("alice")
            await asyncio.sleep(0.02)
        assert await connection.until(2) == OVER
        await connection.done()
        assert connection.evidence.reason == "session_evaluation_error"
        assert (
            errors(caplog) == ["SessionArmor could not check the session of an open connection"] * 2
        )

    run(scenario)


def test_a_check_that_takes_too_long_fails(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_live, "_PATIENCE", 0.05)
    answered = threading.Event()

    async def scenario() -> None:
        world = World(echo, evaluate_in_thread=True)
        connection = world.websocket()
        await connection.until(1)
        world.registry.broken = lambda: answered.wait(5)
        asked = world.registry.asked
        for _ in range(2):
            assert len(connection.sent) == 1
            world.guard.recheck_connections("alice")
            await asyncio.sleep(0.1)
        # Two chances of 0.05 s each, for one and the same check.
        assert await connection.until(2) == OVER
        assert world.registry.asked == asked + 1
        assert ["has waited" in each for each in errors(caplog)] == [True, True]
        answered.set()
        await connection.done()
        await asyncio.sleep(0.05)
        # What that check found in the end is no evidence any more.
        assert connection.evidence.reason == "session_evaluation_error"

    run(scenario)


@pytest.mark.parametrize("kind", ["websocket", "http"])
def test_a_check_that_still_runs_when_the_client_leaves_is_stopped(kind: str) -> None:
    async def events() -> Any:
        yield "data: 1\n\n"
        await asyncio.sleep(LONG)

    async def scenario() -> None:
        looking, stopped = asyncio.Event(), []
        opened = False

        async def resolver(connection: Any) -> SessionIdentity:
            if opened:
                looking.set()
                try:
                    await asyncio.sleep(LONG)
                finally:
                    stopped.append(kind)
            return ALICE

        world = World(echo if kind == "websocket" else stream(events), identity_resolver=resolver)
        connection = world.websocket() if kind == "websocket" else world.request()
        await connection.until(1 if kind == "websocket" else 2)
        opened = True
        world.guard.recheck_connections("alice")
        await looking.wait()

        connection.incoming.put_nowait({"type": f"{kind}.disconnect", "code": 1001})
        with contextlib.suppress(WebSocketDisconnect):
            await connection.done()

        assert stopped == [kind]

    run(scenario)


def test_a_fault_in_the_checking_itself_closes_the_connection(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(schedule: Any, found: Any) -> None:
        raise LookupError("a fault")

    async def scenario() -> None:
        world = World(echo)
        connection = world.websocket()
        await connection.until(1)
        monkeypatch.setattr(_connections.Schedule, "judge", broken)
        world.guard.recheck_connections("alice")
        assert await connection.until(2) == OVER
        await connection.done()
        assert [each["reason"] for each in closed(caplog)] == ["session_evaluation_error"]
        assert errors(caplog) == ["SessionArmor could not go on checking an open connection"]

    run(scenario)


def test_an_end_that_a_slow_check_was_too_early_for_is_not_missed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_live, "_PATIENCE", 0.1)
    hold = asyncio.Event()

    async def resolver(connection: Any) -> SessionIdentity:
        if hold.is_set():
            hold.clear()
            found = SessionIdentity("alice")
            await asyncio.sleep(0.15)
            return found
        return SessionIdentity("alice")

    async def scenario() -> None:
        ended = False

        def valid_after(_identity: object) -> float | None:
            return time.time() + 60 if ended else None

        config = SessionArmorConfig(state_key="k" * 32, require_establish=True)
        guard = SessionGuard(config, sessions_valid_after=valid_after)
        world = World(echo, guard=guard, identity_resolver=resolver)
        connection = world.websocket()
        await connection.until(1)

        original, looks = guard._recheck, []

        def recheck(*args: Any) -> Any:
            nonlocal ended
            looks.append(original(*args))
            # It ends right after the slow check has looked.
            ended = True
            return looks[-1]

        monkeypatch.setattr(guard, "_recheck", recheck)
        hold.set()
        guard.recheck_connections("alice")
        assert await connection.until(2) == OVER
        assert [verdict.violation for verdict, _ in looks] == [None, "session_revoked"]
        await connection.done()

    run(scenario)


def test_checks_run_in_a_thread_when_asked_to() -> None:
    async def scenario() -> None:
        for in_thread in (True, False):
            world = World(echo, evaluate_in_thread=in_thread)
            connection = world.websocket()
            await connection.until(1)
            threads: list[int] = []
            world.registry.broken = lambda seen=threads: seen.append(threading.get_ident())
            world.guard.recheck_connections("alice")
            while not threads:
                await asyncio.sleep(0.001)
            assert (threads[0] != threading.get_ident()) is in_thread
            world.registry.broken = None
            world.end()
            await connection.done()

    run(scenario)


# -- event streams ------------------------------------------------------------


START = {
    "type": "http.response.start",
    "status": 200,
    "headers": [(b"content-type", b"text/event-stream")],
}


def stream(
    parts: Any, media_type: str | None = "text/event-stream", **options: Any
) -> Callable[..., Awaitable[None]]:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        response = StreamingResponse(parts(), media_type=media_type, **options)
        await response(scope, receive, send)

    return app


@pytest.mark.parametrize("version", ["2.0", "2.3", "2.4", "2.5", None])
@pytest.mark.parametrize("quiet", [True, False])
def test_an_event_stream_ends_when_its_session_does(
    version: str | None,
    quiet: bool,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The framework hears of it: it does not have to run into an error first.
    monkeypatch.setattr(_live, "_LAST_PART", LONG)
    cleared: list[str] = []

    async def events() -> Any:
        try:
            yield "data: 1\n\n"
            while True:
                await asyncio.sleep(LONG if quiet else 0.001)
                yield "data: more\n\n"
        finally:
            cleared.append("events")

    async def scenario() -> None:
        world = World(stream(events))
        asgi = {"version": "3.0"} | ({} if version is None else {"spec_version": version})
        connection = world.request(asgi=asgi)
        await connection.until(2)

        world.end()
        await connection.done()

        while not cleared:
            # Stopped while it sent a part, it is closed when Python finds it.
            gc.collect()
            await asyncio.sleep(0.001)
        assert connection.sent[-1] == LAST
        assert all(message.get("more_body", True) for message in connection.sent[:-1])
        assert connection.evidence.reason == "session_ended"
        ((kind, reason),) = [(each["connection"], each["reason"]) for each in closed(caplog)]
        assert (kind, reason) == ("stream", "session_ended")
        assert errors(caplog) == []

    run(scenario)


def test_a_part_that_comes_too_late_keeps_nobody_from_cleaning_up() -> None:
    gate = asyncio.Event()
    cleared: list[str] = []

    async def events() -> Any:
        try:
            yield "data: 1\n\n"
            await gate.wait()
            yield "data: 2\n\n"
            await asyncio.sleep(LONG)
        finally:
            cleared.append("events")

    async def scenario() -> None:
        world = World(stream(events))
        connection = world.request()

        async def told(message: dict[str, Any]) -> None:
            if message == LAST:
                # Before anybody can stop it, it makes the next part.
                gate.set()

        connection.on_send = told
        await connection.until(2)
        world.end()
        await connection.done()
        assert cleared == ["events"]
        assert connection.sent[2:] == [LAST]

    run(scenario)


def test_an_application_that_listens_for_nothing_is_stopped_when_it_sends(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_live, "_LAST_PART", 0.05)
    sent = 0

    async def app(scope: Any, receive: Any, send: Any) -> None:
        nonlocal sent
        headers = [(b"Content-Type", b"Text/Event-Stream; charset=utf-8")]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        while True:
            await send({"type": "http.response.body", "body": b"data: 1\n\n", "more_body": True})
            sent += 1
            await asyncio.sleep(0)

    async def scenario() -> None:
        world = World(app)
        connection = world.request()
        await connection.until(4)
        world.end()
        await connection.done()
        assert connection.sent[-1] == LAST
        # The start and the end. One part was too late, and that is no error yet.
        assert len(connection.sent) == sent - 1 + 2

    run(scenario)


def test_a_part_that_is_being_sent_is_sent_before_the_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_live, "_LAST_PART", 0)

    async def app(scope: Any, receive: Any, send: Any) -> None:
        headers = [(b"content-type", b"text/event-stream")]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        while True:
            await send({"type": "http.response.body", "body": b"data: 1\n\n", "more_body": True})

    async def scenario() -> None:
        slow, reached = asyncio.Event(), asyncio.Event()

        async def sending(message: dict[str, Any]) -> None:
            if message.get("body"):
                reached.set()
                await slow.wait()

        world = World(app)
        connection = world.request()
        connection.on_send = sending
        await reached.wait()
        world.end()
        while connection.evidence.trusted:
            await asyncio.sleep(0.001)
        await asyncio.sleep(0.02)
        assert connection.sent[-1]["more_body"]
        slow.set()
        await connection.done()
        assert connection.sent[-1] == LAST

    run(scenario)


def test_the_end_does_not_wait_until_the_application_is_done() -> None:
    async def scenario() -> None:
        slow, reached, finish = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def app(scope: Any, receive: Any, send: Any) -> None:
            await send({**START})
            await send({"type": "http.response.body", "body": b"data: 1\n\n", "more_body": True})
            await finish.wait()

        async def sending(message: dict[str, Any]) -> None:
            if message.get("body"):
                reached.set()
                await slow.wait()

        world = World(app)
        connection = world.request()
        connection.on_send = sending
        await reached.wait()
        world.end()
        while connection.evidence.trusted:
            await asyncio.sleep(0.001)
        slow.set()
        assert await connection.until(3) == LAST
        assert not connection.task.done()
        finish.set()
        await connection.done()
        assert len(connection.sent) == 3

    run(scenario)


def test_the_end_is_told_also_when_the_part_was_given_up() -> None:
    async def events() -> Any:
        while True:
            yield "data: 1\n\n"

    async def scenario() -> None:
        reached = asyncio.Event()

        async def stuck(message: dict[str, Any]) -> None:
            if message.get("body"):
                reached.set()
                await asyncio.sleep(LONG)

        world = World(stream(events))
        connection = world.request()
        connection.on_send = stuck
        await reached.wait()
        world.end()
        await connection.done()
        assert connection.sent[-1] == LAST

    run(scenario)


@pytest.mark.parametrize(
    ("media_type", "options", "ends"),
    [
        ("text/event-stream", {}, True),
        ("multipart/x-mixed-replace; boundary=frame", {}, True),
        ("application/x-ndjson", {"live_media_types": ("Application/X-NDJSON",)}, True),
        ("application/octet-stream", {}, False),
        ("text/html", {}, False),
        (None, {}, False),
        ("text/event-stream", {"live_media_types": ()}, False),
        ("text/event-stream", {"recheck_interval": None}, False),
    ],
)
def test_other_responses_are_finished(
    media_type: str | None,
    options: dict[str, Any],
    ends: bool,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def scenario() -> None:
        go_on = asyncio.Event()

        async def parts() -> Any:
            yield "first"
            await go_on.wait()
            yield "second"

        world = World(stream(parts, media_type), **options)
        connection = world.request()
        await connection.until(2)
        world.end()
        await asyncio.sleep(0.02)
        go_on.set()
        await connection.done()
        bodies = b"".join(message.get("body", b"") for message in connection.sent)
        assert bodies == (b"first" if ends else b"firstsecond")
        assert connection.sent[-1] == LAST
        assert bool(closed(caplog)) is ends

    run(scenario)


def test_a_request_is_read_whole_before_and_while_it_is_answered() -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        request = Request(scope, receive)
        parts = request.stream()
        first = await anext(parts)

        async def events() -> Any:
            yield first
            async for part in parts:
                yield part
            yield "end"

        # Not a StreamingResponse, which would read the request itself.
        headers = [(b"content-type", b"text/event-stream")]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        async for part in events():
            body = part if isinstance(part, bytes) else part.encode()
            await send({"type": "http.response.body", "body": body, "more_body": True})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    async def scenario() -> None:
        world = World(app)
        for ended in (False, True):
            connection = world.request(method="POST")
            connection.incoming.get_nowait()
            for part in (b"a", b"b"):
                connection.incoming.put_nowait(
                    {"type": "http.request", "body": part, "more_body": True}
                )
            await connection.until(3)
            if ended:
                world.end()
                await connection.until(4)
            connection.incoming.put_nowait(
                {"type": "http.request", "body": b"c", "more_body": False}
            )
            await connection.done()
            bodies = b"".join(message.get("body", b"") for message in connection.sent)
            assert bodies == (b"ab" if ended else b"abcend")

    run(scenario)


def test_a_request_and_a_response_can_end_without_saying_so(
    caplog: pytest.LogCaptureFixture,
) -> None:
    go_on = asyncio.Event()

    # ASGI: without "more_body" there is no more.
    async def app(scope: Any, receive: Any, send: Any) -> None:
        assert await receive() == {"type": "http.request"}
        leaving = asyncio.ensure_future(receive())
        await asyncio.sleep(0)
        await send({**START})
        if scope["path"] == "/brief":
            await send({"type": "http.response.body", "body": b"data: 1\n\n"})
            await go_on.wait()
            leaving.cancel()
        else:
            assert await leaving == {"type": "http.disconnect"}

    async def scenario() -> None:
        world = World(app)
        brief, endless = (world.request(path=path) for path in ("/brief", "/endless"))
        for connection in (brief, endless):
            connection.incoming.get_nowait()
            connection.incoming.put_nowait({"type": "http.request"})
        await brief.until(2)
        await endless.until(1)

        world.end()
        await endless.done()
        await asyncio.sleep(0.02)
        go_on.set()
        await brief.done()

        assert endless.sent[1:] == [LAST]
        assert [message.get("body") for message in brief.sent] == [None, b"data: 1\n\n"]
        assert len(closed(caplog)) == 1

    run(scenario)


@pytest.mark.parametrize(
    ("server", "application"),
    [
        ({"version": "3.0", "spec_version": "2.5"}, {"version": "3.0", "spec_version": "2.3"}),
        ({"version": "3.0", "spec_version": "3.0"}, {"version": "3.0", "spec_version": "2.3"}),
        ({"version": "3.0", "spec_version": "2.1"}, {"version": "3.0", "spec_version": "2.1"}),
        ({"version": "3.0", "spec_version": "next"}, {"version": "3.0", "spec_version": "next"}),
        ({"version": "3.0"}, {"version": "3.0"}),
        (None, {}),
    ],
)
def test_the_application_is_told_a_version_in_which_it_listens(
    server: dict[str, str] | None, application: dict[str, str]
) -> None:
    told = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        told.append(scope["asgi"])
        await send({**START})
        await send({**LAST})

    async def scenario() -> None:
        connection = World(app).request(asgi=server)
        await connection.done()

    run(scenario)
    assert told == [application]


def test_a_response_that_ends_by_itself_is_not_looked_at_any_more(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def events() -> Any:
        yield "data: 1\n\n"

    async def scenario() -> None:
        async def app(scope: Any, receive: Any, send: Any) -> None:
            await stream(events)(scope, receive, send)
            # A background task, for example.
            world.end()
            await asyncio.sleep(0.02)

        world = World(app)
        connection = world.request()
        await connection.done()
        assert [message.get("more_body") for message in connection.sent] == [None, True, False]
        assert closed(caplog) == []

    run(scenario)


@pytest.mark.parametrize("where", ["inside", "outside"])
@pytest.mark.parametrize("quiet", [True, False])
def test_a_middleware_on_either_side_of_it_changes_nothing(
    where: str, quiet: bool, caplog: pytest.LogCaptureFixture
) -> None:
    async def events() -> Any:
        yield "data: 1\n\n"
        while True:
            await asyncio.sleep(LONG if quiet else 0.001)
            yield "data: more\n\n"

    async def through(request: Request, call_next: Any) -> Any:
        return await call_next(request)

    async def scenario() -> None:
        app: Any = stream(events)
        if where == "inside":
            app = BaseHTTPMiddleware(app, dispatch=through)
        world = World(app)
        if where == "outside":
            world.app = BaseHTTPMiddleware(world.app, dispatch=through)  # type: ignore[assignment]
        connection = world.request()
        await connection.until(2)
        world.end()
        await connection.done()
        assert connection.sent[-1]["more_body"] is False
        assert len(closed(caplog)) == 1
        assert errors(caplog) == []

    run(scenario)


def test_the_last_part_of_one_response_is_not_that_of_the_next() -> None:
    async def events() -> Any:
        yield "x" * 2_000
        await asyncio.sleep(LONG)

    async def scenario() -> None:
        # It writes the end of what it has compressed into the last message.
        media_type = "application/x-ndjson"
        endings = []
        for _ in range(2):
            world = World(stream(events, media_type), live_media_types=(media_type,))
            world.app = GZipMiddleware(world.app)  # type: ignore[assignment]
            connection = world.request(headers=[(b"accept-encoding", b"gzip")])
            connection.scope["headers"].append((b"user-agent", AGENT.encode()))
            await connection.until(2)
            world.end()
            await connection.done()
            endings.append(connection.sent[-1])
        assert endings[0]["body"] and endings[0] is not endings[1]
        assert _live.LiveStream._closing["body"] == b""

    run(scenario)


# -- what is watched ----------------------------------------------------------


def test_nothing_is_wrapped_unless_it_is_asked_for() -> None:
    given: list[tuple[Any, Any]] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        given.append((receive, send))
        await send({"type": "websocket.close", "code": 4000})

    async def scenario() -> None:
        for options, signed_in in (
            ({"recheck_interval": None}, True),
            # Nor for whoever is not signed in, or where nothing is checked.
            ({}, False),
            ({"exempt_paths": ("/",)}, True),
        ):
            world = World(app, **options)
            connection = Server(world.app, "websocket", dict(world.session) if signed_in else {})
            await connection.done()
            assert given.pop() == (connection.incoming.get, connection.send)
        connection = World(app).websocket()
        await connection.done()
        assert given.pop() != (connection.incoming.get, connection.send)

    run(scenario)


def test_a_connection_that_was_refused_is_not_kept() -> None:
    async def scenario() -> None:
        world = World(echo)
        world.end()
        for connection in (world.websocket(), world.request()):
            await connection.done()
            assert connection.sent[0].get("code", connection.sent[0].get("status")) in (1008, 401)

    run(scenario)


def test_a_connection_that_failed_before_it_was_accepted_leaves_nothing() -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        raise LookupError("no such room")

    async def scenario() -> None:
        world = World(app)
        for connection in (world.websocket(), world.request()):
            with pytest.raises(LookupError):
                await connection.done()

    run(scenario)


def test_a_server_that_stops_takes_its_connections_along() -> None:
    async def scenario() -> None:
        world = World(echo)
        connection = world.websocket()
        await connection.until(1)
        connection.task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await connection.done()

    run(scenario)


@pytest.mark.parametrize(
    "options",
    [
        {"recheck_interval": 0},
        {"recheck_interval": 86_401},
        {"recheck_interval": True},
        {"recheck_interval": 30.0},
        {"recheck_interval": "30"},
        {"live_media_types": "text/event-stream"},
        {"live_media_types": b"text/event-stream"},
        {"live_media_types": None},
        {"live_media_types": ("text/event-stream; charset=utf-8",)},
        {"live_media_types": ("event-stream",)},
        {"live_media_types": (None,)},
    ],
)
def test_wrong_options_are_refused(options: dict[str, Any]) -> None:
    with pytest.raises(SessionConfigurationError) as refused:
        World(echo, **options)
    assert next(iter(options)) in str(refused.value)


@pytest.mark.parametrize("interval", [1, 86_400])
def test_any_interval_from_a_second_to_a_day_is_accepted(interval: int) -> None:
    assert World(echo, recheck_interval=interval).app.recheck_interval == interval


def test_it_needs_asyncio() -> None:
    world = World(echo)
    scope = {
        "type": "websocket",
        "path": "/",
        "headers": [],
        "client": ("10.0.0.1", 1),
        "session": dict(world.session),
    }
    # As another event loop would run it: none of asyncio's is running.
    with pytest.raises(SessionConfigurationError, match="asyncio"):
        world.app(scope, None, None).send(None)
    assert _connections._open == {}


def test_routes_and_their_dependencies_work_as_before() -> None:
    async def ws(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_json({"room": websocket.path_params["room"]})
        await websocket.receive_text()

    async def events(request: Request) -> StreamingResponse:
        async def parts() -> Any:
            yield f"data: {request.path_params['room']}\n\n"
            await asyncio.sleep(LONG)

        return StreamingResponse(parts(), media_type="text/event-stream")

    async def scenario() -> None:
        app = Starlette(routes=[WebSocketRoute("/ws/{room}", ws), Route("/events/{room}", events)])
        world = World(app)
        socket, response = world.websocket(path="/ws/red"), world.request(path="/events/blue")
        assert json.loads((await socket.until(2))["text"]) == {"room": "red"}
        assert (await response.until(2))["body"] == b"data: blue\n\n"
        # Whoever is outside sees which route it was.
        assert response.scope["path_params"] == {"room": "blue"}
        world.end()
        await socket.done()
        await response.done()

    run(scenario)
