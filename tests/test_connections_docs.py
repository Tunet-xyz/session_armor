"""The code in docs/connections.md, run as it is written there, and what it says."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("itsdangerous")

import starlette  # noqa: E402
from fastapi import Depends, FastAPI, Request, WebSocket  # noqa: E402
from starlette.middleware.sessions import SessionMiddleware  # noqa: E402
from starlette.responses import StreamingResponse  # noqa: E402
from starlette.testclient import WebSocketDenialResponse  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from session_armor import (  # noqa: E402
    InMemorySessionRegistry,
    SessionArmorConfig,
    SessionGuard,
    SessionIdentity,
    _connections,
    _live,
)
from session_armor._handshakes import WebSocketOrigins  # noqa: E402
from session_armor.adapters.starlette import (  # noqa: E402
    SessionArmorMiddleware,
    establish_session,
    require_trusted_session,
)

from .starlette_client import connected  # noqa: E402
from .test_live_connections import (  # noqa: E402
    ALICE,
    LAPTOP,
    LONG,
    OVER,
    World,
    closed,
    echo,
    engine,
    run,
)

DOCS = Path(__file__).resolve().parents[1] / "docs"
GUIDE = (DOCS / "connections.md").read_text(encoding="utf-8")
# Those of Django are run in tests/test_django_live.py and test_django_channels.py,
# those of Flask in tests/test_flask_live.py.
STARLETTE, FOR_USERS, ORIGINS, OTHER_PROCESSES, HANDSHAKE, OTHER_FRAMEWORKS = (
    block
    for block in re.findall(r"```python\n(.*?)```", GUIDE, re.DOTALL)
    if not any(other in block for other in ("SESSION_ARMOR_", "adapters.django", "armor.recheck()"))
)
# The guide's lines are wrapped where they happen to be.
TEXT = " ".join(GUIDE.split())


@pytest.fixture(autouse=True)
def _logged(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)


def execute(source: str, **names: Any) -> dict[str, Any]:
    exec(compile(source, "connections.md", "exec"), names)  # noqa: S102
    return names


def test_the_option_is_written_as_it_is_there() -> None:
    app = FastAPI()
    guard = engine()

    execute(
        STARLETTE,
        app=app,
        guard=guard,
        identity=lambda connection: None,
    )

    [added] = app.user_middleware
    middleware = added.cls(app, **added.kwargs)
    assert (middleware.guard, middleware.recheck_interval) == (guard, 20)


def test_the_sites_whose_pages_may_open_one_are_listed_like_this() -> None:
    app = FastAPI()
    world = World(echo)
    execute(
        ORIGINS,
        SessionArmorMiddleware=SessionArmorMiddleware,
        app=app,
        guard=world.guard,
        identity=lambda connection: ALICE,
    )
    [added] = app.user_middleware
    world.app = added.cls(echo, **added.kwargs)

    async def scenario() -> None:
        for page, answer in {
            "https://www.example.com": "websocket.accept",
            "https://app.example.com": "websocket.accept",
            "https://evil.example": "websocket.close",
        }.items():
            headers = [
                (b"host", b"www.example.com"),
                (b"user-agent", b"Agent/1.0"),
                (b"origin", page.encode()),
            ]
            connection = world.websocket(headers=headers, scheme="wss")
            assert (await connection.until(1))["type"] == answer
            connection.incoming.put_nowait({"type": "websocket.disconnect", "code": 1001})
            with contextlib.suppress(WebSocketDisconnect):
                await connection.done()

    run(scenario)


def test_the_origins_are_written_as_the_guide_says() -> None:
    [section] = re.findall(r"## Whose pages may open a WebSocket\n(.*?)\n## ", GUIDE, re.DOTALL)
    listed = re.findall(r'^- `"([^"]+)"`', section, re.MULTILINE)
    assert listed == ["https://*.example.com", "http://localhost:5173"]
    listed += re.findall(r'`"([a-z]+://[^"]+)"` an app', section)
    origins = WebSocketOrigins(listed)

    def foreign(page: str) -> bool:
        return origins.foreign((page,), "wss", ("shop.example",)) is not None

    assert not foreign("https://a.example.com") and foreign("https://example.com")
    assert not foreign("http://localhost:5173") and not foreign("capacitor://localhost")


@pytest.mark.parametrize("origin", [None, "https://evil.example"])
def test_another_framework_asks_before_it_accepts(origin: str | None) -> None:
    world = World(echo)
    before = dict(world.session)
    names = execute(
        HANDSHAKE,
        guard=world.guard,
        session=world.session,
        identity=ALICE,
        client=LAPTOP,
        origin=origin,
    )
    assert names["verdict"].violation == (None if origin is None else "foreign_origin")
    assert world.session == before


def test_the_connections_of_a_user_are_looked_at_when_another_process_says_so() -> None:
    async def scenario() -> None:
        world = World(echo)
        mine, over = world.websocket(), world.websocket()
        await mine.until(1)
        await over.until(1)
        # Another process has removed the records, and nothing here noticed.
        [record] = world.registry.records("alice")
        world.registry.remove("alice", record.session_identifier)
        await asyncio.sleep(0.02)
        assert len(over.sent) == 1

        execute(OTHER_PROCESSES, guard=world.guard, subject="alice")

        for connection in (mine, over):
            assert await connection.until(2) == OVER
            await connection.done()

    run(scenario)


@pytest.mark.parametrize("failures", [0, 1, 2])
def test_another_framework_closes_its_connection_like_this(
    failures: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        world = World(echo)
        pauses: list[int] = []
        done: list[str] = []
        broken = list(range(failures))

        def failing() -> None:
            if broken:
                broken.pop()
                raise OSError("no database")

        world.registry.broken = failing

        class Clock:
            @staticmethod
            async def sleep(seconds: int) -> None:
                pauses.append(seconds)
                if len(pauses) == 5:
                    world.end()

        async def close() -> None:
            done.append("closed")

        names = execute(OTHER_FRAMEWORKS, guard=world.guard)
        names["asyncio"] = Clock  # In the place of the module that the example imports.
        await names["watch"](world.session, ALICE, LAPTOP, close)

        assert done == ["closed"]
        assert set(pauses) == {20}
        # At the end of the session, or when the check failed twice in a row.
        assert len(pauses) == (2 if failures == 2 else 5)

    run(scenario)


def test_an_event_source_that_comes_back_is_refused() -> None:
    """The browser asks again without a session, and gives up when the answer is not 200."""

    app = FastAPI()

    @app.get("/")
    async def events(_: object = Depends(require_trusted_session())) -> StreamingResponse:
        async def parts() -> Any:
            yield "data: hello\n\n"
            await asyncio.sleep(LONG)

        return StreamingResponse(parts(), media_type="text/event-stream")

    async def scenario() -> None:
        world = World(app)
        connection = world.request()
        await connection.until(2)
        world.end()
        await connection.done()

        world.session.clear()
        again = world.request()
        await again.done()
        assert (connection.sent[0]["status"], again.sent[0]["status"]) == (200, 401)

    run(scenario)
    assert "SessionArmor lets an anonymous request through, so the route must refuse it" in TEXT


def for_users(source: str, **names: Any) -> FastAPI:
    """An application with the guide's route that only users may use."""

    app = FastAPI()
    app.add_middleware(
        SessionArmorMiddleware,
        guard=engine(),
        identity_resolver=lambda connection: (
            SessionIdentity(connection.session["user"]) if "user" in connection.session else None
        ),
        recheck_interval=20,
    )
    app.add_middleware(SessionMiddleware, secret_key="c" * 32)

    @app.post("/login")
    async def login(request: Request) -> None:
        request.session["user"] = "alice"
        establish_session(request, ALICE)

    execute(
        source,
        app=app,
        WebSocket=WebSocket,
        Depends=Depends,
        require_trusted_session=require_trusted_session,
        **names,
    )
    return app


@pytest.mark.parametrize("answers", [True, False])
def test_the_route_does_not_run_for_a_visitor(answers: bool) -> None:
    """Whether or not Starlette sends the refusal, and the server can."""

    app = for_users(FOR_USERS.replace("    ...\n", ""))
    sent: list[Any] = []

    async def receive() -> dict[str, Any]:
        return {"type": "websocket.connect"}

    async def send(message: Any) -> None:
        sent.append(message["type"])

    scope = {
        "type": "websocket",
        "scheme": "wss",
        "path": "/ws/chat/",
        "raw_path": b"/ws/chat/",
        "root_path": "",
        "query_string": b"",
        "headers": [(b"host", b"shop.example")],
        "client": ("192.0.2.7", 50_000),
        "server": ("shop.example", 443),
        "subprotocols": [],
        "extensions": {"websocket.http.response": {}} if answers else {},
    }
    asyncio.run(app(scope, receive, send))

    assert "websocket.accept" not in sent


@pytest.mark.skipif(
    tuple(map(int, starlette.__version__.split(".")[:2])) < (0, 41),
    reason="Starlette sends the answer of a WebSocket route since 0.41",
)
def test_a_websocket_route_refuses_visitors() -> None:
    def build(source: str) -> Any:
        return connected(for_users(source), client=("192.0.2.7", 50_000))

    client = build(FOR_USERS.replace("    ...\n", "    await websocket.close()\n"))
    with pytest.raises(WebSocketDenialResponse) as refused, client.websocket_connect("/ws/chat/"):
        pass
    assert (refused.value.status_code, refused.value.json()) == (
        401,
        {"detail": "trusted_session_required"},
    )
    client.post("/login")
    with client.websocket_connect("/ws/chat/"):
        pass

    client = build(FOR_USERS.replace("session()", 'session(authentication_methods=["otp"])'))
    client.post("/login")
    with pytest.raises(WebSocketDenialResponse) as refused, client.websocket_connect("/ws/chat/"):
        pass
    assert refused.value.status_code == 403


@pytest.mark.parametrize("how", ["ended", "of the user", "of the actor"])
def test_a_connection_of_an_impersonated_session_ends_with_it(
    how: str, caplog: pytest.LogCaptureFixture
) -> None:
    async def scenario() -> None:
        world = World(echo)
        support = SessionIdentity("support")
        world.session = {"user": "support"}
        world.guard.establish(world.session, support, LAPTOP)
        own = world.websocket()
        await own.until(1)
        world.guard.impersonate(world.session, support, ALICE, LAPTOP, reason="ticket 7")
        world.session["user"] = "alice"
        borrowed = world.websocket()
        await borrowed.until(1)
        assert borrowed.evidence.impersonator == "support"

        if how == "ended":
            world.guard.end_impersonation(world.session, ALICE, support, LAPTOP)
        elif how == "of the user":
            world.guard.end_all_sessions("alice")
        else:
            world.guard.end_all_sessions("support")

        assert await borrowed.until(2) == OVER
        await borrowed.done()
        if how != "of the actor":
            # The one that the actor had open before is closed at its next look.
            await asyncio.sleep(0.02)
            assert len(own.sent) == 1
            assert world.guard.recheck_connections("support") == 1
        assert await own.until(2) == OVER
        await own.done()

    run(scenario)
    assert [entry.get("actor") for entry in closed(caplog)].count("support") == 1


def test_a_route_reads_the_evidence_of_the_last_look() -> None:
    seen: list[float] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()
        while True:
            await websocket.receive_text()
            seen.append(websocket.state.session_assurance.verified_at)
            await websocket.send_text("seen")

    async def scenario() -> None:
        world = World(app)
        connection = world.websocket()
        await connection.until(1)
        for count in (2, 3):
            connection.incoming.put_nowait({"type": "websocket.receive", "text": "?"})
            await connection.until(count)
            await asyncio.sleep(0.01)
            asked = world.registry.asked
            world.guard.recheck_connections("alice")
            while world.registry.asked == asked:
                await asyncio.sleep(0.001)
        world.end()
        await connection.done()

    run(scenario)
    assert seen[0] < seen[1] <= time.time()


def test_a_message_and_an_open_connection_are_no_activity() -> None:
    async def scenario() -> None:
        registry = InMemorySessionRegistry()
        guard = SessionGuard(
            SessionArmorConfig(
                state_key="k" * 32, require_establish=True, registry_touch_interval=0
            ),
            registry=registry,
        )
        world = World(echo, guard=guard)
        connection = world.websocket()
        await connection.until(1)
        [before] = registry.records("alice")
        for count in range(2, 5):
            connection.incoming.put_nowait({"type": "websocket.receive", "text": "busy"})
            await connection.until(count)
            guard.recheck_connections("alice")
            await asyncio.sleep(0.01)
        assert list(registry.records("alice")) == [before]
        world.end()
        await connection.done()

    run(scenario)


def test_the_numbers_and_names_in_the_guide() -> None:
    assert f"Closed with code {_live.CLOSE_CODE} and the reason `{_live.CLOSE_REASON}`" in TEXT
    first, second = _connections.LIVE_MEDIA_TYPES
    assert f"media types `{first}` and `{second}`" in TEXT
    assert f"A look that takes more than {_live._PATIENCE} seconds has failed" in TEXT
    assert _connections._CHANCES == 1 and "One failed look is forgiven" in TEXT
    assert f"with the reason `{_live.FAILED}`" in TEXT
    # 10,000 connections and an interval of 20 seconds, of which a pause is 80 to 100 %.
    assert "with 10,000 connections and 20 seconds, about 500 a second" in TEXT
    assert "`recheck_interval` to 20 or less" in TEXT


def test_access_gate_wants_evidence_as_fresh_as_the_guide_says() -> None:
    policies = pytest.importorskip("access_gate")
    assert policies.SessionAssurancePolicy().max_verification_age == 30
    assert "refuses evidence that is more than 30 seconds old" in TEXT


def test_a_page_that_a_browser_would_open(caplog: pytest.LogCaptureFixture) -> None:
    """The whole of it with Starlette's own cookie session in front."""

    guard = engine()
    app = FastAPI()
    app.add_middleware(
        SessionArmorMiddleware,
        guard=guard,
        identity_resolver=lambda connection: (
            SessionIdentity(connection.session["user"]) if "user" in connection.session else None
        ),
        recheck_interval=20,
    )
    app.add_middleware(SessionMiddleware, secret_key="c" * 32)

    @app.post("/login")
    async def login(request: Request) -> dict[str, bool]:
        request.session["user"] = "alice"
        establish_session(request, ALICE)
        return {"ok": True}

    @app.websocket("/ws")
    async def ws(websocket: WebSocket) -> None:
        await websocket.accept()
        while True:
            await websocket.send_text(await websocket.receive_text())

    client = connected(app, client=("192.0.2.7", 50_000), base_url="https://testserver")
    client.post("/login")
    with client.websocket_connect("wss://testserver/ws") as socket:
        socket.send_text("hello")
        assert socket.receive_text() == "hello"
        assert guard.end_all_sessions("alice") == 1
        with pytest.raises(WebSocketDisconnect) as over:
            socket.receive_text()
    assert (over.value.code, over.value.reason) == (3000, "Session ended.")
    assert [entry["reason"] for entry in closed(caplog)] == ["session_ended"]
