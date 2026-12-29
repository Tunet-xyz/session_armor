"""A Django site whose users keep connections open, for the tests of these connections."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path
from typing import Any

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.db import connections
from django.db.backends.signals import connection_created
from django.test import Client, override_settings

from session_armor import SessionAssurance, _connections
from session_armor.adapters.django import SessionSecurityMiddleware
from session_armor.adapters.django.websockets import SessionSecurityWebSocketMiddleware
from session_armor.registry import InMemorySessionRegistry
from tests import live_urls
from tests.live_urls import Feed

URLS = "tests.live_urls"
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
    "session_armor.adapters.django.AuditMiddleware",
]
DATABASE = "django.contrib.sessions.backends.db"
COOKIES = "django.contrib.sessions.backends.signed_cookies"
STORES = [
    DATABASE,
    "django.contrib.sessions.backends.cache",
    "django.contrib.sessions.backends.cached_db",
    "django.contrib.sessions.backends.file",
    "session_armor.adapters.django.backends.db",
    "session_armor.adapters.django.backends.cached_db",
    "session_armor.adapters.django.backends.cache",
]
RECORDS = "session_armor.adapters.django.registry.store.DatabaseSessionRegistry"
UA = "Laptop/1.0"
ADDRESS = "192.0.2.7"
#: Longer than any test takes: what happens before is not the interval's doing.
LONG = 3_600
CLOSED = {"type": "websocket.close", "code": 3000}
OVER = {**CLOSED, "reason": "Session ended."}
GUIDE = Path(__file__).resolve().parents[1] / "docs" / "connections.md"


def example(about: str) -> str:
    """The Python code of the guide that has this in it."""

    blocks = re.findall(r"```python\n(.*?)```", GUIDE.read_text(encoding="utf-8"), re.DOTALL)
    [found] = (block for block in blocks if about in block)
    return found


def execute(source: str, **names: Any) -> dict[str, Any]:
    """What an example of the guide leaves behind."""

    exec(compile(source, GUIDE.name, "exec"), names)  # noqa: S102
    return {name: value for name, value in names.items() if name != "__builtins__"}


def _read_beside_writers(connection: Any, **_: object) -> None:
    """In memory, SQLite refuses to read a table that another connection writes to."""

    if connection.vendor == "sqlite":
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA read_uncommitted = 1")


@contextmanager
def site(directory: Path) -> Iterator[None]:
    """The site, which has to leave no connection open."""

    connection_created.connect(_read_beside_writers)
    user_logged_in.connect(SessionSecurityMiddleware.establish_on_login)
    user_logged_out.connect(SessionSecurityMiddleware.forget_on_logout)
    live_urls.feed = Feed()
    try:
        with override_settings(
            ROOT_URLCONF=URLS,
            MIDDLEWARE=MIDDLEWARE,
            SESSION_FILE_PATH=str(directory),
            SESSION_ARMOR_STATE_KEY="k" * 32,
            SESSION_ARMOR_REQUIRE_ESTABLISH=True,
            SESSION_ARMOR_RECHECK_INTERVAL=LONG,
            PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"],
        ):
            yield
    finally:
        user_logged_in.disconnect(SessionSecurityMiddleware.establish_on_login)
        user_logged_out.disconnect(SessionSecurityMiddleware.forget_on_logout)
        connection_created.disconnect(_read_beside_writers)
        left = dict(_connections._open)
        _connections._start_over()
    assert left == {}


def create_people() -> dict[str, str]:
    """The identifier of each user."""

    create = get_user_model().objects.create_user
    return {
        name: str(create(name, f"{name}@example.com", "secret").pk)
        for name in ("alice", "bob", "staff")
    }


def audited(caplog: pytest.LogCaptureFixture) -> Callable[[], list[dict]]:
    """Returns the events of sessions since it was last called."""

    caplog.set_level(logging.DEBUG, "security.audit")

    def events() -> list[dict]:
        found = [
            json.loads(item.getMessage().split(" ", 1)[1])
            for item in caplog.records
            if item.name == "security.audit"
        ]
        caplog.clear()
        return [event for event in found if event["event"].startswith("session.")]

    return events


def recorded() -> Any:
    """A site that keeps a record of each session."""

    return override_settings(SESSION_ARMOR_REGISTRY=InMemorySessionRegistry())


def browser(copy_of: Client | None = None) -> Client:
    http = Client(HTTP_USER_AGENT=UA, REMOTE_ADDR=ADDRESS)
    if copy_of is not None:
        # Another tab.
        http.cookies = copy_of.cookies
    return http


def cookie_header(http: Client) -> tuple[bytes, bytes]:
    cookies = "; ".join(f"{name}={each.value}" for name, each in http.cookies.items())
    return b"cookie", cookies.encode()


def user(name: str = "alice") -> Any:
    return get_user_model().objects.get(username=name)


def signed_in(name: str = "alice") -> Client:
    http = browser()
    assert http.get(f"/sign-in/{name}/").status_code == 200
    return http


async def until(true: Callable[[], object], seconds: float = 20) -> None:
    deadline = time.monotonic() + seconds
    while not true():
        assert time.monotonic() < deadline
        await asyncio.sleep(0.002)


async def elsewhere(work: Callable[..., Any], *given: Any) -> Any:
    """What another request does meanwhile, in a thread of its own."""

    def run() -> Any:
        try:
            return work(*given)
        finally:
            for each in connections.all(initialized_only=True):
                if each.connection is not None:
                    # close() leaves one to a database in memory open.
                    each.connection.close()
                    each.connection = None

    with ThreadPoolExecutor(1) as pool:
        return await asyncio.get_running_loop().run_in_executor(pool, run)


def run(scenario: Callable[[], Awaitable[None]]) -> None:
    async def scene() -> None:
        await scenario()
        others = asyncio.all_tasks() - {asyncio.current_task()}
        assert not others, others
        assert _connections._open == {}

    asyncio.run(scene())


# --- WebSockets -------------------------------------------------------------------------------


class Echo:
    """An application that greets, answers each message and notes its end."""

    def __init__(self) -> None:
        self.scope: dict[str, Any] = {}
        self.log: list[object] = []

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        # As one that routes does: it copies the scope.
        self.scope = {**scope}
        assert (await receive())["type"] == "websocket.connect"
        await send({"type": "websocket.accept"})
        await self.go_on(receive, send)

    async def go_on(self, receive: Any, send: Any) -> None:
        await send({"type": "websocket.send", "text": f"hello {self.scope['user']}"})
        while (message := await receive())["type"] == "websocket.receive":
            await send({"type": "websocket.send", "text": message["text"].upper()})
        self.log.append((message["type"], message["code"]))

    @property
    def evidence(self) -> SessionAssurance:
        """What the application knows about the session now."""

        return self.scope["state"]["session_assurance"]


class Socket:
    """A WebSocket to the site through an ASGI server, and what that was told."""

    def __init__(
        self,
        http: Client,
        *,
        app: Any = None,
        served: Any = None,
        path: str = "/ws/",
        scheme: str = "ws",
        host: str = "testserver",
        agent: str = UA,
        address: str = ADDRESS,
        headers: tuple[tuple[bytes, bytes], ...] = (),
        scope: Mapping[str, Any] | None = None,
        **options: Any,
    ) -> None:
        self.app = Echo() if app is None else app
        self.sent: list[dict[str, Any]] = []
        self.incoming: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.incoming.put_nowait({"type": "websocket.connect"})
        self.scope = {
            "type": "websocket",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "scheme": scheme,
            "path": path,
            "query_string": b"",
            "headers": [
                (b"host", host.encode()),
                cookie_header(http),
                (b"user-agent", agent.encode()),
                *headers,
            ],
            "client": (address, 50_000),
            "server": ("testserver", 80),
            "subprotocols": [],
            **(scope or {}),
        }
        if served is None:
            served = SessionSecurityWebSocketMiddleware(self.app, **options)
        self.task = asyncio.ensure_future(served(self.scope, self.incoming.get, self.send))

    async def send(self, message: dict[str, Any]) -> None:
        self.sent.append(message)

    def say(self, text: str) -> None:
        self.incoming.put_nowait({"type": "websocket.receive", "text": text})

    def leave(self) -> None:
        self.incoming.put_nowait({"type": "websocket.disconnect", "code": 1001})

    @property
    def heard(self) -> list[str]:
        return [each["text"] for each in self.sent if each["type"] == "websocket.send"]

    @property
    def evidence(self) -> SessionAssurance:
        return self.app.evidence

    async def opened(self) -> Socket:
        await until(lambda: self.heard or self.task.done())
        assert self.heard, (self.sent, self.task)
        # The application waits for a message.
        await asyncio.sleep(0.01)
        return self

    async def done(self) -> None:
        await asyncio.wait_for(self.task, 20)


def opens(http: Client, **how: Any) -> bool:
    """Whether the browser gets a WebSocket. The application hears of no other one."""

    answers = []

    async def scenario() -> None:
        socket = Socket(http, **how)
        await until(lambda: socket.heard or socket.task.done())
        if socket.heard:
            socket.leave()
        await socket.done()
        if not socket.heard:
            assert socket.sent == [CLOSED]
            assert socket.app.scope == {}
        answers.append(bool(socket.heard))

    run(scenario)
    return answers[0]


def stored(http: Client) -> Any:
    """The browser's session as the server has it."""

    engine = import_module(settings.SESSION_ENGINE)
    return engine.SessionStore(http.cookies["sessionid"].value)


# --- what can happen to a user ----------------------------------------------------------------


def deactivate() -> None:
    get_user_model().objects.filter(username="alice").update(is_active=False)


def delete() -> None:
    user().delete()


def set_password() -> None:
    alice = user()
    alice.set_password("another")
    alice.save()


def change_address() -> None:
    get_user_model().objects.filter(username="alice").update(email="mallory@example.com")


def ignore() -> None:
    pass
