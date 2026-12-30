"""Whose pages get a WebSocket of a FastAPI or Starlette application."""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import Callable
from typing import Any

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")

from starlette.responses import JSONResponse  # noqa: E402
from starlette.websockets import WebSocket, WebSocketDisconnect  # noqa: E402

from session_armor import (  # noqa: E402
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor.adapters.starlette import SessionArmorMiddleware  # noqa: E402

from .test_live_connections import AGENT, Registry, Server, World, engine, run  # noqa: E402

SHOP = "https://shop.example"
APP = "https://app.example.com"
EVIL = "https://evil.example"
#: What a server makes a 403 of, as the WebSocket was not accepted.
REFUSED = {"type": "websocket.close", "code": 1008}

Audit = Callable[[], list[dict[str, Any]]]


class App:
    """Accepts every WebSocket it hears of, and answers every request."""

    def __init__(self) -> None:
        self.served: list[str] = []

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        self.served.append(scope["state"]["session_assurance"].reason)
        if scope["type"] == "http":
            await JSONResponse(self.served[-1])(scope, receive, send)
            return
        websocket = WebSocket(scope, receive, send)
        await websocket.accept()
        with contextlib.suppress(WebSocketDisconnect):
            await websocket.receive_text()


def shop(**options: Any) -> World:
    return World(App(), **options)


def ask(world: World, *origins: str, visitor: bool = False, kind: str = "websocket", **how: Any):
    """What the page is told, and what the application was."""

    headers = [
        (b"host", how.pop("host", "shop.example").encode()),
        (b"user-agent", how.pop("agent", AGENT).encode()),
        *((b"origin", origin.encode()) for origin in origins),
    ]
    session = {} if visitor else dict(world.session)
    told: list[dict[str, Any]] = []
    served = world.app.app.served
    before = len(served)

    async def scenario() -> None:
        scope = {"scheme": "wss" if kind == "websocket" else "https", "headers": headers, **how}
        connection = Server(world.app, kind, session, **scope)
        told.append(await connection.until(1))
        if told[0]["type"] == "websocket.accept":
            connection.incoming.put_nowait({"type": "websocket.disconnect", "code": 1001})
        await connection.done()

    run(scenario)
    if kind == "websocket":
        assert session == ({} if visitor else world.session)
    return told[0], served[before:]


def opens(world: World, *origins: str, **how: Any) -> bool:
    told, served = ask(world, *origins, **how)
    if told["type"] == "websocket.accept":
        assert served == ["unauthenticated" if how.get("visitor") else "validated"]
        return True
    # The application has not heard of it.
    assert (told, served) == (REFUSED, [])
    return False


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Audit:
    """The audit events since it was last called."""

    caplog.set_level(logging.INFO)

    def events() -> list[dict[str, Any]]:
        found = [
            json.loads(record.getMessage().partition(" ")[2])
            for record in caplog.records
            if record.name == "security.audit"
        ]
        caplog.clear()
        return found

    return events


# -- whose pages --------------------------------------------------------------


@pytest.mark.parametrize("interval", [None, 3_600])
@pytest.mark.parametrize("visitor", [False, True])
def test_a_page_of_another_site_gets_none(visitor: bool, interval: int | None) -> None:
    world = shop(recheck_interval=interval)

    assert opens(world, SHOP, visitor=visitor)
    assert opens(world, visitor=visitor)  # No browser.
    for origins in ((EVIL,), ("null",), (f"{SHOP}:8443",), ("http://shop.example",), (SHOP, SHOP)):
        assert not opens(world, *origins, visitor=visitor)


def test_the_scheme_and_the_host_are_those_of_the_connection() -> None:
    world = shop()
    assert opens(world, "http://localhost:8000", host="localhost:8000", scheme="ws")
    assert not opens(world, "http://localhost:5173", host="localhost:8000", scheme="ws")
    # Behind a proxy that does not say that it ended TLS.
    assert opens(world, SHOP, scheme="ws")
    # And behind one that does not say what it was asked for.
    assert not opens(world, SHOP, host="127.0.0.1:8000")
    assert opens(world, SHOP, host="SHOP.example:443")


def test_a_server_need_not_name_the_scheme() -> None:
    world = shop()

    async def scenario() -> None:
        headers = [(b"host", b"shop.example"), (b"origin", b"http://shop.example")]
        connection = Server(world.app, "websocket", {}, headers=headers)
        assert "scheme" not in connection.scope
        assert (await connection.until(1))["type"] == "websocket.accept"
        connection.incoming.put_nowait({"type": "websocket.disconnect", "code": 1001})
        await connection.done()

    run(scenario)


@pytest.mark.parametrize("visitor", [False, True])
def test_the_pages_of_the_sites_that_are_listed_get_one(visitor: bool) -> None:
    world = shop(websocket_origins=[APP, "https://*.example.org", "http://localhost:5173"])

    for page in (SHOP, APP, "https://a.b.example.org", "http://localhost:5173"):
        assert opens(world, page, visitor=visitor)
    for page in (EVIL, "https://example.org", "https://x.app.example.com", "http://localhost"):
        assert not opens(world, page, visitor=visitor)


def test_none_is_for_the_pages_of_any_site() -> None:
    world = shop(websocket_origins=None)
    assert opens(world, EVIL) and opens(world, "null") and opens(world, EVIL, visitor=True)
    # That is all it turns off.
    assert not opens(world, EVIL, agent="Thief/1.0")


def test_on_exempt_paths_nobody_asks() -> None:
    world = shop(exempt_paths=("/public/",))

    told, served = ask(world, EVIL, path="/public/ticker")
    assert (told["type"], served) == ("websocket.accept", ["exempt_path"])
    assert not opens(world, EVIL, path="/ticker")


def test_requests_are_left_to_what_browsers_and_other_middleware_do_about_them() -> None:
    told, served = ask(shop(), EVIL, kind="http")
    assert (told["type"], told["status"], served) == ("http.response.start", 200, ["validated"])


@pytest.mark.parametrize(
    ("listed", "why"),
    [
        (APP, "a sequence"),
        (["*"], "Set it to None"),
        (["app.example.com"], "is no origin"),
        ([f"{APP}/"], "is no origin"),
        (["wss://app.example.com"], "is no origin"),
    ],
)
def test_a_list_that_would_not_do_what_it_says_is_refused(listed: Any, why: str) -> None:
    with pytest.raises(SessionConfigurationError, match=why):
        SessionArmorMiddleware(
            App(), guard=engine(), identity_resolver=lambda _: None, websocket_origins=listed
        )


# -- what a refusal does ------------------------------------------------------


@pytest.mark.parametrize("in_thread", [False, True])
def test_a_refusal_says_who_it_was_and_ends_nothing(in_thread: bool, audit: Audit) -> None:
    world = shop(evaluate_in_thread=in_thread)
    kept = world.registry.records("alice")
    [began] = audit()

    for _ in range(3):
        assert not opens(world, EVIL)

    [event] = audit()
    assert event == {
        "event": "session.connection_refused",
        "reason": "foreign_origin",
        "origin": EVIL,
        "connection": "websocket",
        "uid": "alice",
        "sid": began["sid"],
        "ip_hash": began["ip_hash"],
    }
    assert world.registry.records("alice") == kept
    assert opens(world, SHOP)
    assert audit() == []


def test_a_visitor_who_is_refused_is_a_line_in_the_log(
    audit: Audit, caplog: pytest.LogCaptureFixture
) -> None:
    world = shop()
    audit()
    for _ in range(3):
        assert not opens(world, EVIL, visitor=True)

    [line] = [each for each in caplog.records if each.name == "session_armor.session"]
    assert line.levelno == logging.WARNING
    assert f"to a page of {EVIL}. The server takes this site for {SHOP}. If" in line.getMessage()
    assert audit() == []


def test_a_session_that_is_over_opens_nothing_and_is_ended_by_a_request(
    audit: Audit, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = shop()
    monkeypatch.setattr("session_armor.adapters.starlette.time.time", lambda: 9e9)
    kept = world.registry.records("alice")
    audit()

    assert not opens(world, SHOP)
    [event] = audit()
    assert (event["event"], event["reason"]) == ("session.connection_refused", "absolute_timeout")
    assert world.registry.records("alice") == kept

    headers = [(b"user-agent", AGENT.encode())]

    async def scenario() -> None:
        request = Server(world.app, "http", dict(world.session), headers=headers)
        assert (await request.until(1))["status"] == 401
        await request.done()

    run(scenario)
    assert [each["event"] for each in audit()] == ["session.terminated"]
    assert world.registry.records("alice") == ()


def test_the_event_names_who_uses_the_session_of_somebody_else(audit: Audit) -> None:
    registry = Registry()
    world = shop(guard=engine(registry))
    staff, client = SessionIdentity("staff"), ClientContext("10.0.0.1", user_agent=AGENT)
    session: dict[str, object] = {"user": "staff"}
    world.guard.establish(session, staff, client)
    world.guard.impersonate(session, staff, SessionIdentity("alice"), client, reason="t-1")
    world.session = {**session, "user": "alice"}
    audit()

    assert opens(world, SHOP) and not opens(world, EVIL)
    [event] = audit()
    assert (event["uid"], event["actor"]) == ("alice", "staff")


def test_a_client_that_is_only_observed_is_reported_once(audit: Audit) -> None:
    told: list[tuple[str, tuple[str, ...]]] = []
    observing = SessionArmorConfig(
        state_key="k" * 32, require_establish=True, binding_enforcement="observe"
    )
    world = shop(
        guard=SessionGuard(observing),
        on_binding_change=lambda connection, factors: told.append((connection.url.path, factors)),
    )
    audit()

    # The WebSocket cannot store what the session is bound to now.
    for _ in range(3):
        assert opens(world, SHOP, agent="Phone/2.0", path="/ws")
    assert opens(world, SHOP)

    assert [(each["event"], each["factors"]) for each in audit()] == [
        ("session.binding_changed", ["user_agent"])
    ]
    assert told == [("/ws", ("user_agent",))]
