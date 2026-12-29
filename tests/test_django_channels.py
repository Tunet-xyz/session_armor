"""Consumers of Channels, whose WebSockets end with the session of their user."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Callable, Iterator
from types import ModuleType
from typing import Any

import pytest

pytest.importorskip("channels")

from channels.auth import AuthMiddlewareStack, logout
from channels.generic.websocket import AsyncWebsocketConsumer, WebsocketConsumer
from channels.layers import get_channel_layer
from channels.routing import URLRouter
from django.test import override_settings
from django.urls import path

from session_armor.adapters.django import sessions
from session_armor.adapters.django.websockets import SessionSecurityWebSocketMiddleware
from tests import live_site
from tests.live_site import (
    CLOSED,
    OVER,
    Socket,
    browser,
    elsewhere,
    example,
    execute,
    run,
    signed_in,
    until,
    user,
)

pytestmark = pytest.mark.django_db(transaction=True)
#: What the consumers noted. Each test has a new one.
log: list[object] = []


@pytest.fixture(autouse=True)
def site(tmp_path) -> Iterator[None]:
    log.clear()
    layers = {"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}}
    with live_site.site(tmp_path), live_site.recorded(), override_settings(CHANNEL_LAYERS=layers):
        yield


@pytest.fixture(autouse=True)
def people(site) -> dict[str, str]:
    return live_site.create_people()


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Callable[[], list[dict]]:
    return live_site.audited(caplog)


class News(AsyncWebsocketConsumer):
    async def connect(self) -> None:
        await self.channel_layer.group_add("news", self.channel_name)
        await self.accept()
        await self.send(
            f"hello {self.scope['user']} on {self.scope['url_route']['kwargs']['page']}"
        )

    async def receive(self, text_data: str | None = None, bytes_data: bytes | None = None) -> None:
        if text_data == "work":
            await until(lambda: "may finish" in log)
            await self.send("one")
            await self.send("two")
            log.append("worked")
        elif text_data == "sign out":
            await logout(self.scope)
        else:
            evidence = self.scope["state"]["session_assurance"]
            await self.send(f"{text_data}: {evidence.reason}")

    async def news_item(self, event: dict[str, Any]) -> None:
        await self.send(event["text"])

    async def disconnect(self, code: int) -> None:
        await self.channel_layer.group_discard("news", self.channel_name)
        log.append(("disconnect", code))


class SyncNews(WebsocketConsumer):
    groups = ("news",)

    def connect(self) -> None:
        self.accept()
        self.send(f"hello {self.scope['user']} on {self.scope['url_route']['kwargs']['page']}")

    def receive(self, text_data: str | None = None, bytes_data: bytes | None = None) -> None:
        self.send(f"{text_data}: {self.scope['state']['session_assurance'].reason}")

    def news_item(self, event: dict[str, Any]) -> None:
        self.send(event["text"])

    def disconnect(self, code: int) -> None:
        log.append(("disconnect", code))


router = URLRouter(
    [path("ws/<str:page>/", News.as_asgi()), path("sync/<str:page>/", SyncNews.as_asgi())]
)


@pytest.mark.parametrize("url", ["/ws/front/", "/sync/front/"])
def test_a_consumer_is_told_and_leaves_its_groups(audit, url) -> None:
    async def scenario() -> None:
        first = await Socket(http, app=router, path=url).opened()
        second = await Socket(bob, app=router, path=url).opened()
        assert (first.heard, second.heard) == (["hello alice on front"], ["hello bob on front"])
        first.say("how")
        await until(lambda: len(first.heard) == 2)
        assert first.heard[-1] == "how: validated"
        layer = get_channel_layer()
        await layer.group_send("news", {"type": "news.item", "text": "extra"})
        await until(lambda: first.heard[-1] == second.heard[-1] == "extra")

        await elsewhere(browser(http).get, "/sign-out/")

        await first.done()
        assert first.sent[-1] == OVER
        assert log == [("disconnect", 3000)]
        assert len(layer.groups["news"]) == 1
        await layer.group_send("news", {"type": "news.item", "text": "more"})
        await until(lambda: second.heard[-1] == "more")
        assert first.heard[-1] == "extra"
        second.leave()
        await second.done()
        assert not layer.groups.get("news")

    http, bob = signed_in(), signed_in("bob")
    audit()
    run(scenario)
    assert sorted(each["event"] for each in audit()) == [
        "session.connection_closed",
        "session.ended",
    ]


def test_a_consumer_can_finish_what_it_is_doing_and_clean_up() -> None:
    async def scenario() -> None:
        socket = await Socket(http, app=router, path="/ws/front/").opened()
        socket.say("work")
        await asyncio.sleep(0.05)
        await elsewhere(sessions.end_all_sessions, alice)
        await until(lambda: socket.sent[-1] == OVER)
        assert log == []

        log.append("may finish")

        await socket.done()
        assert log == ["may finish", "worked", ("disconnect", 3000)]
        assert socket.heard == ["hello alice on front"]
        assert not get_channel_layer().groups.get("news")

    http, alice = signed_in(), user()
    run(scenario)


@pytest.mark.parametrize("who", [signed_in, browser])
def test_it_works_inside_the_stack_of_channels_too(who) -> None:
    async def scenario() -> None:
        served = AuthMiddlewareStack(SessionSecurityWebSocketMiddleware(router))
        socket = Socket(http, served=served, path="/ws/front/")
        if who is browser:
            await socket.done()
            assert socket.sent == [CLOSED]
            return
        await socket.opened()
        assert socket.heard == ["hello alice on front"]
        await elsewhere(browser(http).get, "/sign-out/")
        await socket.done()
        assert socket.sent[-1] == OVER

    http = who()
    run(scenario)


def test_the_asgi_application_of_the_guide(monkeypatch: pytest.MonkeyPatch) -> None:
    class ChatConsumer(AsyncWebsocketConsumer):
        async def connect(self) -> None:
            evidence = self.scope["state"]["session_assurance"]
            await self.accept()
            await self.send(f"hello {self.scope['user']}, {evidence.reason}")

    consumers = ModuleType("shop.consumers")
    consumers.ChatConsumer = ChatConsumer  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "shop", ModuleType("shop"))
    monkeypatch.setitem(sys.modules, "shop.consumers", consumers)
    application = execute(example("ProtocolTypeRouter"))["application"]

    async def scenario() -> None:
        nobody = Socket(browser(), served=application, path="/ws/chat/")
        await nobody.done()
        assert nobody.sent == [CLOSED]
        page = (b"origin", b"https://elsewhere.example")
        theirs = Socket(http, served=application, path="/ws/chat/", headers=(page,))
        await theirs.done()
        assert theirs.sent == [CLOSED]

        socket = await Socket(http, served=application, path="/ws/chat/").opened()
        assert socket.heard == ["hello alice, validated"]
        await elsewhere(browser(http).get, "/sign-out/")
        await socket.done()
        assert socket.sent[-1] == OVER

    http = signed_in()
    run(scenario)


def test_a_consumer_that_signs_its_user_out_ends_its_own_connection() -> None:
    async def scenario() -> None:
        socket = await Socket(http, app=router, path="/ws/front/").opened()
        socket.say("sign out")
        await asyncio.sleep(0.05)
        assert await elsewhere(sessions.recheck_connections, alice) == 1
        await socket.done()
        assert socket.sent[-1] == OVER

    http, alice = signed_in(), user()
    run(scenario)
    assert http.get("/me/").json()["user"] is None


def test_an_address_without_a_consumer_is_an_error_of_the_router() -> None:
    async def scenario() -> None:
        with pytest.raises(ValueError, match="No route found"):
            await Socket(http, app=router, path="/nowhere/").done()

    http = signed_in()
    run(scenario)
