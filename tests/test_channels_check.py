"""``check --deploy`` finds consumers of Channels that get a session nobody has looked at."""

from __future__ import annotations

import functools
import sys
from typing import Any

import pytest

pytest.importorskip("channels", reason="Channels is needed here")

from channels.auth import AuthMiddlewareStack
from channels.generic.http import AsyncHttpConsumer
from channels.generic.websocket import AsyncWebsocketConsumer
from channels.routing import ChannelNameRouter, ProtocolTypeRouter, URLRouter
from channels.security.websocket import AllowedHostsOriginValidator
from channels.sessions import SessionMiddlewareStack
from django.core import checks as django_checks
from django.core.asgi import get_asgi_application
from django.test import override_settings
from django.urls import path, re_path

from session_armor.adapters.django import checks as armor_checks
from session_armor.adapters.django.websockets import SessionSecurityWebSocketMiddleware
from tests.test_checks import AUTH, GOOD, HARDENED, SESSIONS

HERE = sys.modules[__name__]


class Chat(AsyncWebsocketConsumer):
    pass


class News(AsyncWebsocketConsumer):
    pass


class Events(AsyncHttpConsumer):
    pass


def found(application: object, monkeypatch: pytest.MonkeyPatch, **changed: Any) -> list[Any]:
    monkeypatch.setattr(HERE, "application", application, raising=False)
    asgi = {"ASGI_APPLICATION": f"{__name__}.application"}
    with override_settings(**{**HARDENED, **asgi, **changed}):
        return armor_checks.check_consumers()


def names(application: object, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The consumers that the check names, without the module they are all in."""

    messages = found(application, monkeypatch)
    if not messages:
        return []
    (message,) = messages
    assert (message.id, message.level) == ("session_armor.W031", django_checks.WARNING)
    said = message.msg.removeprefix("Nobody has looked at the session that Channels gives to ")
    return said.partition(". Nothing in ")[0].replace(f"{__name__}.", "").split(", ")


def chat() -> URLRouter:
    return URLRouter([path("ws/chat/", Chat.as_asgi())])


def site(websocket: object) -> ProtocolTypeRouter:
    return ProtocolTypeRouter({"http": get_asgi_application(), "websocket": websocket})


class Wrapper:
    """As those of error trackers and tracing are."""

    def __init__(self, app: object) -> None:
        self.app = app
        self.itself = self
        self.name = "wrapper"

    async def __call__(self, scope: object, receive: object, send: object) -> None: ...


def wrapped(app: Any) -> object:
    @functools.wraps(app)
    async def around(scope: object, receive: object, send: object) -> None:
        await app(scope, receive, send)

    return around


class Closed:
    """Nobody can see from outside what is in it."""

    __slots__ = ("_app",)

    def __init__(self, app: object) -> None:
        self._app = app

    async def __call__(self, scope: object, receive: object, send: object) -> None: ...


async def plain(scope: object, receive: object, send: object) -> None: ...


@pytest.mark.parametrize(
    "application",
    [
        site(AuthMiddlewareStack(chat())),
        site(AllowedHostsOriginValidator(AuthMiddlewareStack(chat()))),
        # Without a user, but with the session.
        site(SessionMiddlewareStack(chat())),
        site(URLRouter([path("in/", AuthMiddlewareStack(chat()))])),
        site(AuthMiddlewareStack(Chat.as_asgi())),
        site(AuthMiddlewareStack(Wrapper(wrapped(chat())))),
        Wrapper(wrapped(Wrapper(site(AuthMiddlewareStack(chat()))))),
        AuthMiddlewareStack(site(chat())),
        AuthMiddlewareStack(chat()),
    ],
)
def test_a_consumer_that_trusts_the_session_is_named(application, monkeypatch) -> None:
    assert names(application, monkeypatch) == ["Chat"]


@pytest.mark.parametrize(
    "application",
    [
        site(SessionSecurityWebSocketMiddleware(chat())),
        site(SessionSecurityWebSocketMiddleware(AuthMiddlewareStack(chat()))),
        site(AuthMiddlewareStack(SessionSecurityWebSocketMiddleware(chat()))),
        SessionSecurityWebSocketMiddleware(site(AuthMiddlewareStack(chat()))),
        Wrapper(site(wrapped(SessionSecurityWebSocketMiddleware(chat())))),
        # These get no session. They are open to everybody, or have tokens.
        site(chat()),
        site(AllowedHostsOriginValidator(chat())),
        # There are none.
        get_asgi_application(),
        ProtocolTypeRouter({"http": get_asgi_application()}),
        ProtocolTypeRouter({"channel": ChannelNameRouter({"mail": Chat.as_asgi()})}),
        site(AuthMiddlewareStack(URLRouter([]))),
        # It cannot be told.
        site(AuthMiddlewareStack(Closed(chat()))),
        Closed(site(AuthMiddlewareStack(chat()))),
        site(AuthMiddlewareStack(plain)),
        plain,
        None,
        "tests",
    ],
)
def test_others_are_not(application, monkeypatch, caplog) -> None:
    assert found(application, monkeypatch) == []
    assert caplog.records == []


def test_each_route_counts(monkeypatch) -> None:
    routes = [
        path("ws/chat/", SessionSecurityWebSocketMiddleware(Chat.as_asgi())),
        path("ws/news/", AuthMiddlewareStack(News.as_asgi())),
        path("ws/open/", Chat.as_asgi()),
    ]
    assert names(site(URLRouter(routes)), monkeypatch) == ["News"]


def test_the_same_consumer_with_a_session_and_without(monkeypatch) -> None:
    consumer = chat()
    for order in (1, -1):
        routes = [path("open/", consumer), path("chat/", AuthMiddlewareStack(consumer))][::order]
        assert names(site(URLRouter(routes)), monkeypatch) == ["Chat"]


def test_a_consumer_of_requests_counts_as_well(monkeypatch) -> None:
    """Nothing in MIDDLEWARE runs for these either."""

    application = ProtocolTypeRouter(
        {
            "http": URLRouter(
                [
                    path("events/", AuthMiddlewareStack(Events.as_asgi())),
                    re_path(r"", get_asgi_application()),
                ]
            ),
            "websocket": SessionSecurityWebSocketMiddleware(chat()),
        }
    )
    assert names(application, monkeypatch) == ["Events"]
    (message,) = found(application, monkeypatch)
    assert "consumers of HTTP requests" in message.hint


def test_three_are_named_and_the_others_counted(monkeypatch) -> None:
    many = [type(f"Room{number}", (Chat,), {}) for number in range(5)]
    assert {each.__module__ for each in many} == {__name__}
    routes = [path(f"{each.__name__}/", each.as_asgi()) for each in many]

    first = names(site(AuthMiddlewareStack(URLRouter(routes))), monkeypatch)
    assert first == ["Room0", "Room1", "Room2 and 2 more"]
    first = names(site(AuthMiddlewareStack(URLRouter(routes[:3]))), monkeypatch)
    assert first == ["Room0", "Room1", "Room2"]


def test_an_empty_closure_is_no_obstacle(monkeypatch) -> None:
    def around() -> object:
        async def application(scope: object, receive: object, send: object) -> None:
            await (later or app)(scope, receive, send)

        app = AuthMiddlewareStack(chat())
        if False:
            later = None
        return application

    assert names(site(around()), monkeypatch) == ["Chat"]


@pytest.mark.parametrize(
    "changed",
    [
        {"ASGI_APPLICATION": None},
        {"ASGI_APPLICATION": ""},
        # Then there is a message of its own.
        {"MIDDLEWARE": [SESSIONS, AUTH]},
    ],
)
def test_there_is_nothing_to_say(changed, monkeypatch, caplog) -> None:
    unverified = site(AuthMiddlewareStack(chat()))
    assert found(unverified, monkeypatch) != []
    assert found(unverified, monkeypatch, **changed) == []
    assert caplog.records == []


@pytest.mark.parametrize("path", ["missing.asgi.application", f"{__name__}.missing", "asgi"])
def test_an_application_that_cannot_be_imported_stops_nothing(path, monkeypatch, caplog) -> None:
    assert found(None, monkeypatch, ASGI_APPLICATION=path) == []

    (said,) = caplog.records
    assert (said.name, said.levelname) == ("session_armor.session", "WARNING")
    assert said.getMessage() == "SessionArmor could not look at ASGI_APPLICATION"
    assert said.exc_info


def test_nothing_is_imported_for_a_site_without_channels(monkeypatch, caplog) -> None:
    monkeypatch.setattr(armor_checks, "find_spec", lambda _name: None)
    assert found(None, monkeypatch, ASGI_APPLICATION="missing.asgi.application") == []
    assert caplog.records == []


@pytest.mark.parametrize("module", ["channels.routing", "channels.sessions"])
def test_an_application_that_does_not_use_channels_has_no_consumers(
    module, monkeypatch, caplog
) -> None:
    application = site(AuthMiddlewareStack(chat()))
    monkeypatch.delitem(sys.modules, module)
    assert found(application, monkeypatch) == []
    assert caplog.records == []


def test_what_a_class_has_is_not_served(monkeypatch) -> None:
    class Examples:
        chat = AuthMiddlewareStack(chat())

    application = Wrapper(site(SessionSecurityWebSocketMiddleware(chat())))
    application.examples = Examples
    assert found(application, monkeypatch) == []
    application.examples = Examples.chat
    assert names(application, monkeypatch) == ["Chat"]


def test_it_is_a_check_of_a_deployment(monkeypatch) -> None:
    monkeypatch.setattr(HERE, "application", site(AuthMiddlewareStack(chat())), raising=False)
    with override_settings(MIDDLEWARE=GOOD, ASGI_APPLICATION=f"{__name__}.application"):
        for deploy in (False, True):
            messages = django_checks.run_checks(
                tags=[django_checks.Tags.security], include_deployment_checks=deploy
            )
            assert ("session_armor.W031" in {each.id for each in messages}) is deploy
