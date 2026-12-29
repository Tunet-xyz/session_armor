"""The code in docs/timeouts.md, run as it is written there, and what it says."""

from __future__ import annotations

import inspect
import json
import re
from pathlib import Path
from typing import Any

import pytest
from django.test import RequestFactory, override_settings

from session_armor import SessionArmorConfig, SessionGuard, TimeLeft
from session_armor._activity import page_status
from session_armor.adapters.django import SessionSecurityMiddleware
from session_armor.adapters.django.checks import check_configuration
from session_armor.mcp import server as mcp_server

DOCS = Path(__file__).resolve().parents[1] / "docs"
GUIDE = (DOCS / "timeouts.md").read_text(encoding="utf-8")
CONNECTIONS = (DOCS / "connections.md").read_text(encoding="utf-8")
# The guide's lines are wrapped where they happen to be.
TEXT = " ".join(GUIDE.split())
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
]


def blocks(language: str, text: str = GUIDE) -> list[str]:
    return re.findall(rf"```{language}\n(.*?)```", text, re.DOTALL)


PASSIVE, PASSIVE_IN_DJANGO, OVERRIDDEN, STATUS, STATUS_IN_DJANGO = blocks("python")
[ANSWER], [PAGE], [SCRIPT] = blocks("json"), blocks("html"), blocks("js")


def execute(source: str, **names: Any) -> dict[str, Any]:
    exec(compile(source, "timeouts.md", "exec"), names)  # noqa: S102
    return {name: value for name, value in names.items() if name != "__builtins__"}


@pytest.fixture
def guard() -> SessionGuard:
    return SessionGuard(SessionArmorConfig(state_key="k" * 32, require_establish=True))


@pytest.mark.parametrize(
    ("source", "option", "value"),
    [(PASSIVE, "passive_paths", ("/unread", "/presence")), (STATUS, "status_path", "/session")],
)
def test_the_options_are_written_as_they_are_there(
    guard: SessionGuard, source: str, option: str, value: object
) -> None:
    fastapi = pytest.importorskip("fastapi")
    from session_armor.adapters.starlette import SessionArmorMiddleware

    app = fastapi.FastAPI()
    execute(
        source,
        app=app,
        guard=guard,
        identity=lambda connection: None,
        SessionArmorMiddleware=SessionArmorMiddleware,
    )

    [added] = app.user_middleware
    assert added.kwargs[option] == value
    assert getattr(added.cls(app, **added.kwargs), option) == value


def test_flask_has_the_same_options(guard: SessionGuard) -> None:
    pytest.importorskip("flask")
    from session_armor.adapters.flask import FlaskSessionArmor

    options = inspect.signature(FlaskSessionArmor).parameters
    assert {"passive_paths", "status_path"} <= set(options)
    assert GUIDE.count("`FlaskSessionArmor` has the same option.") == 2


@pytest.mark.parametrize("source", [PASSIVE_IN_DJANGO, STATUS_IN_DJANGO])
def test_the_settings_are_written_as_they_are_there(source: str) -> None:
    settings = execute(source)

    [(name, value)] = settings.items()
    with override_settings(MIDDLEWARE=MIDDLEWARE, SESSION_ARMOR_STATE_KEY="k" * 32, **settings):
        assert check_configuration() == []
        middleware = SessionSecurityMiddleware(lambda request: None)
        if name == "SESSION_ARMOR_PASSIVE_PATHS":
            assert middleware.is_passive(RequestFactory().get("/unread/count"))
            assert not middleware.is_passive(RequestFactory().get("/unread-mail"))
        else:
            assert value == "/session"


def test_a_site_whose_paths_do_not_tell() -> None:
    names = execute(OVERRIDDEN, SessionSecurityMiddleware=SessionSecurityMiddleware)
    middleware = names["SiteSessionSecurity"](lambda request: None)
    ask = RequestFactory().get

    assert middleware.is_passive(ask("/query", {"query": "unread-count"})) is True
    assert middleware.is_passive(ask("/query", {"query": "save-note"})) is False
    with override_settings(SESSION_ARMOR_PASSIVE_PATHS=["/unread/"]):
        assert middleware.is_passive(ask("/unread/")) is True


def test_what_a_page_reads() -> None:
    assert json.loads(ANSWER) == page_status(TimeLeft(1_650, 27_000))
    assert f"`{json.dumps(page_status(None))}`" in TEXT


def test_the_scripts_ask_where_the_guide_has_them_answered() -> None:
    [reconnect] = blocks("js", CONNECTIONS)
    path = re.escape(json.dumps(execute(STATUS_IN_DJANGO)["SESSION_ARMOR_STATUS_PATH"]))
    assert re.findall(rf"fetch\({path}", SCRIPT) and SCRIPT.count("fetch(") == 1
    assert re.findall(rf"fetch\({path}\)", reconnect) and reconnect.count("fetch(") == 1

    known = set(page_status(TimeLeft(1, 1)))
    assert set(re.findall(r"session\.(\w+)", SCRIPT)) == known
    assert set(re.findall(r"session\.(\w+)", reconnect)) <= known


def test_the_script_finds_what_the_page_has() -> None:
    asked = set(re.findall(r'querySelector\("#([\w-]+)"\)', SCRIPT))
    assert asked == {"idle", "ending"}
    assert asked <= set(re.findall(r'id="([\w-]+)"', PAGE))
    assert PAGE.count("<button") == 1
    # The page says two minutes, the script waits for them, and so does the text.
    [seconds] = re.findall(r"const WARNING = (\d+);", SCRIPT)
    assert int(seconds) == 120 and PAGE.count("less than two minutes") == 2
    # WCAG 2.2.1 wants 20 seconds. The page can be asked late, by a second or so.
    assert int(seconds) >= 20 + 10
    # The page asks this often while the question is open, and at least so often otherwise.
    assert "asks the server every 10 seconds" in TEXT and "let next = 10;" in SCRIPT
    assert "up to 10 minutes after something else" in TEXT and ", 600)" in SCRIPT


def test_the_recipe_has_the_page_of_the_guide() -> None:
    reference = mcp_server._resource_data(mcp_server.load_contract(), "reference")
    recipe = execute(reference["recipes"]["warn_before_a_timeout"]["code"])

    assert recipe["PAGE"].strip() == f'{PAGE}<script type="module">\n{SCRIPT}</script>'
    assert [recipe["SESSION_ARMOR_STATUS_PATH"]] == list(execute(STATUS_IN_DJANGO).values())
    assert set(recipe["SESSION_ARMOR_PASSIVE_PATHS"]) < set(
        execute(PASSIVE_IN_DJANGO)["SESSION_ARMOR_PASSIVE_PATHS"]
    )


def test_the_timeouts_are_those_of_the_guide() -> None:
    config = SessionArmorConfig(state_key="k" * 32)
    assert (config.idle_timeout, config.absolute_timeout) == (30 * 60, 8 * 60 * 60)
    assert "nobody has used it for 30 minutes" in TEXT
    assert "8 hours after the user signed in" in TEXT
