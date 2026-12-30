"""What counts as activity in the Flask adapter, and how a page asks for the
time that its session has left."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from typing import Any

import pytest

pytest.importorskip("flask")

from flask import Flask, Response, g, jsonify, make_response, redirect, session  # noqa: E402
from flask.testing import FlaskClient  # noqa: E402

from session_armor import (  # noqa: E402
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor.adapters.flask import FlaskSessionArmor  # noqa: E402
from session_armor.registry import InMemorySessionRegistry  # noqa: E402

IDLE = 1_800
ABSOLUTE = 28_800
BEGAN = 1_700_000_000.0
UA = {"User-Agent": "Laptop/1.0"}


class Clock:
    now = BEGAN


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(time, "time", lambda: clock.now)
    return clock


class Site:
    def __init__(self, **options: Any) -> None:
        self.registry = InMemorySessionRegistry()
        self.guard = SessionGuard(
            SessionArmorConfig(
                state_key="k" * 32,
                require_establish=True,
                idle_timeout=IDLE,
                absolute_timeout=ABSOLUTE,
            ),
            registry=self.registry,
        )
        self.armor = FlaskSessionArmor(
            self.guard,
            identity_resolver=lambda: (
                SessionIdentity(session["user"]) if "user" in session else None
            ),
            **options,
        )
        #: The paths that reached the application.
        self.served: list[str] = []
        #: What /given answers.
        self.give: Callable[[], Any] = lambda: ""
        app = Flask(__name__)
        app.secret_key = "s" * 32
        self.armor.init_app(app)

        @app.post("/login")
        def login():
            session["user"] = "alice"
            self.armor.establish(SessionIdentity("alice"))
            return ""

        @app.get("/given")
        def given():
            return self.give()

        @app.route("/<path:path>", methods=["GET", "POST"])
        def page(path: str):
            self.served.append(path)
            evidence = g.session_assurance
            return jsonify(reason=evidence.reason, active=evidence.last_activity_at)

        self.app = app

    def browser(self, *, signed_in: bool = True) -> FlaskClient:
        browser = self.app.test_client()
        if signed_in:
            assert browser.post("/login", headers=UA).status_code == 200
        return browser

    @property
    def seen(self) -> float:
        [record] = self.registry.records("alice")
        return record.last_seen_at


def told(idle: float, absolute: float) -> dict[str, object]:
    return {"signed_in": True, "idle_timeout_in": idle, "absolute_timeout_in": absolute}


def test_polling_does_not_keep_a_session(clock: Clock) -> None:
    site = Site(passive_paths=["/unread"])
    browser = site.browser()

    for _ in range(IDLE // 60):
        clock.now += 60
        answer = browser.get("/unread/count", headers=UA)
        assert answer.get_json() == {"reason": "validated", "active": BEGAN}
        assert "Set-Cookie" not in answer.headers
    assert site.seen == BEGAN
    clock.now += 1

    assert browser.get("/unread/count", headers=UA).status_code == 401
    assert browser.get("/inbox", headers=UA).get_json()["reason"] == "unauthenticated"


def test_everything_else_is_activity(clock: Clock) -> None:
    site = Site(passive_paths=("/unread",))
    browser = site.browser()
    clock.now += 600

    # Also this one: an event stream is no exception without a recheck_interval.
    for path in ("/unread-mail", "/events"):
        clock.now += 60
        answer = browser.get(path, headers={**UA, "Accept": "text/event-stream"})
        assert answer.get_json()["active"] == clock.now == site.seen


def streamed(media_type: str) -> Response:
    return Response(iter(["data: 1\n\n"]), mimetype=media_type)


@pytest.mark.parametrize("interval", [20, None])
@pytest.mark.parametrize(
    ("answer", "active"),
    [
        (lambda: streamed("text/event-stream"), False),
        (lambda: ("", 204), False),
        (lambda: redirect("/elsewhere"), False),
        (lambda: ("Not yours.", 403), False),
        (lambda: ("Later.", 503), False),
        # Otherwise anybody could use a session without a trace, by saying that
        # they want events.
        (lambda: {"balance": 100}, True),
        (lambda: ("", 201), True),
        (lambda: streamed("text/csv"), True),
        (lambda: streamed("multipart/x-mixed-replace"), True),
    ],
)
def test_whoever_asks_for_events_and_is_given_something_else_is_active(
    clock: Clock, interval: int | None, answer: Any, active: bool
) -> None:
    site = Site(recheck_interval=interval)
    site.give = answer
    browser = site.browser()
    clock.now += 600

    given = browser.get("/given", headers={**UA, "Accept": "text/event-stream"})

    # Without the interval nothing changes for an application of before.
    used = active or interval is None
    assert site.seen == (clock.now if used else BEGAN)
    # The browser is told as well: a session without a record rests on that.
    assert ("Set-Cookie" in given.headers) is used
    given.close()


@pytest.mark.parametrize(
    ("method", "accept"),
    [
        ("POST", "text/event-stream"),
        ("GET", "text/event-stream, application/json"),
        ("GET", "*/*"),
    ],
)
def test_what_a_script_asks_for_the_user_is_activity(
    clock: Clock, method: str, accept: str
) -> None:
    site = Site(recheck_interval=20)
    browser = site.browser()
    clock.now += 600

    answer = browser.open("/ask", method=method, headers={**UA, "Accept": accept})

    assert answer.get_json()["active"] == clock.now == site.seen


def test_what_such_a_request_did_to_its_session_stands(
    clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    def signs_out() -> str:
        session.clear()
        return "signed out"

    def ends_it() -> str:
        site.guard.end_all_sessions("alice")
        return "ended"

    for does in (signs_out, ends_it):
        site = Site(recheck_interval=20)
        site.give = does
        browser = site.browser()
        clock.now += 600

        answer = browser.get("/given", headers={**UA, "Accept": "text/event-stream"})

        assert answer.status_code == 200
        assert not site.registry.records("alice")
        status = browser.get("/inbox", headers=UA).status_code
        assert status == (200 if does is signs_out else 401)
    assert [record for record in caplog.records if record.name != "security.audit"] == []


def test_a_page_is_told_how_long_its_session_lasts(clock: Clock) -> None:
    site = Site(status_path="/session")
    browser = site.browser()

    for after in (0, 600, IDLE):
        clock.now = BEGAN + after
        answer = browser.get("/session", headers=UA)
        assert (answer.status_code, answer.get_json()) == (
            200,
            told(IDLE - after, ABSOLUTE - after),
        )
        assert answer.headers["Cache-Control"] == "private, no-store"
        assert answer.mimetype == "application/json"
    assert browser.post("/session", headers=UA).get_json() == told(IDLE, ABSOLUTE - IDLE)
    assert site.seen == clock.now
    clock.now += IDLE + 1

    answer = browser.get("/session", headers=UA)
    assert (answer.status_code, answer.get_json()) == (200, {"signed_in": False})
    assert answer.headers["Cache-Control"] == "private, no-store"
    assert browser.get("/inbox", headers=UA).get_json()["reason"] == "unauthenticated"
    assert site.served == ["inbox"]


def test_a_visitor_is_told_nothing_else() -> None:
    answer = Site(status_path="/session").browser(signed_in=False).get("/session", headers=UA)

    assert (answer.status_code, answer.get_json()) == (200, {"signed_in": False})
    assert answer.headers["Cache-Control"] == "private, no-store"


def test_it_is_exactly_that_path_also_below_an_exempt_or_passive_one(clock: Clock) -> None:
    site = Site(status_path="/open/session", exempt_paths=("/open",), passive_paths=("/open",))
    browser = site.browser()
    clock.now += 600

    assert browser.get("/open/session", headers=UA).get_json() == told(IDLE - 600, ABSOLUTE - 600)
    assert browser.post("/open/session", headers=UA).get_json() == told(IDLE, ABSOLUTE - 600)
    assert browser.get("/open/session/more", headers=UA).get_json()["reason"] == "exempt_path"
    for method in ("PUT", "DELETE", "PATCH"):
        answer = browser.open("/open/session", method=method, headers=UA)
        assert (answer.status_code, answer.headers["Allow"]) == (405, "GET, HEAD, POST")
    assert browser.head("/open/session", headers=UA).status_code == 200


def test_a_session_that_is_over_ends_there_as_anywhere(caplog: pytest.LogCaptureFixture) -> None:
    violations: list[str] = []

    def on_violation(reason: str):
        violations.append(reason)
        return make_response("a page of the application", 418)

    site = Site(
        status_path="/session",
        on_violation=on_violation,
        login_url="/login",
        clear_site_data=("cache",),
    )
    browser = site.browser()
    caplog.set_level(logging.INFO, "security.audit")

    answer = browser.get("/session", headers={"User-Agent": "Thief/1.0"})

    # A script has to be able to read it: no redirect and no page.
    assert (answer.status_code, answer.get_json()) == (200, {"signed_in": False})
    assert answer.headers["Clear-Site-Data"] == '"cache"'
    assert violations == ["fingerprint_mismatch"]
    assert [
        json.loads(each.getMessage().partition(" ")[2])["reason"]
        for each in caplog.records
        if "session.terminated" in each.getMessage()
    ] == ["fingerprint_mismatch"]
    assert site.registry.records("alice") == ()


@pytest.mark.parametrize(
    "options",
    [
        {"passive_paths": "/unread"},
        {"passive_paths": ("unread",)},
        {"status_path": "session"},
        {"status_path": "/"},
    ],
)
def test_wrong_options_are_refused_when_the_application_starts(options: dict[str, Any]) -> None:
    with pytest.raises(SessionConfigurationError):
        Site(**options)
