"""What counts as activity in the Starlette adapter, and how a page asks for
the time that its session has left."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from typing import Any

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")
pytest.importorskip("itsdangerous")

import starlette  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.middleware.sessions import SessionMiddleware  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import (  # noqa: E402
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from starlette.routing import Route, WebSocketRoute  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocket, WebSocketDisconnect  # noqa: E402

from session_armor import (  # noqa: E402
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor.adapters.starlette import (  # noqa: E402
    SessionArmorMiddleware,
    establish_session,
    impersonate_session,
)
from session_armor.registry import InMemorySessionRegistry  # noqa: E402
from tests.starlette_client import connected  # noqa: E402

IDLE = 1_800
ABSOLUTE = 28_800
PEER = ("10.0.0.1", 50_000)
UA = {"user-agent": "Laptop/1.0"}
EVENTS = {"accept": "text/event-stream"}


class Clock:
    def __init__(self) -> None:
        self.now = 1_700_000_000.0


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(time, "time", lambda: clock.now)
    return clock


class Site:
    def __init__(self, *, registered: bool = True, engine: dict[str, Any] | None = None, **options):
        self.registry = InMemorySessionRegistry() if registered else None
        self.guard = SessionGuard(
            SessionArmorConfig(
                state_key="k" * 32,
                require_establish=True,
                idle_timeout=IDLE,
                absolute_timeout=ABSOLUTE,
                **(engine or {}),
            ),
            registry=self.registry,
        )
        #: The paths that reached the application.
        self.served: list[str] = []
        #: What /given answers.
        self.give: Callable[[Request], Response] = self.page
        app = Starlette(
            routes=[
                Route("/given", lambda request: self.give(request)),
                Route("/login", self.login, methods=["POST"]),
                Route("/login-as", self.login_as, methods=["POST"]),
                WebSocketRoute("/ws", self.socket),
                Route("/{path:path}", self.page, methods=["GET", "POST"]),
            ]
        )
        app.add_middleware(
            SessionArmorMiddleware,
            **{
                "guard": self.guard,
                "identity_resolver": lambda connection: (
                    SessionIdentity(connection.session["user"])
                    if "user" in connection.session
                    else None
                ),
                **options,
            },
        )
        app.add_middleware(SessionMiddleware, secret_key="s" * 32)
        self.app = app

    def browser(self, *, signed_in: bool = True) -> TestClient:
        browser = connected(self.app, headers=UA, client=PEER)
        if signed_in:
            assert browser.post("/login").status_code == 200
        return browser

    def login(self, request: Request) -> Response:
        request.session["user"] = "alice"
        establish_session(request, SessionIdentity("alice"))
        return Response()

    def login_as(self, request: Request) -> Response:
        impersonate_session(
            request, SessionIdentity("alice"), SessionIdentity("bob"), reason="4711", lifetime=300
        )
        request.session["user"] = "bob"
        return Response()

    def page(self, request: Request) -> Response:
        self.served.append(request.url.path)
        evidence = request.state.session_assurance
        return JSONResponse({"reason": evidence.reason, "active": evidence.last_activity_at})

    async def socket(self, websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_json(websocket.state.session_assurance.last_activity_at)
        await websocket.close()

    @property
    def seen(self) -> float:
        assert self.registry is not None
        [record] = self.registry.records("alice")
        return record.last_seen_at


@pytest.fixture(params=[False, True], ids=["in the event loop", "in a thread"])
def threaded(request) -> bool:
    return request.param


# -- passive paths ------------------------------------------------------------


@pytest.mark.parametrize("registered", [True, False])
def test_polling_does_not_keep_a_session(clock: Clock, registered: bool, threaded: bool) -> None:
    site = Site(registered=registered, passive_paths=["/unread"], evaluate_in_thread=threaded)
    polling, working = site.browser(), site.browser()
    started = clock.now

    for _ in range(IDLE // 60):
        clock.now += 60
        assert polling.get("/unread/count").json() == {"reason": "validated", "active": started}
        assert working.get("/inbox").json()["active"] == clock.now
        # Asking for news does not undo what the user did.
        assert working.get("/unread/count").json()["active"] == clock.now
    clock.now += 1

    assert polling.get("/unread/count").status_code == 401
    assert polling.get("/inbox").json()["reason"] == "unauthenticated"
    assert working.get("/unread/count").json()["reason"] == "validated"


def test_every_method_of_a_passive_path_is_passive(clock: Clock) -> None:
    site = Site(passive_paths=("/beacon",))
    browser = site.browser()
    started = clock.now
    clock.now += 600

    assert browser.post("/beacon").json()["active"] == started
    assert site.seen == started
    assert browser.post("/beacons").json()["active"] == clock.now
    assert site.seen == clock.now


def test_a_passive_request_leaves_the_session_as_it_is(clock: Clock) -> None:
    browser = Site(passive_paths=("/unread",)).browser()
    clock.now += 600

    # Before 1.0 Starlette sends the cookie with every answer, changed or not.
    always = int(starlette.__version__.partition(".")[0]) < 1
    assert ("set-cookie" in browser.get("/unread").headers) is always
    assert "set-cookie" in browser.get("/inbox").headers


# -- connections that come again by themselves --------------------------------


def test_a_websocket_handshake_is_no_activity(clock: Clock) -> None:
    site = Site()
    browser = site.browser()
    started = clock.now

    for _ in range(IDLE // 60):
        clock.now += 60
        with browser.websocket_connect("/ws") as socket:
            assert socket.receive_json() == started
    assert site.seen == started
    clock.now += 1

    with pytest.raises(WebSocketDisconnect) as refused, browser.websocket_connect("/ws"):
        pass
    assert refused.value.code == 1008


def events() -> Response:
    return StreamingResponse(iter(["data: 1\n\n"]), media_type="text/event-stream")


@pytest.mark.parametrize("registered", [True, False])
def test_an_event_source_does_not_keep_a_session(
    clock: Clock, registered: bool, threaded: bool
) -> None:
    site = Site(registered=registered, recheck_interval=20, evaluate_in_thread=threaded)
    site.give = lambda request: events()
    browser = site.browser()

    for _ in range(IDLE // 60):
        clock.now += 60
        assert browser.get("/given", headers=EVENTS).text == "data: 1\n\n"
    clock.now += 1

    assert browser.get("/given", headers=EVENTS).status_code == 401


@pytest.mark.parametrize("interval", [20, None])
@pytest.mark.parametrize(
    ("answer", "active"),
    [
        (events, False),
        (lambda: Response(status_code=204), False),
        (lambda: RedirectResponse("/elsewhere", status_code=303), False),
        (lambda: Response("Not yours.", status_code=403), False),
        (lambda: Response("Later.", status_code=503), False),
        # Otherwise anybody could use a session without a trace, by saying that
        # they want events.
        (lambda: JSONResponse({"balance": 100}), True),
        (lambda: Response(b"a file"), True),
        (lambda: Response(status_code=201), True),
        (lambda: StreamingResponse(iter(["a", "b"]), media_type="text/csv"), True),
        (
            lambda: StreamingResponse(
                iter(["a", "b"]), media_type="multipart/x-mixed-replace; boundary=frame"
            ),
            True,
        ),
    ],
)
def test_whoever_asks_for_events_and_is_given_something_else_is_active(
    clock: Clock, threaded: bool, interval: int | None, answer: Any, active: bool
) -> None:
    site = Site(recheck_interval=interval, evaluate_in_thread=threaded)
    site.give = lambda request: answer()
    browser = site.browser()
    started = clock.now
    clock.now += 600

    given = browser.get("/given", headers=EVENTS, follow_redirects=False)

    # Without the interval nothing changes for an application of before.
    used = active or interval is None
    assert site.seen == (clock.now if used else started)
    # The browser is told as well: a session without a record rests on that.
    if int(starlette.__version__.partition(".")[0]) >= 1:
        assert ("set-cookie" in given.headers) is used
    clock.now = started + IDLE + 1
    assert browser.get("/given", headers=EVENTS, follow_redirects=False).status_code == (
        given.status_code if used else 401
    )


def test_what_such_a_request_did_to_its_session_stands(
    clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    def signs_out(request: Request) -> Response:
        request.session.clear()
        return JSONResponse("signed out")

    def ends_it(request: Request) -> Response:
        site.guard.end_all_sessions("alice")
        return JSONResponse("ended")

    for does in (signs_out, ends_it):
        site = Site(recheck_interval=20)
        site.give = does
        browser = site.browser()
        clock.now += 600

        assert browser.get("/given", headers=EVENTS).status_code == 200

        assert site.registry is not None and not site.registry.records("alice")
        reason = browser.get("/inbox").json().get("reason", "refused")
        assert reason == ("unauthenticated" if does is signs_out else "refused")
    assert [record for record in caplog.records if record.name != "security.audit"] == []


def test_a_registry_that_fails_costs_nobody_the_answer(
    clock: Clock, threaded: bool, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object) -> None:
        raise ConnectionError("the registry is down")

    def goes_down(request: Request) -> Response:
        monkeypatch.setattr(site.registry, "touch", broken)
        return JSONResponse("served")

    site = Site(recheck_interval=20, evaluate_in_thread=threaded)
    site.give = goes_down
    browser = site.browser()
    clock.now += 600

    assert browser.get("/given", headers=EVENTS).json() == "served"

    [warning] = [record for record in caplog.records if record.levelno >= logging.WARNING]
    assert warning.getMessage() == "SessionArmor could not mark a session as used"
    assert warning.exc_info is not None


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

    answer = browser.request(method, "/ask", headers={"accept": accept})

    assert answer.json()["active"] == clock.now == site.seen


# -- the status path ----------------------------------------------------------


def told(idle: float, absolute: float) -> dict[str, object]:
    return {"signed_in": True, "idle_timeout_in": idle, "absolute_timeout_in": absolute}


@pytest.mark.parametrize("interval", [20, None])
def test_a_page_is_told_how_long_its_session_lasts(
    clock: Clock, threaded: bool, interval: int | None
) -> None:
    site = Site(status_path="/session", evaluate_in_thread=threaded, recheck_interval=interval)
    browser = site.browser()

    for after in (0, 60, 600, IDLE):
        clock.now = 1_700_000_000.0 + after
        answer = browser.get("/session")
        assert answer.status_code == 200
        assert answer.json() == told(IDLE - after, ABSOLUTE - after)
        assert answer.headers["cache-control"] == "private, no-store"
    clock.now += 1

    answer = browser.get("/session")
    assert (answer.status_code, answer.json()) == (200, {"signed_in": False})
    # That was the end of the session, and it is not told twice.
    assert browser.get("/session").json() == {"signed_in": False}
    assert browser.get("/inbox").json()["reason"] == "unauthenticated"
    assert site.served == ["/inbox"]


def test_a_post_there_keeps_the_user_signed_in(clock: Clock) -> None:
    site = Site(status_path="/session", passive_paths=("/session",))
    browser = site.browser()
    clock.now += IDLE - 60
    assert browser.get("/session").json() == told(60, ABSOLUTE - IDLE + 60)

    assert browser.post("/session").json() == told(IDLE, ABSOLUTE - IDLE + 60)

    assert site.seen == clock.now
    clock.now += IDLE
    assert browser.get("/session").json()["signed_in"] is True


def test_a_visitor_is_told_nothing_else() -> None:
    site = Site(status_path="/session")

    answer = site.browser(signed_in=False).get("/session")

    assert (answer.status_code, answer.json()) == (200, {"signed_in": False})
    assert answer.headers["cache-control"] == "private, no-store"
    assert site.served == []


def test_it_is_exactly_that_path() -> None:
    site = Site(status_path="/session")
    browser = site.browser()

    for path in ("/session/", "/session/more", "/sessions", "/other/session"):
        assert browser.get(path).json()["reason"] == "validated"
    assert browser.get("/session?now=1").json()["signed_in"] is True
    assert len(site.served) == 4


def test_other_methods_are_refused_there() -> None:
    site = Site(status_path="/session")
    browser = site.browser()

    for method in ("PUT", "DELETE", "PATCH"):
        answer = browser.request(method, "/session")
        assert answer.status_code == 405
        assert answer.headers["allow"] == "GET, HEAD, POST"
    assert browser.head("/session").status_code == 200
    assert site.served == []


def test_an_exempt_path_can_hold_it() -> None:
    site = Site(status_path="/open/session", exempt_paths=("/open",))
    browser = site.browser()

    assert browser.get("/open/session").json()["signed_in"] is True
    assert browser.get("/open/page").json()["reason"] == "exempt_path"


def test_a_session_that_is_over_ends_there_as_anywhere(caplog: pytest.LogCaptureFixture) -> None:
    violations: list[str] = []

    def on_violation(connection, reason: str) -> Response:
        violations.append(reason)
        return Response("a page of the application", status_code=418)

    site = Site(
        status_path="/session",
        on_violation=on_violation,
        login_url="/login",
        clear_site_data=("cache",),
    )
    browser = site.browser()
    caplog.set_level(logging.INFO, "security.audit")

    answer = browser.get("/session", headers={"user-agent": "Thief/1.0"})

    # A script has to be able to read it: no redirect and no page.
    assert (answer.status_code, answer.json()) == (200, {"signed_in": False})
    assert answer.headers["clear-site-data"] == '"cache"'
    assert violations == ["fingerprint_mismatch"]
    assert [
        json.loads(each.getMessage().partition(" ")[2])["reason"]
        for each in caplog.records
        if "session.terminated" in each.getMessage()
    ] == ["fingerprint_mismatch"]
    assert site.registry.records("alice") == ()


def test_an_impersonated_session_ends_with_the_impersonation(clock: Clock) -> None:
    site = Site(status_path="/session", engine={"impersonation_lifetime": 900})
    browser = site.browser()
    clock.now += 100
    assert browser.post("/login-as").status_code == 200
    clock.now += 50

    assert browser.get("/session").json() == told(IDLE - 50, 250)


@pytest.mark.parametrize(
    "options",
    [
        {"passive_paths": "/unread"},
        {"passive_paths": ("unread",)},
        {"status_path": "session"},
        {"status_path": "/"},
        {"status_path": ("/session",)},
    ],
)
def test_wrong_options_are_refused_when_the_application_starts(options: dict[str, Any]) -> None:
    with pytest.raises(SessionConfigurationError):
        SessionArmorMiddleware(
            Response(),
            guard=SessionGuard(SessionArmorConfig(state_key="k" * 32)),
            identity_resolver=lambda _connection: None,
            **options,
        )
