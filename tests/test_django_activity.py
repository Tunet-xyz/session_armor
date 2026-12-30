"""What counts as activity on a Django site, and how a page asks for the time
that its session has left."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from django.conf import settings
from django.contrib.auth import logout
from django.contrib.sessions.models import Session
from django.db import connection
from django.http import HttpResponse, HttpResponseRedirect, JsonResponse, StreamingHttpResponse
from django.test import Client, RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import path

from session_armor import GateDecision, SessionAssurance, TimeLeft
from session_armor.adapters.django import GateMiddleware, SessionSecurityMiddleware, sessions
from session_armor.registry import InMemorySessionRegistry
from tests import live_site
from tests.live_site import COOKIES, DATABASE, MIDDLEWARE, browser, signed_in

IDLE = 1_800
ABSOLUTE = 28_800
BEGAN = 1_700_000_000.0
POLLING = {"SESSION_ARMOR_PASSIVE_PATHS": ["/me/"]}
ASKING = {"SESSION_ARMOR_STATUS_PATH": "/session/"}

pytestmark = pytest.mark.django_db


class Clock:
    now = BEGAN


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(time, "time", lambda: clock.now)
    return clock


@pytest.fixture(autouse=True)
def site(tmp_path) -> Iterator[None]:
    with live_site.site(tmp_path):
        yield


@pytest.fixture(autouse=True)
def people(site) -> dict[str, str]:
    """The identifier of each user."""

    return live_site.create_people()


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Callable[[], list[dict]]:
    return live_site.audited(caplog)


def told(idle: float, absolute: float) -> dict[str, object]:
    return {"signed_in": True, "idle_timeout_in": idle, "absolute_timeout_in": absolute}


def reason(answer: HttpResponse) -> str:
    return answer.json()["reason"]


def left(http: Client) -> int:
    """How long until the session times out if nobody uses it."""

    with override_settings(**ASKING):
        return http.get("/session/").json()["idle_timeout_in"]


# --- requests that are no activity ------------------------------------------------------------


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
@pytest.mark.parametrize("recorded", [True, False])
@override_settings(**POLLING)
def test_polling_does_not_keep_a_session(clock: Clock, engine: str, recorded: bool) -> None:
    registry = InMemorySessionRegistry() if recorded else None
    with override_settings(SESSION_ENGINE=engine, SESSION_ARMOR_REGISTRY=registry):
        polling, working = signed_in(), signed_in()

        for _ in range(IDLE // 60):
            clock.now += 60
            answer = polling.get("/me/")
            assert reason(answer) == "validated"
            assert answer.cookies == {}
            assert working.get("/open/me/").status_code == 200
            assert working.get("/whole/").status_code == 200
            assert reason(working.get("/me/")) == "validated"
        assert left(polling) == 0
        assert left(working) == IDLE
        if registry is not None:
            alice = live_site.user().pk
            seen = [each.last_seen_at for each in registry.records(str(alice))]
            assert sorted(seen) == [BEGAN, clock.now]
        clock.now += 1

        assert polling.get("/me/").status_code == 302
        assert reason(polling.get("/me/")) == "unauthenticated"
        assert reason(working.get("/me/")) == "validated"


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
@pytest.mark.parametrize("every", [True, False])
def test_what_the_user_does_during_a_long_poll(clock: Clock, engine: str, every: bool) -> None:
    """With SESSION_SAVE_EVERY_REQUEST it is lost, which W030 reports."""

    def poll(request) -> HttpResponse:
        clock.now += 20
        other = browser(http)
        assert other.get("/me/").status_code == 200
        for name, cookie in other.cookies.items():
            http.cookies[name] = cookie.value
        return HttpResponse("no news")

    def me(request) -> HttpResponse:
        return HttpResponse(request.session_assurance.reason)

    with override_settings(
        SESSION_ENGINE=engine,
        SESSION_SAVE_EVERY_REQUEST=every,
        SESSION_ARMOR_PASSIVE_PATHS=["/poll/"],
    ):
        http = signed_in()
        with override_settings(ROOT_URLCONF=(path("poll/", poll), path("me/", me))):
            for _ in range(3):
                http.get("/poll/")
            assert left(http) == (IDLE - 60 if every else IDLE)


def test_a_cookie_is_renewed_by_activity(clock: Clock) -> None:
    """So nobody needs SESSION_SAVE_EVERY_REQUEST for it."""

    def expires() -> object:
        return Session.objects.get().expire_date

    with override_settings(SESSION_COOKIE_AGE=3_600, **POLLING):
        http = signed_in()
        clock.now += 600
        before = expires()

        assert http.get("/me/").cookies == {}
        assert expires() == before
        renewed = http.get("/whole/").cookies[settings.SESSION_COOKIE_NAME]

        assert renewed["max-age"] == 3_600
        assert expires() > before


def test_a_passive_request_writes_nothing(clock: Clock) -> None:
    from session_armor.adapters.django.registry.store import DatabaseSessionRegistry

    with override_settings(SESSION_ARMOR_REGISTRY=DatabaseSessionRegistry(), **POLLING):
        http = signed_in()
        before = Session.objects.values().get()
        clock.now += 600

        with CaptureQueriesContext(
            connection,
        ) as asked:
            assert reason(http.get("/me/")) == "validated"
        with CaptureQueriesContext(connection) as used:
            http.get("/whole/")

        def writes(queries: CaptureQueriesContext) -> int:
            return sum(not each["sql"].startswith("SELECT") for each in queries)

        assert writes(asked) == 0
        assert writes(used) > 0
        assert Session.objects.values().get() != before


@pytest.mark.parametrize(
    ("method", "accept", "interval", "active"),
    [
        ("GET", "text/event-stream", 20, False),
        # Without the interval nothing changes for a site of before.
        ("GET", "text/event-stream", None, True),
        ("POST", "text/event-stream", 20, True),
        ("GET", "text/event-stream, application/json", 20, True),
        ("GET", "*/*", 20, True),
        ("GET", None, 20, True),
    ],
)
def test_an_event_source_is_no_activity_with_an_interval(
    clock: Clock, method: str, accept: str | None, interval: int | None, active: bool
) -> None:
    http = signed_in()
    clock.now += 600

    with override_settings(SESSION_ARMOR_RECHECK_INTERVAL=interval):
        headers = {} if accept is None else {"HTTP_ACCEPT": accept}
        assert http.generic(method, "/whole/", **headers).status_code == 200

    assert left(http) == (IDLE if active else IDLE - 600)


def streamed(content_type: str) -> StreamingHttpResponse:
    return StreamingHttpResponse(iter([b"data: 1\n\n"]), content_type=content_type)


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
@pytest.mark.parametrize(
    ("answer", "active"),
    [
        (lambda: streamed("text/event-stream"), False),
        (lambda: HttpResponse(status=204), False),
        (lambda: HttpResponseRedirect("/elsewhere/"), False),
        (lambda: HttpResponse("Not yours.", status=403), False),
        (lambda: HttpResponse("Later.", status=503), False),
        # Otherwise anybody could use a session without a trace, by saying that
        # they want events.
        (lambda: JsonResponse({"balance": 100}), True),
        (lambda: HttpResponse(status=201), True),
        (lambda: streamed("text/csv"), True),
        (lambda: streamed("multipart/x-mixed-replace; boundary=frame"), True),
    ],
)
def test_whoever_asks_for_events_and_is_given_something_else_is_active(
    clock: Clock, engine: str, answer: Any, active: bool
) -> None:
    registry = InMemorySessionRegistry()
    given = path("given/", lambda request: answer())
    with override_settings(
        SESSION_ENGINE=engine,
        SESSION_ARMOR_REGISTRY=registry,
        SESSION_ARMOR_RECHECK_INTERVAL=20,
    ):
        http = signed_in()
        clock.now += 600
        with override_settings(ROOT_URLCONF=(given,)):
            # The test client closes a stream that was read to its end.
            response = http.get("/given/", HTTP_ACCEPT="text/event-stream")
            assert response.getvalue() is not None

        assert left(http) == (IDLE if active else IDLE - 600)
    [record] = registry.records(str(live_site.user().pk))
    assert record.last_seen_at == (clock.now if active else BEGAN)


@override_settings(SESSION_ARMOR_RECHECK_INTERVAL=20, SESSION_ARMOR_PASSIVE_PATHS=["/given/"])
def test_a_passive_path_is_passive_whatever_it_answers(clock: Clock) -> None:
    http = signed_in()
    clock.now += 600

    with override_settings(ROOT_URLCONF=(path("given/", lambda request: JsonResponse({})),)):
        assert http.get("/given/", HTTP_ACCEPT="text/event-stream").status_code == 200

    assert left(http) == IDLE - 600


@pytest.mark.parametrize("does", ["signs out", "ends it", "is slow"])
def test_what_such_a_request_did_to_its_session_stands(
    clock: Clock, caplog: pytest.LogCaptureFixture, does: str
) -> None:
    def view(request) -> HttpResponse:
        if does == "signs out":
            logout(request)
        elif does == "ends it":
            sessions.end_all_sessions(request.user)
        else:
            # The session times out while the view is at work.
            clock.now += IDLE
        return HttpResponse("done")

    registry = InMemorySessionRegistry()
    with override_settings(SESSION_ARMOR_REGISTRY=registry, SESSION_ARMOR_RECHECK_INTERVAL=20):
        http = signed_in()
        clock.now += 600
        with override_settings(ROOT_URLCONF=(path("given/", view),)):
            assert http.get("/given/", HTTP_ACCEPT="text/event-stream").content == b"done"

        records = registry.records(str(live_site.user().pk))
        assert [record.last_seen_at for record in records] == ([BEGAN] if does == "is slow" else [])
        with override_settings(**ASKING):
            assert http.get("/session/").json() == {"signed_in": False}
    assert [record for record in caplog.records if record.name != "security.audit"] == []


def test_a_registry_that_fails_costs_nobody_the_answer(
    clock: Clock, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object) -> None:
        raise ConnectionError("the registry is down")

    def view(request) -> HttpResponse:
        monkeypatch.setattr(registry, "touch", broken)
        return HttpResponse("served")

    registry = InMemorySessionRegistry()
    with override_settings(SESSION_ARMOR_REGISTRY=registry, SESSION_ARMOR_RECHECK_INTERVAL=20):
        http = signed_in()
        clock.now += 600
        with override_settings(ROOT_URLCONF=(path("given/", view),)):
            assert http.get("/given/", HTTP_ACCEPT="text/event-stream").content == b"served"

    [warning] = [record for record in caplog.records if record.levelno >= logging.WARNING]
    assert warning.getMessage() == "SessionArmor could not mark a session as used"
    assert warning.exc_info is not None


class ByHeader(SessionSecurityMiddleware):
    """A site whose script says which of its requests nobody asked for."""

    def is_passive(self, request) -> bool:
        return super().is_passive(request) or request.headers.get("X-Automatic") == "1"


class Wrong(SessionSecurityMiddleware):
    def is_passive(self, request):
        return "yes"


def middleware(name: str) -> Any:
    ours = f"{__name__}.{name}"
    return override_settings(MIDDLEWARE=[*MIDDLEWARE[:2], ours, MIDDLEWARE[3]])


def test_a_site_can_tell_them_another_way(clock: Clock) -> None:
    with middleware("ByHeader"):
        http = signed_in()
        clock.now += 600
        assert reason(http.get("/me/", HTTP_X_AUTOMATIC="1")) == "validated"
        with override_settings(SESSION_ARMOR_PASSIVE_PATHS=("/whole",)):
            assert http.get("/whole/").status_code == 200
        assert left(http) == IDLE - 600
        assert reason(http.get("/me/", HTTP_X_AUTOMATIC="0")) == "validated"
        assert left(http) == IDLE


def test_an_answer_that_is_none_is_refused(audit, caplog: pytest.LogCaptureFixture) -> None:
    http = signed_in()
    audit()

    with middleware("Wrong"):
        assert browser(http).get("/me/").status_code == 302

    assert "is_passive() must return True or False." in caplog.text
    [event] = audit()
    assert event["reason"] == "session_evaluation_error"


# --- the status path --------------------------------------------------------------------------


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
@override_settings(**ASKING)
def test_a_page_is_told_how_long_its_session_lasts(clock: Clock, engine: str) -> None:
    with override_settings(SESSION_ENGINE=engine):
        http = signed_in()

        for after in (0, 600, IDLE):
            clock.now = BEGAN + after
            answer = http.get("/session/")
            assert answer.status_code == 200
            assert answer.json() == told(IDLE - after, ABSOLUTE - after)
            assert answer.headers["Content-Type"] == "application/json"
            assert answer.headers["Cache-Control"] == "private, no-store"
            assert answer.cookies == {}
        # To say that the user is there is activity.
        assert http.post("/session/").json() == told(IDLE, ABSOLUTE - IDLE)
        clock.now += IDLE
        assert http.get("/session/").json() == told(0, ABSOLUTE - 2 * IDLE)
        clock.now += 1

        answer = http.get("/session/")
        assert (answer.status_code, answer.json()) == (200, {"signed_in": False})
        assert answer.headers["Cache-Control"] == "private, no-store"
        assert http.get("/session/").json() == {"signed_in": False}
        assert reason(http.get("/me/")) == "unauthenticated"


@override_settings(**ASKING)
def test_a_visitor_is_told_nothing_else() -> None:
    http = browser()

    for method in (http.get, http.post):
        answer = method("/session/")
        assert (answer.status_code, answer.json()) == (200, {"signed_in": False})
        assert answer.headers["Cache-Control"] == "private, no-store"
        assert answer.cookies == {}


def test_the_path_is_off_until_it_is_set() -> None:
    assert signed_in().get("/session/").status_code == 404


@override_settings(**ASKING)
def test_it_is_exactly_that_path_and_answers_three_methods() -> None:
    http = signed_in()

    for elsewhere in ("/session", "/session/more/", "/other/session/"):
        assert http.get(elsewhere).status_code == 404
    assert http.get("/session/?now=1").json()["signed_in"] is True
    head = http.head("/session/")
    assert (head.status_code, head.content) == (200, b"")
    for method in ("PUT", "DELETE", "PATCH", "OPTIONS"):
        answer = http.generic(method, "/session/")
        assert (answer.status_code, answer.headers["Allow"]) == (405, "GET, HEAD, POST")


def test_it_has_its_own_rule_below_an_exempt_or_passive_path(clock: Clock) -> None:
    with override_settings(
        MIDDLEWARE=[*MIDDLEWARE[:2], "tests.lifecycle_urls.ExemptingMiddleware"],
        SESSION_ARMOR_STATUS_PATH="/open/session/",
        SESSION_ARMOR_PASSIVE_PATHS=("/open/",),
    ):
        http = signed_in()
        clock.now += 600

        assert http.get("/open/session/").json() == told(IDLE - 600, ABSOLUTE - 600)
        assert http.post("/open/session/").json() == told(IDLE, ABSOLUTE - 600)
        assert reason(http.get("/open/me/")) == "exempt_path"


class Hooked(SessionSecurityMiddleware):
    calls: list[tuple[str, str]] = []

    def on_violation(self, request, reason: str) -> HttpResponse:
        self.calls.append(("violation", reason))
        return HttpResponse("a page of the site", status=418)

    def on_timeout(self, request, kind: str) -> None:
        self.calls.append(("timeout", kind))


@override_settings(**ASKING, SESSION_ARMOR_CLEAR_SITE_DATA=("cache",))
def test_a_session_that_is_over_ends_there_as_anywhere(clock: Clock, audit) -> None:
    Hooked.calls = []
    with middleware("Hooked"):
        http = signed_in()
        audit()
        clock.now += IDLE + 1

        answer = http.get("/session/")

        # A script has to be able to read it: no redirect and no page.
        assert (answer.status_code, answer.json()) == (200, {"signed_in": False})
        assert answer.headers["Clear-Site-Data"] == '"cache"'
        assert Hooked.calls == [("timeout", "idle"), ("violation", "idle_timeout")]
        assert [(each["event"], each["reason"]) for each in audit()] == [
            ("session.terminated", "idle_timeout")
        ]
        assert http.cookies["sessionid"].value == ""


class Terms(GateMiddleware):
    """A gate that nobody has passed yet."""

    def check(self, request) -> GateDecision:
        return GateDecision.reject("terms_not_accepted")


@override_settings(**ASKING)
def test_the_page_can_ask_before_a_gate_lets_the_user_in() -> None:
    http = signed_in()
    with override_settings(MIDDLEWARE=[*MIDDLEWARE, f"{__name__}.Terms"]):
        http = browser(http)
        assert http.get("/me/").status_code == 403
        assert http.get("/session/").json()["signed_in"] is True


@override_settings(**ASKING, SESSION_ARMOR_IMPERSONATION_LIFETIME=300)
def test_an_impersonated_session_ends_with_the_impersonation(clock: Clock) -> None:
    http = signed_in("staff")
    clock.now += 100
    assert http.get("/login-as/alice/").status_code == 200
    clock.now += 50

    assert http.get("/session/").json() == told(IDLE - 50, 250)


# --- for an answer of the site's own ----------------------------------------------------------


def test_the_time_left_of_a_request(clock: Clock) -> None:
    request = RequestFactory().get("/")
    assert sessions.time_left(request) is None
    request.session_assurance = SessionAssurance.unverified("unauthenticated")
    assert sessions.time_left(request) is None

    http = signed_in()
    clock.now += 600
    with override_settings(**POLLING):
        request.session_assurance = http.get("/me/").wsgi_request.session_assurance

    assert sessions.time_left(request) == TimeLeft(idle=IDLE - 600, absolute=ABSOLUTE - 600)
    clock.now += 10
    assert sessions.time_left(request) == (IDLE - 610, ABSOLUTE - 610)
    json.dumps(sessions.time_left(request))
