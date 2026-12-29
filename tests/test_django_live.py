"""Event streams of a Django site end with the session of their request."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import django
import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.contrib.sessions.models import Session
from django.core.handlers.asgi import ASGIHandler
from django.db import connection, connections
from django.db.backends.signals import connection_created
from django.test import Client, override_settings
from django.test.utils import CaptureQueriesContext

from session_armor import SessionAssurance, SessionConfigurationError, _connections
from session_armor.adapters.django import SessionSecurityMiddleware, sessions
from session_armor.registry import InMemorySessionRegistry
from tests import live_urls
from tests.live_urls import HELLO, Feed
from tests.settings import MIDDLEWARE as DEFAULT_MIDDLEWARE

URLS = "tests.live_urls"
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
    "session_armor.adapters.django.AuditMiddleware",
]
ALLAUTH = [each for each in DEFAULT_MIDDLEWARE if each.startswith("allauth.")]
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

# Another thread, with a database connection of its own, sees what is committed.
pytestmark = pytest.mark.django_db(transaction=True)


def _read_beside_writers(connection: Any, **_: object) -> None:
    """In memory, SQLite refuses to read a table that another connection writes to."""

    if connection.vendor == "sqlite":
        with connection.cursor() as cursor:
            cursor.execute("PRAGMA read_uncommitted = 1")


@pytest.fixture(autouse=True)
def site(tmp_path) -> Iterator[None]:
    connection_created.connect(_read_beside_writers)
    user_logged_in.connect(SessionSecurityMiddleware.establish_on_login)
    user_logged_out.connect(SessionSecurityMiddleware.forget_on_logout)
    live_urls.feed = Feed()
    try:
        with override_settings(
            ROOT_URLCONF=URLS,
            MIDDLEWARE=MIDDLEWARE,
            SESSION_FILE_PATH=str(tmp_path),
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


@pytest.fixture(autouse=True)
def people(site) -> dict[str, str]:
    """The identifier of each user."""

    create = get_user_model().objects.create_user
    return {
        name: str(create(name, f"{name}@example.com", "secret").pk)
        for name in ("alice", "bob", "staff")
    }


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Callable[[], list[dict]]:
    """The events of sessions since it was last called."""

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


def browser(copy_of: Client | None = None) -> Client:
    http = Client(HTTP_USER_AGENT=UA, REMOTE_ADDR=ADDRESS)
    if copy_of is not None:
        # Another tab.
        http.cookies = copy_of.cookies
    return http


def user(name: str = "alice") -> Any:
    return get_user_model().objects.get(username=name)


def signed_in(name: str = "alice") -> Client:
    http = browser()
    assert http.get(f"/sign-in/{name}/").status_code == 200
    return http


# --- with asyncio -----------------------------------------------------------------------------


class Stream:
    """A request to the site through an ASGI server, and what that was told."""

    def __init__(self, http: Client, path: str = "/events/", query: str = "") -> None:
        self.sent: list[dict[str, Any]] = []
        self.incoming: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.incoming.put_nowait({"type": "http.request", "body": b"", "more_body": False})
        cookies = "; ".join(f"{name}={each.value}" for name, each in http.cookies.items())
        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "query_string": query.encode(),
            "headers": [(b"cookie", cookies.encode()), (b"user-agent", UA.encode())],
            "client": (ADDRESS, 50_000),
            "server": ("testserver", 80),
        }
        #: Whether sending fails, because the client is gone.
        self.broken = False
        self.task = asyncio.ensure_future(ASGIHandler()(scope, self.incoming.get, self.send))

    async def send(self, message: dict[str, Any]) -> None:
        if self.broken:
            raise OSError("the client is gone")
        self.sent.append(message)

    @property
    def body(self) -> bytes:
        return b"".join(each.get("body", b"") for each in self.sent)

    @property
    def evidence(self) -> SessionAssurance:
        """What the application knows about the session now."""

        return live_urls.feed.request.session_assurance

    @property
    def over(self) -> bool:
        last = self.sent[-1] if self.sent else {}
        return last.get("type") == "http.response.body" and not last.get("more_body", False)

    async def opened(self) -> Stream:
        await until(lambda: self.body == HELLO)
        # The application waits for something to send.
        await asyncio.sleep(0.01)
        return self

    async def done(self) -> None:
        await asyncio.wait_for(self.task, 20)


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


@pytest.mark.parametrize("registry", [None, InMemorySessionRegistry, RECORDS])
@pytest.mark.parametrize("engine", STORES)
def test_a_stream_ends_when_its_user_signs_out(people, audit, engine, registry) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()

        await elsewhere(browser(http).get, "/sign-out/")

        await stream.done()
        assert stream.over
        assert stream.body == HELLO

    store = registry() if isinstance(registry, type) else registry
    with override_settings(SESSION_ENGINE=engine, SESSION_ARMOR_REGISTRY=store):
        http = signed_in()
        (began,) = audit()

        run(scenario)

        assert live_urls.feed.log == ["cancelled", "cleaned up"]
        ended, closed = sorted(audit(), key=lambda event: event["event"], reverse=True)
        assert (ended["event"], ended["reason"]) == ("session.ended", "signed_out")
        assert closed == {
            "event": "session.connection_closed",
            "reason": "session_ended",
            "connection": "stream",
            "uid": people["alice"],
            "sid": began["sid"],
            "ip_hash": began["ip_hash"],
            "rid": closed["rid"],
        }
        assert closed["rid"] and closed["rid"] != ended["rid"]


def recorded() -> Any:
    """A site that keeps a record of each session."""

    return override_settings(SESSION_ARMOR_REGISTRY=InMemorySessionRegistry())


@pytest.mark.parametrize(
    ("act", "reason"),
    [
        (lambda: sessions.end_all_sessions(user()), "session_ended"),
        (lambda: signed_in().get("/end-others/"), "session_ended"),
        (lambda: signed_in().get("/change-password/"), "session_ended"),
        (lambda: signed_in("staff").get("/provider-ends/alice/"), "session_ended"),
    ],
    ids=["administrator", "other browser", "credential", "provider"],
)
def test_a_session_that_is_ended_from_elsewhere_takes_its_streams_along(
    people, audit, act, reason
) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()

        await elsewhere(act)

        await stream.done()
        assert stream.over
        assert stream.evidence.reason == reason

    with override_settings(SESSION_ARMOR_REGISTRY=RECORDS):
        http = signed_in()
        audit()
        run(scenario)

    (closed,) = [each for each in audit() if each["event"] == "session.connection_closed"]
    assert (closed["reason"], closed["uid"]) == (reason, people["alice"])


def test_a_record_deleted_on_the_admin_site_takes_the_streams_of_its_session_along() -> None:
    from django.conf import settings
    from django.db import transaction

    async def scenario() -> None:
        from django.contrib import admin
        from django.test import RequestFactory

        from session_armor.adapters.django.registry.models import SessionEntry

        def woken() -> bool:
            return any(each.woken for each in _connections._open[str(alice.pk)])

        def delete() -> None:
            # As the site does, whose log can take the deletion back.
            with transaction.atomic():
                admin.site._registry[SessionEntry].delete_queryset(
                    RequestFactory().post("/"), SessionEntry.objects.all()
                )
                assert not woken()

        stream = await Stream(http).opened()

        await elsewhere(delete)

        await stream.done()
        assert stream.evidence.reason == "session_ended"

    installed = [*settings.INSTALLED_APPS, "django.contrib.messages", "django.contrib.admin"]
    with (
        # django-allauth looks for its middleware when the list of apps changes.
        override_settings(MIDDLEWARE=[*MIDDLEWARE, *ALLAUTH], SESSION_ARMOR_REGISTRY=RECORDS),
        override_settings(INSTALLED_APPS=installed),
    ):
        http, alice = signed_in(), user()
        run(scenario)


def test_the_streams_of_other_sessions_go_on(audit) -> None:
    async def scenario() -> None:
        live_urls.feed = first_feed = Feed()
        first = await Stream(laptop).opened()
        live_urls.feed = second_feed = Feed()
        second = await Stream(phone).opened()
        live_urls.feed = third_feed = Feed()
        third = await Stream(bob).opened()
        verified = second.evidence.verified_at

        await elsewhere(browser(laptop).get, "/sign-out/")

        await first.done()
        # Those of the same user were looked at as well.
        await until(lambda: second_feed.request.session_assurance.verified_at > verified)
        assert second_feed.request.session_assurance.trusted
        for stream, feed in ((second, second_feed), (third, third_feed)):
            feed.parts.put_nowait(b"data: still here\n\n")
            await until(lambda stream=stream: stream.body.endswith(b"still here\n\n"))
            feed.parts.put_nowait(None)
            await stream.done()
        assert first.body == HELLO
        assert first_feed.log == ["cancelled", "cleaned up"]
        assert second_feed.log == third_feed.log == ["cleaned up"]

    with recorded():
        laptop, phone, bob = signed_in(), signed_in(), signed_in("bob")
        audit()
        run(scenario)

    assert [each["event"] for each in audit()].count("session.connection_closed") == 1


def test_a_look_changes_nothing(audit) -> None:
    """An open connection is no activity of its user."""

    from session_armor.adapters.django.registry.models import SessionEntry

    def stored() -> tuple[Any, ...]:
        (row,) = Session.objects.all()
        (record,) = SessionEntry.objects.all()
        return row.session_key, row.session_data, row.expire_date, record.last_seen_at

    async def scenario() -> None:
        stream = await Stream(http).opened()
        before, first = await elsewhere(stored), stream.evidence
        session = dict(live_urls.feed.request.session.items())

        for _ in range(3):
            verified = stream.evidence.verified_at
            assert await elsewhere(sessions.recheck_connections, alice) == 1
            await until(lambda verified=verified: stream.evidence.verified_at > verified)

        assert await elsewhere(stored) == before
        assert dict(live_urls.feed.request.session.items()) == session
        assert stream.evidence.trusted
        assert stream.evidence.last_activity_at == first.last_activity_at
        assert stream.evidence.session_identifier == first.session_identifier
        live_urls.feed.parts.put_nowait(None)
        await stream.done()

    with override_settings(SESSION_ARMOR_REGISTRY=RECORDS, SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL=0):
        http, alice = signed_in(), user()
        audit()
        run(scenario)

    assert audit() == []


# --- a session that times out -----------------------------------------------------------------


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
def test_a_stream_ends_when_nobody_has_used_the_session(audit, engine) -> None:
    async def scenario() -> None:
        started = time.time()
        stream = await Stream(http).opened()
        while time.time() < started + 1.5:
            await asyncio.sleep(0.3)
            assert (await elsewhere(browser(http).get, "/me/")).json()["user"] == "alice"
            used = time.time()
        assert not stream.over

        await stream.done()

        assert 0.9 < time.time() - used < 3
        assert stream.evidence.reason == "idle_timeout"

    with override_settings(
        SESSION_ENGINE=engine,
        SESSION_ARMOR_IDLE_TIMEOUT=1,
        SESSION_ARMOR_REGISTRY=InMemorySessionRegistry(),
        SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL=0,
    ):
        http = signed_in()
        audit()
        run(scenario)

    (closed,) = audit()
    assert (closed["event"], closed["reason"]) == ("session.connection_closed", "idle_timeout")


def test_the_time_a_record_may_be_behind_is_given_to_a_session_in_a_cookie(audit) -> None:
    """Its requests are only known by its record, which is not written each time."""

    async def scenario() -> None:
        stream = await Stream(http).opened()
        await asyncio.sleep(1.2)
        assert await elsewhere(sessions.recheck_connections, alice) == 1
        await asyncio.sleep(0.1)
        assert not stream.over
        await stream.done()
        assert stream.evidence.reason == "idle_timeout"

    with override_settings(
        SESSION_ENGINE=COOKIES,
        SESSION_ARMOR_IDLE_TIMEOUT=1,
        SESSION_ARMOR_REGISTRY=InMemorySessionRegistry(),
        SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL=1,
    ):
        http, alice = signed_in(), user()
        run(scenario)


def test_a_stream_ends_when_the_session_is_as_old_as_it_may_get() -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        await stream.done()
        assert stream.evidence.reason == "absolute_timeout"

    with override_settings(SESSION_ARMOR_ABSOLUTE_TIMEOUT=1):
        http = signed_in()
        run(scenario)


# --- a user who is no longer the same ---------------------------------------------------------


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


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (deactivate, "unauthenticated"),
        (delete, "unauthenticated"),
        (set_password, "unauthenticated"),
        (change_address, "claim_drift"),
        (ignore, None),
    ],
)
def test_a_stream_ends_when_its_user_is_no_longer_the_same(audit, change, reason) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        verified = stream.evidence.verified_at

        await elsewhere(change)
        assert await elsewhere(sessions.recheck_connections, alice) == 1

        if reason is None:
            await until(lambda: stream.evidence.verified_at > verified)
            assert not stream.over
            live_urls.feed.parts.put_nowait(None)
        await stream.done()
        assert stream.evidence.reason == (reason or "validated")

    http, alice = signed_in(), user()
    audit()
    run(scenario)

    assert [each["reason"] for each in audit()] == ([] if reason is None else [reason])


class Revocable(SessionSecurityMiddleware):
    valid_after: float | None = None

    def get_sessions_valid_after(self, user):
        return self.valid_after


def test_a_stream_ends_when_the_sessions_of_its_user_are_revoked(monkeypatch) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()

        monkeypatch.setattr(Revocable, "valid_after", time.time())
        assert sessions.recheck_connections(alice, middleware=Revocable) == 1

        await stream.done()
        assert stream.evidence.reason == "session_revoked"

    middleware = [*MIDDLEWARE[:2], f"{__name__}.Revocable"]
    with override_settings(MIDDLEWARE=middleware):
        http, alice = signed_in(), user()
        run(scenario)


# --- what is watched --------------------------------------------------------------------------


def whole_answer(http: Client, path: str, query: str = "") -> bytes:
    """What the client receives if nothing ends the stream but the application."""

    answers = []

    async def scenario() -> None:
        stream = Stream(http, path, query)
        await asyncio.sleep(0.05)
        live_urls.feed.watched = bool(_connections._open)
        live_urls.feed.parts.put_nowait(None)
        await stream.done()
        assert stream.over
        answers.append(stream.body)

    live_urls.feed = Feed()
    live_urls.feed.listed = [HELLO]
    run(scenario)
    return answers[0]


@pytest.mark.parametrize(
    ("path", "query", "watched"),
    [
        ("/events/", "", True),
        ("/asynchronous-events/", "", True),
        ("/events/", "type=text/event-stream;%20charset=utf-8", True),
        ("/events/", "type=Text/Event-Stream", True),
        ("/events/", "type=text/csv", False),
        ("/events/", "type=multipart/x-mixed-replace;%20boundary=frame", True),
        ("/open/events/", "", False),
        ("/whole/", "", False),
    ],
)
def test_streams_that_go_on_are_watched(path, query, watched) -> None:
    middleware = [*MIDDLEWARE[:2], "tests.lifecycle_urls.ExemptingMiddleware"]
    with override_settings(MIDDLEWARE=middleware):
        assert whole_answer(signed_in(), path, query) == HELLO

    assert live_urls.feed.watched is watched


@pytest.mark.parametrize("types", [["text/csv"], ("TEXT/CSV", "application/x-ndjson"), []])
def test_which_streams_are_watched_can_be_set(types) -> None:
    with override_settings(SESSION_ARMOR_LIVE_MEDIA_TYPES=types):
        http = signed_in()

        whole_answer(http, "/events/")
        assert not live_urls.feed.watched
        whole_answer(http, "/events/", "type=text/csv")
        assert live_urls.feed.watched is bool(types)


def test_nothing_is_watched_unless_it_is_asked_for() -> None:
    with override_settings(SESSION_ARMOR_RECHECK_INTERVAL=None):
        assert whole_answer(signed_in(), "/events/") == HELLO

    assert not live_urls.feed.watched


def test_the_stream_of_nobody_is_not_watched() -> None:
    assert whole_answer(browser(), "/events/") == HELLO
    assert not live_urls.feed.watched


@pytest.mark.parametrize("name", ["alice", "bob"])
def test_the_answer_of_a_sign_in_arrives(name) -> None:
    """Also when it takes the place of another session."""

    for http in (browser(), signed_in("alice")):
        assert whole_answer(http, f"/sign-in-and-tell/{name}/") == HELLO


def test_the_answer_of_a_sign_out_arrives() -> None:
    assert whole_answer(signed_in(), "/sign-out-and-tell/") == HELLO
    assert not live_urls.feed.watched


@pytest.mark.parametrize("engine", [DATABASE, COOKIES])
def test_the_answer_of_a_step_up_arrives(engine) -> None:
    """It has a new session key, and is of the same session."""

    with override_settings(SESSION_ENGINE=engine), recorded():
        assert whole_answer(signed_in(), "/step-up-and-tell/") == HELLO


def test_a_session_with_a_new_key_ends_the_streams_of_the_old_one() -> None:
    """Whoever knows the old key alone is out. The browser connects again."""

    async def scenario() -> None:
        stream = await Stream(http).opened()
        live_urls.feed.listed = [HELLO]
        await elsewhere(browser(http).get, "/step-up-and-tell/")
        assert await elsewhere(sessions.recheck_connections, alice) == 1
        await stream.done()
        assert stream.evidence.reason == "session_ended"

    with recorded():
        http, alice = signed_in(), user()
        run(scenario)


def test_two_middlewares_watch_a_stream_once(audit) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        assert await elsewhere(sessions.end_all_sessions, alice) == 1
        await stream.done()

    middleware = [*MIDDLEWARE[:3], f"{URLS}.Watching", MIDDLEWARE[3]]
    with override_settings(MIDDLEWARE=middleware), recorded():
        http, alice = signed_in(), user()
        audit()
        run(scenario)

    assert [each["event"] for each in audit()].count("session.connection_closed") == 1


@pytest.mark.skipif(django.VERSION < (5, 0), reason="this Django does not notice that")
def test_a_client_that_leaves_is_no_end_of_a_session(audit) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()

        stream.incoming.put_nowait({"type": "http.disconnect"})

        await stream.done()
        assert live_urls.feed.log == ["cancelled", "cleaned up"]

    http = signed_in()
    audit()
    run(scenario)

    assert audit() == []


def test_a_client_that_is_gone_when_something_is_sent_is_no_end_of_a_session(audit) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        stream.broken = True
        live_urls.feed.parts.put_nowait(b"2")

        with contextlib.suppress(OSError):
            await stream.done()
        # Django leaves the rest to the garbage collector.
        del stream.task

        def cleaned_up() -> bool:
            # One generator after another.
            gc.collect()
            return bool(live_urls.feed.log)

        await until(cleaned_up)

    http = signed_in()
    audit()
    run(scenario)

    assert live_urls.feed.log[-1] == "cleaned up"
    assert audit() == []


def test_a_generator_that_does_not_wait_is_read_to_its_end_first() -> None:
    """As Django does with one that is not asynchronous, under ASGI."""

    live_urls.feed.listed = [b"1", b"2"]

    async def scenario() -> None:
        stream = Stream(http, "/listed-events/")
        await stream.done()
        assert stream.body == b"12"

    http = signed_in()
    run(scenario)


# --- impersonation ----------------------------------------------------------------------------


@pytest.mark.parametrize("registry", [None, InMemorySessionRegistry, RECORDS])
def test_the_stream_of_an_impersonated_session_ends_with_the_impersonation(
    people, audit, registry
) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        assert stream.evidence.impersonator == people["staff"]
        await elsewhere(browser(http).get, "/back/")
        await stream.done()

    store = registry() if isinstance(registry, type) else registry
    with override_settings(SESSION_ARMOR_REGISTRY=store):
        http = signed_in("staff")
        assert http.get("/login-as/alice/").status_code == 200
        audit()
        run(scenario)

    (closed,) = [each for each in audit() if each["event"] == "session.connection_closed"]
    assert (closed["uid"], closed["actor"]) == (people["alice"], people["staff"])
    assert closed["reason"] == "session_ended"


@pytest.mark.parametrize("whose", ["staff", "alice"])
def test_the_stream_of_an_impersonated_session_ends_with_the_sessions_of_either(whose) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        # An impersonation is not counted among the sessions of the user it is of.
        assert await elsewhere(sessions.end_all_sessions, either) == int(whose == "staff")
        await stream.done()
        assert stream.evidence.reason in ("session_ended", "session_revoked")

    with recorded():
        http = signed_in("staff")
        http.get("/login-as/alice/")
        either = user(whose)
        run(scenario)


@pytest.mark.parametrize("registry", [None, InMemorySessionRegistry])
def test_an_impersonation_ends_the_streams_of_the_session_it_takes_the_place_of(registry) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        await elsewhere(browser(http).get, "/login-as/alice/")
        await stream.done()
        assert stream.evidence.reason == "session_ended"

    with override_settings(SESSION_ARMOR_REGISTRY=registry and registry()):
        http = signed_in("staff")
        run(scenario)


def test_the_stream_of_an_impersonated_session_ends_when_its_time_is_over() -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        await stream.done()
        assert stream.evidence.reason == "impersonation_expired"

    with override_settings(SESSION_ARMOR_IMPERSONATION_LIFETIME=1):
        http = signed_in("staff")
        http.get("/login-as/alice/")
        run(scenario)


# --- when something is out of order -----------------------------------------------------------


class Trouble(SessionSecurityMiddleware):
    """Its users cannot be looked up for a while."""

    failures = 0

    def reload_user(self, request):
        if Trouble.failures:
            Trouble.failures -= 1
            raise OSError("no connection to the directory")
        return super().reload_user(request)


@pytest.fixture
def trouble(monkeypatch) -> Iterator[type[Trouble]]:
    monkeypatch.setattr(_connections, "_SOON", 0.05)
    monkeypatch.setattr(Trouble, "failures", 0)
    middleware = [*MIDDLEWARE[:2], f"{__name__}.Trouble", MIDDLEWARE[3]]
    with override_settings(MIDDLEWARE=middleware):
        yield Trouble


def test_a_look_that_fails_once_is_made_again_soon(audit, caplog, trouble) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        verified = stream.evidence.verified_at
        trouble.failures = 1

        assert await elsewhere(sessions.recheck_connections, alice) == 1

        await until(lambda: stream.evidence.verified_at > verified)
        assert trouble.failures == 0
        live_urls.feed.parts.put_nowait(None)
        await stream.done()

    http, alice = signed_in(), user()
    audit()
    run(scenario)

    (failed,) = [each for each in caplog.records if each.name == "session_armor.session"]
    assert failed.getMessage() == _connections.CHECK_FAILED
    assert failed.levelno == logging.WARNING
    assert audit() == []


def test_a_look_that_fails_twice_closes_the_connection(audit, caplog, trouble) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        trouble.failures = 2
        assert await elsewhere(sessions.recheck_connections, alice) == 1
        await stream.done()
        assert stream.evidence.reason == "session_evaluation_error"

    http, alice = signed_in(), user()
    audit()
    run(scenario)

    (record,) = [each for each in caplog.records if "connection_closed" in each.getMessage()]
    assert (record.levelno, record.getMessage().split(" ")[0]) == (logging.WARNING, "AUDIT_DENIED")
    (closed,) = audit()
    assert closed["reason"] == "session_evaluation_error"


def test_a_session_that_ends_while_it_cannot_be_looked_at_ends_its_stream(audit, trouble) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        trouble.failures = 1
        await elsewhere(browser(http).get, "/sign-out/")
        await stream.done()
        assert stream.evidence.reason == "session_ended"

    http = signed_in()
    run(scenario)


def test_an_audit_log_that_cannot_be_written_keeps_no_connection_open(monkeypatch) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        monkeypatch.setattr(SessionSecurityMiddleware, "_audit_closed", lambda *_: 1 / 0)
        await elsewhere(browser(http).get, "/sign-out/")
        await stream.done()
        assert stream.over
        assert not stream.evidence.trusted

    http = signed_in()
    run(scenario)


@pytest.mark.parametrize(
    "wrong",
    [
        {"SESSION_ARMOR_RECHECK_INTERVAL": 0},
        {"SESSION_ARMOR_RECHECK_INTERVAL": "20"},
        {"SESSION_ARMOR_LIVE_MEDIA_TYPES": "text/event-stream"},
        {"SESSION_ARMOR_LIVE_MEDIA_TYPES": ["text/event-stream; charset=utf-8"]},
    ],
)
def test_wrong_settings_are_refused_at_the_first_request_of_a_user(wrong) -> None:
    (name,) = wrong
    with override_settings(**wrong):
        assert browser().get("/me/").status_code == 200
        http = signed_in()
        with pytest.raises(SessionConfigurationError, match=name):
            http.get("/me/")


# --- sessions that Django keeps no record of --------------------------------------------------


def test_a_sign_out_of_a_session_in_a_cookie_is_known_by_its_record(audit) -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        await elsewhere(browser(http).get, "/sign-out/")
        await stream.done()
        assert stream.evidence.reason == "session_ended"

    with override_settings(SESSION_ENGINE=COOKIES), recorded():
        http = signed_in()
        run(scenario)


def test_without_a_record_nobody_knows_that_a_session_in_a_cookie_has_ended() -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        verified = stream.evidence.verified_at
        await elsewhere(browser(http).get, "/sign-out/")
        await until(lambda: stream.evidence.verified_at > verified)
        assert stream.evidence.trusted
        # What the session itself says still counts.
        await elsewhere(set_password)
        assert await elsewhere(sessions.recheck_connections, alice) == 1
        await stream.done()
        assert stream.evidence.reason == "unauthenticated"

    with override_settings(SESSION_ENGINE=COOKIES):
        http, alice = signed_in(), user()
        run(scenario)


class OwnUser:
    """A user that Django's own sign-in knows nothing of."""

    is_authenticated = True

    def __init__(self, sub: str) -> None:
        self.sub, self.email = sub, f"{sub}@example.com"


def own_sign_in(get_response):
    """An application's own middleware: whom the session names is signed in."""

    def middleware(request):
        if "who" in request.GET:
            request.session["who"] = request.GET["who"]
            request.user = OwnUser(request.GET["who"])
            sessions.establish(request)
        elif "who" in request.session:
            request.user = OwnUser(request.session["who"])
        return get_response(request)

    return middleware


class OwnUsers(SessionSecurityMiddleware):
    disabled: tuple[str, ...] = ()

    def reload_user(self, request):
        from django.contrib.auth.models import AnonymousUser

        assert request.session["who"] == request.user.sub
        return AnonymousUser() if request.user.sub in self.disabled else request.user


@pytest.mark.parametrize("looked_up", [False, True])
def test_users_that_something_else_signs_in_can_be_looked_up(monkeypatch, looked_up) -> None:
    watching = OwnUsers if looked_up else SessionSecurityMiddleware

    async def scenario() -> None:
        stream = await Stream(http).opened()
        verified = stream.evidence.verified_at
        monkeypatch.setattr(OwnUsers, "disabled", ("carol",))
        assert await elsewhere(sessions.recheck_connections, OwnUser("carol")) == 1
        if not looked_up:
            await until(lambda: stream.evidence.verified_at > verified)
            assert stream.evidence.subject_identifier == "carol"
            await elsewhere(browser(http).get, "/drop/")
        await stream.done()
        reason = "unauthenticated" if looked_up else "session_ended"
        assert stream.evidence.reason == reason

    middleware = [*MIDDLEWARE[:2], f"{__name__}.own_sign_in"]
    middleware.append(f"{watching.__module__}.{watching.__name__}")
    with override_settings(MIDDLEWARE=middleware):
        http = browser()
        http.get("/whole/?who=carol")
        run(scenario)


# --- with transactions ------------------------------------------------------------------------


@pytest.mark.parametrize("then", ["", "?then=undo"])
def test_a_transaction_that_ends_a_session_ends_its_stream_when_it_commits(
    monkeypatch, then
) -> None:
    """Before that nobody else sees it, and it can still be taken back."""

    monkeypatch.setitem(connections.settings["default"], "ATOMIC_REQUESTS", True)

    async def scenario() -> None:
        stream = await Stream(http).opened()
        verified = stream.evidence.verified_at

        await elsewhere(browser(other).get, f"/end-others/{then}")

        if then:
            await asyncio.sleep(0.05)
            assert stream.evidence.verified_at == verified
            live_urls.feed.parts.put_nowait(None)
        await stream.done()
        assert stream.evidence.trusted is bool(then)

    with override_settings(SESSION_ARMOR_REGISTRY=RECORDS):
        http, other = signed_in(), signed_in()
        run(scenario)


# --- a thread for each request ----------------------------------------------------------------


def test_a_generator_ends_when_it_next_has_something_to_send(audit, people) -> None:
    def signs_out() -> bytes:
        browser(http).get("/sign-out/")
        return b"data: too late\n\n"

    live_urls.feed.listed = [b"1", b"2", signs_out, b"4"]
    http = signed_in()
    (began,) = audit()

    response = http.get("/listed-events/")
    assert response.headers["Cache-Control"] == "private, no-store"
    parts = iter(response)

    assert [next(parts), next(parts)] == [b"1", b"2"]
    assert live_urls.feed.request.session_assurance.trusted
    assert list(parts) == []
    assert live_urls.feed.log == ["cleaned up"]
    assert live_urls.feed.request.session_assurance.reason == "session_ended"
    (closed,) = [each for each in audit() if each["event"] == "session.connection_closed"]
    assert (closed["uid"], closed["sid"]) == (people["alice"], began["sid"])
    assert (closed["connection"], closed["reason"]) == ("stream", "session_ended")


def test_a_generator_of_a_session_that_goes_on_is_sent_whole(audit) -> None:
    def looked_at() -> bytes:
        assert sessions.recheck_connections(alice) == 1
        return b"2"

    live_urls.feed.listed = [b"1", looked_at, b"3"]
    http, alice = signed_in(), user()
    audit()

    assert list(http.get("/listed-events/")) == [b"1", b"2", b"3"]

    assert live_urls.feed.log == ["cleaned up"]
    assert audit() == []


def test_a_look_asks_for_the_session_its_user_and_its_record() -> None:
    asked = CaptureQueriesContext(connection)

    def before() -> bytes:
        sessions.recheck_connections(alice)
        asked.__enter__()
        return b"1"

    def after() -> bytes:
        asked.__exit__(None, None, None)
        return b"2"

    live_urls.feed.listed = [before, after]
    with override_settings(SESSION_ARMOR_REGISTRY=RECORDS):
        http, alice = signed_in(), user()
        assert list(http.get("/listed-events/")) == [b"1", b"2"]

    tables = [re.findall(r"FROM .?(\w+)", each["sql"]) for each in asked.captured_queries]
    assert tables == [["django_session"], ["auth_user"], ["session_armor_session"]]


def test_a_client_that_leaves_a_generator_is_no_end_of_a_session(audit) -> None:
    live_urls.feed.listed = [b"1", b"2"]
    http = signed_in()
    audit()
    response = http.get("/listed-events/")
    parts = iter(response)
    assert next(parts) == b"1"
    assert _connections._open != {}

    response.close()

    assert _connections._open == {}
    assert live_urls.feed.log == ["cleaned up"]
    assert audit() == []


def test_an_asynchronous_generator_is_read_to_its_end_first() -> None:
    """As Django does with one, without asyncio."""

    live_urls.feed.parts.put_nowait(b"2")
    live_urls.feed.parts.put_nowait(None)
    http = signed_in()

    with pytest.warns(Warning, match="must consume asynchronous iterators"):
        assert list(http.get("/events/")) == [HELLO, b"2"]

    assert live_urls.feed.log == ["cleaned up"]


# --- as the guide has it ----------------------------------------------------------------------

GUIDE = Path(__file__).resolve().parents[1] / "docs" / "connections.md"
SETTING, OTHER_PROCESSES = (
    block
    for block in re.findall(r"```python\n(.*?)```", GUIDE.read_text(encoding="utf-8"), re.DOTALL)
    if "SESSION_ARMOR_" in block or "adapters.django" in block
)


def execute(source: str, **names: Any) -> dict[str, Any]:
    exec(compile(source, "connections.md", "exec"), names)  # noqa: S102
    return {name: value for name, value in names.items() if name != "__builtins__"}


def test_the_setting_is_written_as_it_is_there() -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        [opened] = _connections._open[str(alice.pk)]
        assert opened.interval == 20
        live_urls.feed.parts.put_nowait(None)
        await stream.done()

    with override_settings(**execute(SETTING)):
        http, alice = signed_in(), user()
        run(scenario)


def test_the_streams_of_a_user_are_looked_at_when_another_process_says_so() -> None:
    async def scenario() -> None:
        stream = await Stream(http).opened()
        # Another process has removed the records, and nothing here noticed.
        [record] = registry.records(str(alice.pk))
        registry.remove(str(alice.pk), record.session_identifier)
        await asyncio.sleep(0.05)
        assert not stream.over

        execute(OTHER_PROCESSES, user=alice)

        await stream.done()
        assert stream.evidence.reason == "session_ended"

    registry = InMemorySessionRegistry()
    with override_settings(SESSION_ARMOR_REGISTRY=registry):
        http, alice = signed_in(), user()
        run(scenario)


def test_an_event_source_that_comes_back_is_sent_to_the_login_page() -> None:
    """Which is no event stream, so the browser gives up."""

    async def scenario() -> None:
        stream = await Stream(http, "/trusted-events/").opened()
        await elsewhere(browser(http).get, "/sign-out/")
        await stream.done()

    http = signed_in()
    run(scenario)

    again = http.get("/trusted-events/")
    assert (again.status_code, again.url) == (302, "/login/?next=/trusted-events/")


# --- its parts --------------------------------------------------------------------------------


class Connection:
    """As much of a database connection as is needed to look after it."""

    def __init__(self, alias: str, *, opened: bool = True, **state: bool) -> None:
        self.alias = alias
        self.connection = object() if opened else None
        self.errors_occurred = state.get("errors", False)
        self.in_atomic_block = state.get("atomic", False)
        self.usable = state.get("usable", True)

    def is_usable(self) -> bool:
        return self.usable

    def close(self) -> None:
        self.connection = None


@pytest.mark.parametrize("fails", [False, True])
def test_a_look_leaves_the_connections_of_the_application_as_they_were(monkeypatch, fails) -> None:
    from session_armor.adapters.django import _live

    held = [
        Connection("in use"),
        Connection("closed", opened=False),
        Connection("lost", errors=True, usable=False),
        Connection("recovered", errors=True),
        Connection("in a transaction", errors=True, usable=False, atomic=True),
    ]

    class Handler:
        def all(self, initialized_only: bool) -> list[Connection]:
            assert initialized_only
            return held

    monkeypatch.setattr(_live, "connections", Handler())

    def look() -> None:
        with _live._database_connections_as_they_are():
            # The look opened both.
            held[1].connection = object()
            held.append(Connection("new"))
            if fails:
                raise OSError("connection reset")

    if fails:
        with pytest.raises(OSError, match="connection reset"):
            look()
    else:
        look()

    assert [each.alias for each in held if each.connection is not None] == [
        "in use",
        "recovered",
        "in a transaction",
    ]


@pytest.mark.parametrize("engine", STORES)
def test_nothing_done_to_a_copy_of_a_session_is_stored(engine) -> None:
    """Django's get_user() may give a session another key, or flush it."""

    from session_armor.adapters.django._live import as_stored

    with override_settings(SESSION_ENGINE=engine):
        request = signed_in().get("/whole/").wsgi_request
        key, before = request.session.session_key, dict(request.session.items())

        for act in (
            lambda copy: copy.cycle_key(),
            lambda copy: copy.flush(),
            lambda copy: (copy.update({"theme": "dark"}), copy.save()),
            lambda copy: copy.save(must_create=True),
            lambda copy: copy.delete(),
            lambda copy: copy.delete(key),
            lambda copy: copy.create(),
        ):
            asked = as_stored(request)
            assert dict(asked.session.items()) == before
            assert asked.session.session_key == key
            assert not asked.session.exists(key)
            act(asked.session)

        assert dict(request.session.__class__(key).items()) == before
        assert dict(request.session.items()) == before


def test_a_copy_of_a_request_does_not_remember_the_user() -> None:
    from session_armor.adapters.django._live import as_stored

    request = signed_in().get("/me/").wsgi_request
    request._acached_user = request._cached_user

    asked = as_stored(request)

    assert not hasattr(asked, "_cached_user")
    assert not hasattr(asked, "_acached_user")
    assert request._cached_user.username == "alice"
    assert asked.META is request.META
    assert asked.session is not request.session
    assert type(asked) is type(request)


def test_a_new_pool_has_threads_of_its_own() -> None:
    """A forked process has the pool of its parent, and none of its threads."""

    from session_armor.adapters.django import _live

    before = _live._pool
    _live._new_pool()
    try:
        assert _live._pool is not before
        assert _live._pool.submit(int, "7").result(20) == 7
    finally:
        _live._pool.shutdown()
        _live._pool = before
