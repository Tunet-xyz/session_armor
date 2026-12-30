"""Event streams of a Flask application end with the session of their request,
and what goes on in a view can look at its session again."""

from __future__ import annotations

import contextvars
import http.client
import json
import logging
import re
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("flask")

from flask import (  # noqa: E402
    Flask,
    Response,
    g,
    has_app_context,
    has_request_context,
    jsonify,
    request,
    session,
    stream_with_context,
)
from flask.sessions import SessionInterface, SessionMixin  # noqa: E402
from flask.testing import FlaskClient  # noqa: E402
from werkzeug.datastructures import CallbackDict  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402
from werkzeug.test import EnvironBuilder  # noqa: E402

from session_armor import (  # noqa: E402
    SessionArmorConfig,
    SessionAssurance,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
    _connections,
)
from session_armor.adapters.flask import FlaskSessionArmor  # noqa: E402
from session_armor.registry import InMemorySessionRegistry  # noqa: E402

UA = {"User-Agent": "Laptop/1.0"}
HANDSHAKE = {**UA, "Connection": "Upgrade", "Upgrade": "websocket"}
#: Longer than any test takes: what happens before is not the interval's doing.
LONG = 3_600
IDLE = 1_800


def elsewhere(call: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """As another thread of the server does it: without any context of this one."""

    return contextvars.Context().run(call, *args, **kwargs)


class Stored(CallbackDict, SessionMixin):  # type: ignore[type-arg]
    modified = False

    def __init__(self, data: dict[str, Any], sid: str | None) -> None:
        def changed(self: Any) -> None:
            self.modified = True

        super().__init__(data, changed)
        self.sid = sid


class Store(SessionInterface):
    """Keeps the sessions on the server, as Flask-Session does: at the end of
    each request it stores the session, changed or not."""

    def __init__(self) -> None:
        self.sessions: dict[str, dict[str, Any]] = {}
        self.loaded = 0
        #: Called before a session is loaded.
        self.trouble: Callable[[], object] = lambda: None

    def open_session(self, app: Flask, request: Any) -> Stored:
        self.trouble()
        self.loaded += 1
        sid = request.cookies.get("sid")
        found = self.sessions.get(sid or "")
        return Stored({}, None) if found is None else Stored(found, sid)

    def save_session(self, app: Flask, session: Any, response: Any) -> None:
        if not session:
            self.sessions.pop(session.sid or "", None)
            return
        sid = session.sid or uuid.uuid4().hex
        self.sessions[sid] = dict(session)
        response.set_cookie("sid", sid)


class Site:
    """An application, and the users of it."""

    def __init__(
        self, *, stored: bool = False, registered: bool = True, config: Any = None, **options: Any
    ) -> None:
        self.registry = InMemorySessionRegistry() if registered else None
        self.guard = SessionGuard(
            SessionArmorConfig(
                state_key="k" * 32,
                idle_timeout=IDLE,
                **{"require_establish": True, **(config or {})},
            ),
            registry=self.registry,
        )
        self.armor = FlaskSessionArmor(
            self.guard,
            **{"identity_resolver": self.identity, "recheck_interval": LONG, **options},
        )
        #: Users who have been deactivated.
        self.inactive: set[str] = set()
        #: What /events sends. What can be called is, when the server asks for more.
        self.parts: list[Any] = ["data: 1\n\n", "data: 2\n\n", "data: 3\n\n"]
        self.media_type = "text/event-stream"
        #: How often the generator of /events was closed or came to its end.
        self.ended = 0
        self.app = app = Flask(__name__)
        app.testing = True
        app.secret_key = "s" * 32
        self.store = Store()
        if stored:
            app.session_interface = self.store
        self.armor.init_app(app)

        @app.post("/login/<name>")
        def login(name: str):
            session["user"] = name
            self.armor.establish(SessionIdentity(name), authentication_methods=["pwd"])
            return self.events() if "stream" in request.args else ""

        @app.post("/logout")
        def logout():
            self.armor.sign_out(SessionIdentity(session["user"]))
            session.clear()
            return self.events() if "stream" in request.args else ""

        @app.route("/<path:path>", methods=["GET", "POST"])
        def page(path: str):
            if path.startswith("events"):
                return self.events()
            return jsonify(g.session_assurance.reason)

    def identity(self) -> SessionIdentity | None:
        # As Flask-Login does it, which looks for the user once and keeps what it found.
        if "user" not in g:
            name = session.get("user")
            g.user = None if name in {None, *self.inactive} else SessionIdentity(name)
        return g.user

    def events(self) -> Response:
        parts = self.generate()
        if "context" in request.args:
            parts = stream_with_context(parts)
        return Response(parts, mimetype=self.media_type)

    def generate(self) -> Iterator[str]:
        try:
            for part in self.parts:
                yield part() if callable(part) else part
        finally:
            self.ended += 1

    def browser(self, name: str | None = "alice") -> FlaskClient:
        browser = self.app.test_client()
        if name is not None:
            assert elsewhere(browser.post, f"/login/{name}", headers=UA).status_code == 200
        return browser


class Stream:
    """What a server sends, which does it in the thread of the request."""

    def __init__(self, browser: FlaskClient, path: str = "/events", **options: Any) -> None:
        self._context = contextvars.Context()
        options.setdefault("headers", UA)
        self.answer = self._context.run(browser.open, path, **options)
        self._parts = self.answer.iter_encoded()

    def read(self) -> bytes | None:
        """The next part, or ``None`` when there is none."""

        return self._context.run(next, self._parts, None)

    def rest(self) -> bytes:
        """What comes until the end. Then the server closes the response."""

        rest = self._context.run(b"".join, self._parts)
        self.close()
        return rest

    def close(self) -> None:
        self._context.run(self.answer.close)


@pytest.fixture(params=[False, True], ids=["in the browser", "on the server"])
def stored(request) -> bool:
    return request.param


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Callable[[], list[dict[str, Any]]]:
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


@pytest.fixture(autouse=True)
def nothing_is_left_behind() -> Iterator[None]:
    yield
    _connections.recheck(())
    left = dict(_connections._open)
    # Not a failure of every test that comes after it.
    _connections._open.clear()
    assert left == {}


class Clock:
    def __init__(self) -> None:
        self.now = 1_700_000_000.0


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(time, "time", lambda: clock.now)
    monkeypatch.setattr(time, "monotonic", lambda: clock.now)
    return clock


# -- event streams ------------------------------------------------------------


@pytest.mark.parametrize("registered", [True, False])
def test_a_stream_ends_when_its_user_signs_out(audit, stored: bool, registered: bool) -> None:
    if not stored and not registered:
        pytest.skip("nobody can know that such a session has ended")
    site = Site(stored=stored, registered=registered)
    browser = site.browser()
    stream = Stream(browser)
    assert stream.read() == b"data: 1\n\n"
    assert site.ended == 0
    audit()

    assert elsewhere(browser.post, "/logout", headers=UA).status_code == 200

    assert stream.read() is None
    # The generator is closed before the server gets to it.
    assert site.ended == 1
    assert stream.rest() == b""
    ended, closed = audit()
    assert (ended["event"], ended["reason"]) == ("session.ended", "signed_out")
    assert closed == {
        "event": "session.connection_closed",
        "connection": "stream",
        "reason": "session_ended",
        "uid": "alice",
        "sid": closed["sid"],
        "ip_hash": closed["ip_hash"],
    }
    assert closed["sid"] and closed["ip_hash"]


def test_a_stream_of_a_session_that_goes_on_is_sent_whole(audit, stored: bool) -> None:
    site = Site(stored=stored)
    stream, other = Stream(site.browser()), Stream(site.browser("bob"))
    audit()

    # A look at every one of them, and one that finds nothing wrong.
    site.parts = ["data: 1\n\n", lambda: site.guard.recheck_connections("alice") and "data: 2\n\n"]
    assert site.guard.end_all_sessions("bob") == 1

    assert stream.rest() == b"data: 1\n\ndata: 2\n\ndata: 3\n\n"
    assert other.rest() == b"data: 1\n\n"
    assert [event["uid"] for event in audit()] == ["bob", "bob"]


def test_a_look_changes_nothing(audit, clock: Clock, stored: bool) -> None:
    site = Site(stored=stored)
    browser = site.browser()
    stream = Stream(browser)
    assert site.registry is not None
    before = (site.registry.records("alice"), json.dumps(site.store.sessions))
    audit()

    for _ in range(2):
        clock.now += 60
        assert site.guard.recheck_connections("alice") == 1
        assert stream.read() is not None

    assert (site.registry.records("alice"), json.dumps(site.store.sessions)) == before
    assert audit() == []
    stream.close()


def test_a_stream_ends_when_nobody_uses_the_session(audit, clock: Clock, stored: bool) -> None:
    site = Site(stored=stored)
    browser, forgotten = site.browser(), site.browser()
    streams = [Stream(browser), Stream(forgotten)]
    for stream in streams:
        assert stream.read() == b"data: 1\n\n"
    clock.now += IDLE - 60
    elsewhere(browser.get, "/page", headers=UA)
    audit()

    clock.now += 120

    # What the user does in another tab counts for this one.
    assert streams[0].read() == b"data: 2\n\n"
    # Whoever looks up the record has to allow for how late it may be.
    clock.now += site.guard.config.registry_touch_interval
    assert streams[1].read() is None
    [closed] = audit()
    assert closed["reason"] == "idle_timeout"
    for stream in streams:
        stream.close()


def test_without_a_record_a_stored_session_says_when_it_was_used(clock: Clock) -> None:
    site = Site(stored=True, registered=False)
    browser, forgotten = site.browser(), site.browser()
    streams = [Stream(browser), Stream(forgotten)]
    clock.now += IDLE - 60
    elsewhere(browser.get, "/page", headers=UA)
    clock.now += 61

    assert [stream.rest() for stream in streams] == [
        b"data: 1\n\ndata: 2\n\ndata: 3\n\n",
        b"data: 1\n\n",
    ]


def test_a_session_in_the_browser_counts_as_used_when_the_stream_was_opened(clock: Clock) -> None:
    site = Site(registered=False)
    browser = site.browser()
    clock.now += IDLE - 60
    # By a script, for a user. The cookie of this request is as old as the session.
    stream = Stream(browser)
    assert stream.read() == b"data: 1\n\n"
    clock.now += IDLE

    assert stream.read() == b"data: 2\n\n"
    clock.now += 1

    assert stream.read() is None
    stream.close()


@pytest.mark.parametrize("path", ["/events", "/events?context"])
def test_the_user_is_looked_up_again(audit, stored: bool, path: str) -> None:
    """Also if the stream has a context, in which the user has been found."""

    site = Site(stored=stored)
    stream = Stream(site.browser(), path)
    assert stream.read() == b"data: 1\n\n"
    audit()

    site.inactive.add("alice")
    site.guard.recheck_connections("alice")

    assert stream.rest() == b""
    assert [event["reason"] for event in audit()] == ["unauthenticated"]


def test_another_session_does_not_keep_the_stream_of_the_one_before(audit) -> None:
    site = Site(stored=True)
    browser = site.browser()
    stream = Stream(browser)
    audit()

    # The store gives it the same key.
    elsewhere(browser.post, "/logout", headers=UA)
    elsewhere(browser.post, "/login/alice", headers=UA)

    assert stream.rest() == b"data: 1\n\n"
    assert audit()[-1]["reason"] == "session_ended"


def test_a_stream_with_its_context_keeps_it(clock: Clock) -> None:
    site = Site()
    seen: list[Any] = []

    def look() -> str:
        evidence = g.session_assurance
        seen.append((request.path, g.mine, evidence.verified_at, evidence.reason))
        return f"data: {len(seen)}\n\n"

    def generate() -> Iterator[str]:
        try:
            while True:
                yield look()
        finally:
            look()

    @site.app.get("/with-context")
    def with_context():
        g.mine = "the view's"
        return Response(stream_with_context(generate()), mimetype="text/event-stream")

    stream = Stream(site.browser(), "/with-context")
    opened = clock.now
    assert stream.read() == b"data: 1\n\n"
    for _ in range(2):
        clock.now += 10
        site.guard.recheck_connections("alice")
        assert stream.read() is not None
    site.guard.end_all_sessions("alice")
    assert stream.read() is None
    stream.close()

    # The evidence of a look is there for the part after the one it was made for.
    assert seen == [
        ("/with-context", "the view's", opened, "validated"),
        ("/with-context", "the view's", opened, "validated"),
        ("/with-context", "the view's", opened + 10, "validated"),
        ("/with-context", "the view's", opened + 20, "validated"),
        ("/with-context", "the view's", None, "session_ended"),
    ]


def test_a_look_has_contexts_of_its_own(caplog: pytest.LogCaptureFixture) -> None:
    before: list[str] = []
    site = Site()
    asked: list[tuple[Any, ...]] = []

    @site.app.before_request
    def begin() -> None:
        before.append(request.path)
        g.begun = True

    def identity() -> SessionIdentity | None:
        asked.append((request.method, request.path, request.args["n"], "begun" in g))
        # Whoever reads the body once more does not wait for the client.
        assert request.get_data() == b"" and request.form == {}
        return site.identity()

    class Once:
        """A body that a client sends once. After that it waits for the answer."""

        def __init__(self) -> None:
            self.sent = [b"question"]

        def read(self, size: int = -1) -> bytes:
            return self.sent.pop()

    @site.app.post("/ask")
    def ask():
        assert request.get_data() == b"question"
        site.armor.identity_resolver = identity
        return site.events()

    browser = site.browser()
    before.clear()
    body = {"wsgi.input": Once(), "CONTENT_LENGTH": "8"}
    stream = Stream(browser, "/ask?n=5", method="POST", environ_overrides=body)
    site.guard.recheck_connections("alice")
    assert stream.read() == b"data: 1\n\n"
    assert stream.read() == b"data: 2\n\n"

    assert asked == [("POST", "/ask", "5", False)]
    assert before == ["/ask"]
    assert [each for each in caplog.records if each.name != "security.audit"] == []
    stream.close()


@pytest.mark.parametrize("kind", ["teardown_request", "teardown_appcontext"])
def test_a_teardown_function_that_fails_does_not_end_a_stream(
    caplog: pytest.LogCaptureFixture, kind: str
) -> None:
    site = Site()
    calls: list[object] = []

    def teardown(error: object) -> None:
        calls.append(error)
        if len(calls) > 2:
            # It relies on something that a before_request function does.
            raise AttributeError("started")

    getattr(site.app, kind)(teardown)
    stream = Stream(site.browser())
    assert len(calls) == 2
    for _ in range(2):
        site.guard.recheck_connections("alice")
        assert stream.read() is not None

    stream.close()
    failed = "A teardown function failed after SessionArmor had looked at a session"
    found = [each for each in caplog.records if each.name == "session_armor.session"]
    assert [record.getMessage() for record in found] == [failed]
    assert calls == [None, None, None]


def test_one_look_that_fails_is_forgiven(audit, caplog: pytest.LogCaptureFixture) -> None:
    site = Site(stored=True)
    site.parts = [f"data: {n}\n\n" for n in range(9)]
    stream = Stream(site.browser())
    audit()

    def down() -> None:
        raise ConnectionError("the store is down")

    def look() -> bytes | None:
        site.guard.recheck_connections("alice")
        return stream.read()

    assert look() == b"data: 0\n\n"
    for trouble in (down, lambda: None, down):
        site.store.trouble = trouble
        assert look() is not None
        # A context that was half entered is left all the same.
        assert not stream._context.run(has_request_context)
        assert not stream._context.run(has_app_context)
    assert audit() == []

    assert look() is None
    [closed] = audit()
    assert closed["reason"] == "session_evaluation_error"
    stream.close()


def test_what_cannot_be_recorded_is_closed_all_the_same(
    monkeypatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    site = Site()
    stream = Stream(site.browser())
    contexts: list[tuple[bool, bool]] = []

    def broken(*_args: object, **_kwargs: object) -> None:
        contexts.append((has_app_context(), has_request_context()))
        raise OSError("the disk is full")

    site.guard.end_all_sessions("alice")
    monkeypatch.setattr(logging.getLogger("security.audit"), "log", broken)

    assert stream.rest() == b"data: 1\n\n"
    # An audit log in the application's database needs its context.
    assert contexts == [(True, False)]


def test_a_client_that_leaves_is_no_end_of_a_session(audit) -> None:
    site = Site()
    stream = Stream(site.browser())
    assert stream.read() == b"data: 1\n\n"
    audit()

    stream.close()

    assert site.ended == 1
    assert audit() == []


def test_what_is_never_sent_is_closed() -> None:
    site = Site()

    class Feed:
        closed = 0

        def __iter__(self) -> Iterator[bytes]:
            raise AssertionError("nobody asks for it")

        def close(self) -> None:
            self.closed += 1

    feed = Feed()

    @site.app.get("/feed")
    def view():
        return Response(feed, mimetype="text/event-stream")

    stream = Stream(site.browser(), "/feed", method="HEAD")

    assert stream.answer.status_code == 200
    assert stream.rest() == b""
    assert feed.closed == 1


# -- what is watched ----------------------------------------------------------


def watched(site: Site, browser: FlaskClient, path: str = "/events", **options: Any) -> bool:
    """Whether a stream would end with its session: by whether that is looked at."""

    looks: list[object] = []
    original = site.guard._recheck

    def recheck(*args: Any) -> Any:
        looks.append(args)
        return original(*args)

    site.guard._recheck = recheck  # type: ignore[method-assign]
    stream = Stream(browser, path, **options)
    site.guard.recheck_connections("alice")
    assert stream.rest() == b"data: 1\n\ndata: 2\n\ndata: 3\n\n"
    return bool(looks)


@pytest.mark.parametrize(
    ("media_type", "options", "expected"),
    [
        ("text/event-stream", {}, True),
        ("Text/Event-Stream; charset=utf-8", {}, True),
        ("multipart/x-mixed-replace; boundary=frame", {}, True),
        ("text/csv", {}, False),
        ("text/csv", {"live_media_types": ("Text/CSV",)}, True),
        ("text/event-stream", {"live_media_types": ()}, False),
        ("text/event-stream", {"recheck_interval": None}, False),
        ("text/event-stream", {"exempt_paths": ("/events",)}, False),
    ],
)
def test_which_responses_are_watched(
    media_type: str, options: dict[str, Any], expected: bool
) -> None:
    site = Site(**options)
    site.media_type = media_type

    assert watched(site, site.browser()) is expected


def test_the_stream_of_a_visitor_is_not_watched() -> None:
    site = Site()

    assert not watched(site, site.browser(None))


@pytest.mark.parametrize("path", ["/login/bob", "/login/alice", "/logout"])
def test_the_answer_of_a_sign_in_or_out_arrives(path: str, stored: bool) -> None:
    site = Site(stored=stored)

    assert not watched(site, site.browser(), f"{path}?stream", method="POST")


def test_a_response_that_is_there_already_is_sent_as_it_is() -> None:
    site = Site()

    @site.app.get("/whole")
    def whole():
        return Response(site.parts, mimetype="text/event-stream")

    assert not watched(site, site.browser(), "/whole")


def test_a_session_that_is_bound_by_the_request_itself_is_looked_at(audit, stored: bool) -> None:
    site = Site(stored=stored, registered=False, config={"require_establish": False})

    @site.app.post("/enter")
    def enter():
        # A sign-in that knows nothing of SessionArmor.
        session["user"] = "alice"
        return ""

    browser = site.browser(None)
    elsewhere(browser.post, "/enter", headers=UA)
    stream = Stream(browser)
    audit()

    site.guard.recheck_connections("alice")
    assert stream.read() == b"data: 1\n\n"
    assert stream.read() == b"data: 2\n\n"
    site.inactive.add("alice")
    site.guard.recheck_connections("alice")
    assert stream.rest() == b""
    assert [event["reason"] for event in audit()] == ["unauthenticated"]


def test_a_session_that_ends_before_the_stream_begins_is_not_missed() -> None:
    site = Site()

    @site.app.get("/slow")
    def slow():
        site.guard.end_all_sessions("alice")
        return site.events()

    assert Stream(site.browser(), "/slow").rest() == b""


def test_a_stream_inside_another_request_keeps_its_evidence_to_itself() -> None:
    # What is kept on g, both of them share.
    site = Site(identity_resolver=lambda: SessionIdentity(session["user"]) if session else None)
    seen: list[str | None] = []

    def note() -> None:
        seen.append(g.session_assurance.subject_identifier)

    @site.app.get("/outer")
    def outer():
        note()
        answer = inner.get("/events", headers=UA)
        for _part in answer.iter_encoded():
            site.guard.recheck_connections("bob")
            note()
        answer.close()
        return ""

    inner, browser = site.browser("bob"), site.browser("alice")
    assert elsewhere(browser.get, "/outer", headers=UA).status_code == 200

    assert seen == ["alice"] * 4


def test_the_stream_of_an_impersonated_session_ends_with_the_sessions_of_either(audit) -> None:
    for whose in ("staff", "alice"):
        site = Site()

        @site.app.post("/enter-as/<name>")
        def enter_as(name: str, armor=site.armor):
            armor.impersonate(SessionIdentity("staff"), SessionIdentity(name), reason="4711")
            session["user"] = name
            return ""

        browser = site.browser("staff")
        elsewhere(browser.post, "/enter-as/alice", headers=UA)
        stream = Stream(browser)
        assert stream.read() == b"data: 1\n\n"
        audit()

        site.guard.end_all_sessions(whose)

        assert stream.rest() == b""
        closed = audit()[-1]
        assert (closed["event"], closed["uid"], closed["actor"]) == (
            "session.connection_closed",
            "alice",
            "staff",
        )


@pytest.mark.parametrize(
    "options",
    [
        {"recheck_interval": 0},
        {"recheck_interval": 86_401},
        {"recheck_interval": True},
        {"recheck_interval": "20"},
        {"live_media_types": "text/event-stream"},
        {"live_media_types": ("event-stream",)},
    ],
)
def test_wrong_options_are_refused(options: dict[str, Any]) -> None:
    with pytest.raises(SessionConfigurationError) as refused:
        Site(**options)
    assert next(iter(options)) in str(refused.value)


# -- a server with threads ----------------------------------------------------


def test_a_server_closes_the_connection_with_the_session(caplog: pytest.LogCaptureFixture) -> None:
    site = Site()

    def quiet() -> str:
        time.sleep(0.005)
        return ": \n\n"

    site.parts = ["data: 1\n\n", *[quiet] * 2_000]
    server = make_server("127.0.0.1", 0, site.app, threaded=True)
    serving = threading.Thread(target=server.serve_forever, daemon=True)
    serving.start()
    try:

        def ask(method: str, path: str, **headers: str) -> http.client.HTTPResponse:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            connection.request(method, path, headers={**UA, **headers})
            return connection.getresponse()

        signed_in = ask("POST", "/login/alice")
        cookie = signed_in.headers["Set-Cookie"].partition(";")[0]
        stream = ask("GET", "/events", Cookie=cookie)
        assert stream.readline() == b"data: 1\n"

        assert ask("POST", "/logout", Cookie=cookie).status == 200

        rest = stream.read()
        assert rest.count(b": \n") < 1_000
        assert site.ended == 1
        assert ask("GET", "/page", Cookie=cookie).status == 401
    finally:
        server.shutdown()
        serving.join()
        server.server_close()


# -- what goes on in a view ---------------------------------------------------


def test_a_view_can_look_at_its_session_again(audit, clock: Clock, stored: bool) -> None:
    site = Site(stored=stored)
    seen: list[Any] = []

    @site.app.route("/ws", websocket=True)
    def chat():
        assert site.registry is not None
        before = (g.session_assurance, site.registry.records("alice"), dict(session))
        clock.now += 60
        verdict = site.armor.recheck()
        assert verdict.ok and verdict.violation is None
        assert g.session_assurance is verdict.assurance
        assert verdict.assurance.verified_at == before[0].verified_at + 60
        assert verdict.assurance.last_activity_at == before[0].last_activity_at
        # It is no activity, and changes nothing.
        assert (site.registry.records("alice"), dict(session)) == before[1:]
        assert audit() == []
        elsewhere(browser.post, "/logout", headers=UA)
        seen.append(site.armor.recheck())
        seen.append(g.session_assurance)
        return ""

    browser = site.browser()
    audit()
    elsewhere(browser.get, "/ws", headers=HANDSHAKE)

    verdict, evidence = seen
    assert (verdict.ok, verdict.violation) == (False, "session_ended")
    assert evidence is verdict.assurance and evidence.reason == "session_ended"
    assert [event["event"] for event in audit()] == ["session.ended"]


def test_a_handler_without_a_request_of_its_own_can_verify_its_session(stored: bool) -> None:
    """Flask-SocketIO calls its handlers so, and no before_request function."""

    site = Site(stored=stored)
    environ: dict[str, Any] = {}

    @site.app.route("/socket")
    def socket():
        environ.update(request.environ)
        return ""

    elsewhere(site.browser().get, "/socket", headers=UA)

    def handler(**changed: Any) -> str | None:
        with site.app.request_context({**environ, **changed}):
            assert "session_assurance" not in g
            violation = site.armor.recheck().violation
            assert isinstance(g.session_assurance, SessionAssurance)
            return violation

    assert elsewhere(handler) is None
    assert elsewhere(handler, HTTP_USER_AGENT="Other/1.0") == "fingerprint_mismatch"
    assert elsewhere(handler, HTTP_COOKIE="") == "unauthenticated"
    # That ended nothing.
    assert elsewhere(handler) is None
    site.guard.end_all_sessions("alice")
    assert elsewhere(handler) == "session_ended"


def test_a_session_that_was_never_bound_is_no_session_to_go_on_with() -> None:
    site = Site(registered=False, config={"require_establish": False})

    def handler() -> str | None:
        with site.app.test_request_context(headers=UA):
            session["user"] = "alice"
            return site.armor.recheck().violation

    # The one that is stored knows of no user.
    assert elsewhere(handler) == "unauthenticated"


def test_a_check_that_fails_is_no_yes(caplog: pytest.LogCaptureFixture) -> None:
    site = Site(stored=True)

    def down() -> None:
        raise ConnectionError("the store is down")

    @site.app.get("/check")
    def check():
        site.store.trouble = down
        verdict = site.armor.recheck()
        site.store.trouble = lambda: None
        return jsonify(verdict.violation, g.session_assurance.trusted, has_request_context())

    answer = elsewhere(site.browser().get, "/check", headers=UA)

    assert answer.get_json() == ["session_evaluation_error", False, True]
    [warning] = [each for each in caplog.records if each.name == "session_armor.session"]
    assert "could not check the session" in warning.getMessage()
    assert warning.exc_info is not None


def test_a_wrong_resolver_is_reported_and_not_an_end() -> None:
    site = Site()

    @site.app.get("/check")
    def check():
        site.armor.identity_resolver = lambda: "alice"  # type: ignore[assignment,return-value]
        site.armor.recheck()

    browser = site.browser()
    with pytest.raises(SessionConfigurationError, match="identity_resolver"):
        elsewhere(browser.get, "/check", headers=UA)


# -- the handshake of a WebSocket ---------------------------------------------


def test_a_handshake_is_verified_and_no_activity(clock: Clock, audit) -> None:
    site = Site()

    @site.app.route("/ws", websocket=True)
    def chat():
        return g.session_assurance.reason

    browser = site.browser()
    began = clock.now
    for _ in range(IDLE // 60):
        clock.now += 60
        answer = elsewhere(browser.get, "/ws", headers=HANDSHAKE)
        assert (answer.status_code, answer.get_data()) == (200, b"validated")
        assert "Set-Cookie" not in answer.headers
    assert site.registry is not None
    [record] = site.registry.records("alice")
    assert record.last_seen_at == began
    clock.now += 1
    audit()

    for _ in range(2):
        refused = elsewhere(browser.get, "/ws", headers=HANDSHAKE)
        assert (refused.status_code, refused.get_data()) == (401, b"")
        assert "Set-Cookie" not in refused.headers
    assert [(each["event"], each["reason"]) for each in audit()] == [
        ("session.connection_refused", "idle_timeout")
    ]
    # Ending it is for a request.
    assert site.registry.records("alice") == (record,)
    assert elsewhere(browser.get, "/page", headers=UA).status_code == 401
    assert [each["event"] for each in audit()] == ["session.terminated"]
    assert elsewhere(browser.get, "/page", headers=UA).get_json() == "unauthenticated"


def test_a_handshake_does_not_bind_a_session(audit) -> None:
    site = Site(registered=False, config={"require_establish": False})
    served: list[str] = []

    @site.app.post("/enter")
    def enter():
        session["user"] = "alice"
        return ""

    @site.app.route("/ws", websocket=True)
    def chat():
        served.append(g.session_assurance.reason)
        return ""

    browser = site.browser(None)
    elsewhere(browser.post, "/enter", headers=UA)
    audit()

    refused = elsewhere(browser.get, "/ws", headers=HANDSHAKE)
    assert (refused.status_code, refused.get_data()) == (401, b"")
    [event] = audit()
    assert (event["event"], event["reason"]) == (
        "session.connection_refused",
        "session_not_established",
    )
    # That is no reason to sign the user out.
    assert "Set-Cookie" not in refused.headers

    assert elsewhere(browser.get, "/page", headers=UA).get_json() == "validated"
    assert elsewhere(browser.get, "/ws", headers=HANDSHAKE).status_code == 200
    assert served == ["validated"]


class Talk:
    """A WebSocket that stays open while something else happens."""

    def __init__(self, site: Site, browser: FlaskClient, meanwhile: Callable[[], object]) -> None:
        @site.app.route("/talk", websocket=True)
        def talk():
            elsewhere(meanwhile)
            self.says()
            return ""

        self.says: Callable[[], object] = lambda: None
        self.open = lambda: elsewhere(browser.get, "/talk", headers=HANDSHAKE).status_code


@pytest.mark.parametrize("registered", [True, False])
@pytest.mark.parametrize("says", [lambda: None, lambda: session.update(said="hello")])
@pytest.mark.parametrize("exempt", [(), ("/talk",)])
def test_a_session_that_was_signed_out_does_not_come_back_with_a_websocket(
    audit, registered: bool, says: Callable[[], object], exempt: tuple[str, ...]
) -> None:
    site = Site(stored=True, registered=registered, exempt_paths=exempt)
    browser = site.app.test_client()
    talk = Talk(site, browser, lambda: browser.post("/logout", headers=UA))
    talk.says = says
    elsewhere(browser.post, "/login/alice", headers=UA)
    [sid] = site.store.sessions
    audit()

    assert talk.open() == 200

    assert site.store.sessions == {}
    browser.set_cookie("sid", sid)
    assert elsewhere(browser.get, "/page", headers=UA).get_json() == "unauthenticated"
    assert [event["event"] for event in audit()] == ["session.ended"]


def test_a_websocket_undoes_nothing_when_it_ends(clock: Clock) -> None:
    site = Site(stored=True)

    @site.app.post("/buy")
    def buy():
        session["bought"] = "a book"
        site.armor.record_authentication(SessionIdentity("alice"), ["otp"])
        return ""

    browser = site.app.test_client()

    def works_on() -> None:
        clock.now += IDLE - 60
        browser.post("/buy", headers=UA)

    talk = Talk(site, browser, works_on)
    elsewhere(browser.post, "/login/alice", headers=UA)
    [sid] = site.store.sessions

    def seen() -> tuple[object, ...]:
        now = site.store.sessions[sid]
        return now["_sa_seen_at"], "otp" in json.dumps(now["_sa_auth"]), now.get("said")

    talk.open()
    assert seen() == (clock.now, True, None)
    assert site.store.sessions[sid]["bought"] == "a book"

    # What the application itself does over the WebSocket is stored.
    talk.says = lambda: session.update(said="hello")
    talk.open()
    assert seen() == (clock.now, True, "hello")


def test_a_websocket_undoes_nothing_after_a_change_of_keys(clock: Clock) -> None:
    """Another request signs the session anew while the WebSocket is open."""

    site = Site(stored=True, registered=False)
    browser = site.app.test_client()

    def works_on() -> None:
        clock.now += IDLE - 60
        browser.get("/page", headers=UA)

    talk = Talk(site, browser, works_on)
    talk.says = lambda: session.update(said="hello")
    elsewhere(browser.post, "/login/alice", headers=UA)
    site.armor.guard = SessionGuard(
        replace(site.guard.config, state_key="n" * 40, state_key_fallbacks=("k" * 32,))
    )

    talk.open()

    [stored] = site.store.sessions.values()
    assert (stored["_sa_seen_at"], stored["said"]) == (clock.now, "hello")


def test_what_is_proven_over_a_websocket_is_recorded(clock: Clock) -> None:
    site = Site(stored=True)
    browser = site.app.test_client()
    talk = Talk(site, browser, lambda: browser.get("/page", headers=UA))
    talk.says = lambda: site.armor.record_authentication(SessionIdentity("alice"), ["otp"])
    elsewhere(browser.post, "/login/alice", headers=UA)
    clock.now += 600

    talk.open()

    [stored] = site.store.sessions.values()
    assert "otp" in json.dumps(stored["_sa_auth"])
    assert elsewhere(browser.get, "/page", headers=UA).get_json() == "validated"


def test_a_visitor_who_signs_in_elsewhere_stays_signed_in() -> None:
    site = Site(stored=True)

    @site.app.post("/visit")
    def visit():
        session["seen"] = "a book"
        return ""

    browser = site.app.test_client()
    talk = Talk(site, browser, lambda: browser.post("/login/alice", headers=UA))
    elsewhere(browser.post, "/visit", headers=UA)

    talk.open()

    assert elsewhere(browser.get, "/page", headers=UA).get_json() == "validated"


@pytest.mark.parametrize("name", ["alice", None])
@pytest.mark.parametrize("meanwhile", [("GET", "/page"), ("POST", "/logout")])
def test_a_sign_in_or_out_over_a_websocket_is_what_is_stored(
    name: str | None, meanwhile: tuple[str, str]
) -> None:
    site = Site(stored=True)
    browser = site.app.test_client()
    method, path = meanwhile
    talk = Talk(site, browser, lambda: browser.open(path, method=method, headers=UA))

    def says() -> None:
        session.clear()
        if name is not None:
            session["user"] = name
            site.armor.establish(SessionIdentity(name))

    talk.says = says
    elsewhere(browser.post, "/login/bob", headers=UA)

    talk.open()

    assert [each["user"] for each in site.store.sessions.values()] == ([name] if name else [])


@pytest.mark.parametrize("name", ["alice", None])
def test_a_session_that_is_dropped_over_a_websocket_has_ended(name: str | None, audit) -> None:
    site = Site(stored=True)
    browser = site.app.test_client()
    talk = Talk(site, browser, lambda: None)

    def says() -> None:
        session.clear()
        if name is not None:
            session["user"] = name
            site.armor.establish(SessionIdentity(name))

    talk.says = says
    elsewhere(browser.post, "/login/bob", headers=UA)
    [began] = audit()

    talk.open()

    assert site.registry is not None and site.registry.records("bob") == ()
    ended = [each for each in audit() if each["event"] == "session.ended"]
    assert [(each["sid"], each["reason"]) for each in ended] == [
        (began["sid"], "signed_out" if name is None else "replaced")
    ]


def test_a_store_that_fails_when_a_websocket_ends_is_reported(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def down() -> None:
        raise ConnectionError("the store is down")

    site = Site(stored=True)
    browser = site.app.test_client()
    talk = Talk(site, browser, lambda: None)
    talk.says = lambda: setattr(site.store, "trouble", down)
    elsewhere(browser.post, "/login/alice", headers=UA)

    assert talk.open() == 200

    [warning] = [each for each in caplog.records if each.name == "session_armor.session"]
    assert warning.getMessage() == "SessionArmor could not look for a WebSocket's session"
    assert len(site.store.sessions) == 1


def test_a_visitor_may_open_one_as_before() -> None:
    site = Site()

    @site.app.route("/ws", websocket=True)
    def chat():
        return g.session_assurance.reason

    answer = elsewhere(site.browser(None).get, "/ws", headers=HANDSHAKE)

    assert answer.get_data() == b"unauthenticated"


# -- sessions on the server, and requests that take long ------------------------------------------


@pytest.mark.parametrize(("registered", "seen"), [(True, 401), (False, "validated")])
def test_a_slow_request_can_bring_a_session_back_and_a_registry_refuses_it(
    registered: bool, seen: object
) -> None:
    """What docs/sessions.md warns of."""

    site = Site(stored=True, registered=registered)
    browser = site.app.test_client()

    @site.app.get("/slow")
    def slow():
        elsewhere(browser.post, "/logout", headers=UA)
        assert site.store.sessions == {}
        return ""

    elsewhere(browser.post, "/login/alice", headers=UA)
    [sid] = site.store.sessions
    browser.get("/slow", headers=UA)

    assert list(site.store.sessions) == [sid]
    browser.set_cookie("sid", sid)
    answer = browser.get("/page", headers=UA)
    assert (answer.status_code if answer.status_code != 200 else answer.get_json()) == seen


# -- the code of docs/connections.md, and of the recipe --------------------------------------------

DOCS = Path(__file__).resolve().parents[1] / "docs"
GUIDE = (DOCS / "connections.md").read_text(encoding="utf-8")
FLASK_SOCK, FLASK_SOCKETIO = (
    block
    for block in re.findall(r"```python\n(.*?)```", GUIDE, re.DOTALL)
    if "armor.recheck()" in block
)


class Socket:
    """What Flask-Sock passes to a route. A message that can be called happens then."""

    def __init__(self, *messages: Any) -> None:
        self.messages = list(messages)
        self.sent: list[str] = []
        self.closed: tuple[object, ...] | None = None

    def receive(self, timeout: float | None = None) -> str | None:
        assert timeout == 20
        message = self.messages.pop(0)
        return message() if callable(message) else message

    def send(self, message: str) -> None:
        self.sent.append(message)

    def close(self, *why: object) -> None:
        self.closed = why


class Sock:
    def __init__(self, app: Flask) -> None:
        self.app = app
        self.socket = Socket()

    def route(self, rule: str) -> Callable[[Any], Any]:
        def decorator(handler: Callable[[Socket], None]) -> Any:
            @self.app.route(rule, websocket=True, endpoint=handler.__name__)
            def view() -> str:
                handler(self.socket)
                return ""

            return handler

        return decorator


def run_code(source: str, **names: Any) -> dict[str, Any]:
    names["__name__"] = "__main__"
    exec(compile(source, "connections.md", "exec"), names)  # noqa: S102
    return names


def test_the_loop_of_the_guide_ends_with_the_session() -> None:
    site = Site()
    sock = Sock(site.app)
    run_code(FLASK_SOCK, sock=sock, armor=site.armor, answer=lambda message: f"re: {message}")
    browser = site.browser()

    def signs_out_first() -> str:
        elsewhere(browser.post, "/logout", headers=UA)
        return "three"

    sock.socket = Socket("one", None, "two", signs_out_first)
    assert browser.get("/ws/chat", headers=HANDSHAKE).status_code == 200
    assert sock.socket.sent == ["re: one", "re: two"]
    assert sock.socket.closed == (3000, "Session ended.")

    # A visitor's is closed before anything is read.
    sock.socket = Socket()
    assert site.browser(None).get("/ws/chat", headers=HANDSHAKE).status_code == 200
    assert (sock.socket.sent, sock.socket.closed) == ([], (3000, "Session ended."))


class SocketIO:
    """Calls handlers as Flask-SocketIO does, and lets one round of its task run."""

    class Over(Exception):
        pass

    def __init__(self, app: Flask) -> None:
        self.app = app
        self.handlers: dict[str, Any] = {}
        self.environs: dict[str, Any] = {}
        self.task: Any = None
        self.rounds = 0
        self.gone: list[tuple[str, str]] = []

    def on(self, event: str) -> Callable[[Any], Any]:
        def decorator(handler: Any) -> Any:
            self.handlers[event] = handler
            return handler

        return decorator

    def call(self, sid: str, event: str, *arguments: object) -> object:
        with self.app.request_context(self.environs[sid]):
            request.sid = sid  # type: ignore[attr-defined]
            return self.handlers[event](*arguments)

    def disconnect(self, sid: str | None = None, namespace: str = "/") -> None:
        assert has_app_context()
        sid = sid or request.sid  # type: ignore[attr-defined]
        self.gone.append((sid, namespace))
        self.call(sid, "disconnect", "server disconnect")

    def sleep(self, seconds: int) -> None:
        assert seconds == 20
        self.rounds -= 1
        if self.rounds < 0:
            raise self.Over

    def start_background_task(self, task: Any) -> None:
        self.task = task

    def round(self) -> None:
        self.rounds = 1
        with pytest.raises(self.Over):
            self.task()


def test_the_handlers_of_the_guide_ask_about_the_session() -> None:
    site = Site()
    socketio = SocketIO(site.app)
    names = run_code(
        FLASK_SOCKETIO,
        socketio=socketio,
        armor=site.armor,
        app=site.app,
        request=request,
        disconnect=socketio.disconnect,
    )
    browsers = {name: site.browser(name) for name in ("alice", "bob")}
    for sid, browser in {"nobody": site.browser(None), **browsers}.items():
        cookie = browser.get_cookie("session")
        headers = {**HANDSHAKE, **({"Cookie": f"session={cookie.value}"} if cookie else {})}
        builder = EnvironBuilder(headers=headers, environ_base={"REMOTE_ADDR": "127.0.0.1"})
        socketio.environs[sid] = builder.get_environ()

    assert socketio.call("nobody", "connect") is False
    for sid in browsers:
        assert socketio.call(sid, "connect") is None
        socketio.call(sid, "say", "hello")
    socketio.round()
    assert (list(names["connected"]), socketio.gone) == (["alice", "bob"], [])

    # One only listens, and the task finds out.
    browsers["alice"].post("/logout", headers=UA)
    socketio.round()
    assert (list(names["connected"]), socketio.gone) == (["bob"], [("alice", "/")])

    # Whoever sends something is told at once.
    browsers["bob"].post("/logout", headers=UA)
    socketio.call("bob", "say", "still here")
    assert socketio.gone == [("alice", "/"), ("bob", "/")]
    assert names["connected"] == {}


def test_the_recipe_ends_streams_and_websockets() -> None:
    contract = Path(__file__).resolve().parents[1] / "mcp" / "agent-contract.json"
    [recipes] = [
        each["data"]["recipes"]
        for each in json.loads(contract.read_text(encoding="utf-8"))["resources"]
        if "recipes" in each.get("data", {})
    ]
    names = run_code(recipes["end_open_connections_in_flask"]["code"])
    app, armor, guard = names["app"], names["armor"], names["guard"]
    names["time"] = SimpleNamespace(sleep=lambda seconds: None)
    # The recipe's cookie is for HTTPS.
    app.config["SESSION_COOKIE_SECURE"] = False
    sock = Sock(app)
    sock.route("/ws/chat")(names["chat"])

    @app.post("/login")
    def login():
        session["user_id"] = 42
        armor.establish(SessionIdentity("42"))
        return ""

    @app.get("/connect")
    def connects():
        return jsonify(names["connect"]())

    visitor, user = app.test_client(), app.test_client()
    user.post("/login", headers=UA)
    assert visitor.get("/events", headers=UA).status_code == 401
    assert [each.get("/connect", headers=UA).get_json() for each in (visitor, user)] == [
        False,
        True,
    ]

    stream = Stream(user, "/events")
    sock.socket = Socket("hello", lambda: guard.end_all_sessions("42"))
    elsewhere(user.get, "/ws/chat", headers=HANDSHAKE)

    assert sock.socket.sent == ["42: hello"]
    assert sock.socket.closed == (3000, "Session ended.")
    assert stream.rest() == b"data: tick\n\n"
