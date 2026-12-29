"""What the audit log says about the sessions of a Starlette or FastAPI application."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from collections.abc import Callable, Iterator

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")
pytest.importorskip("itsdangerous")

import httpx  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.background import BackgroundTask  # noqa: E402
from starlette.middleware.base import BaseHTTPMiddleware  # noqa: E402
from starlette.middleware.sessions import SessionMiddleware  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import (  # noqa: E402
    JSONResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from starlette.routing import Mount, Route  # noqa: E402

from session_armor import (  # noqa: E402
    InMemorySessionRegistry,
    SessionArmorConfig,
    SessionGuard,
    SessionIdentity,
)
from session_armor import _served as served  # noqa: E402
from session_armor.adapters.starlette import (  # noqa: E402
    SessionArmorMiddleware,
    establish_session,
    sign_out_session,
)
from session_armor.registry import SessionLimitExceeded  # noqa: E402
from tests.starlette_client import connected  # noqa: E402

PEER = ("192.0.2.7", 50_000)
UA = {"user-agent": "TestAgent/1.0"}


def user(name: str) -> SessionIdentity:
    return SessionIdentity(name, (name,))


def signed_in(connection) -> SessionIdentity | None:
    name = connection.session.get("user")
    return None if name is None else user(name)


async def login(request: Request) -> Response:
    name = request.path_params["name"]
    request.session["user"] = name
    establish_session(request, user(name), authentication_methods=["pwd"])
    return Response(status_code=204)


async def enter(request: Request) -> Response:
    # A login that knows nothing of SessionArmor.
    request.session["user"] = request.path_params["name"]
    return Response(status_code=204)


async def logout(request: Request) -> Response:
    sign_out_session(request, user(request.session["user"]))
    request.session.clear()
    return Response(status_code=204)


async def clear(request: Request) -> Response:
    request.session.clear()
    return Response(status_code=204)


def clear_in_a_thread(request: Request) -> Response:
    request.session.clear()
    return Response(status_code=204)


async def exchange(request: Request) -> Response:
    # Another mapping takes the place of the one the request came with.
    request.scope["session"] = type(request.session)()
    request.session["theme"] = "dark"
    return Response(status_code=204)


async def refuse(request: Request) -> Response:
    request.session.clear()
    return PlainTextResponse("Sign in.", status_code=401)


async def crash(request: Request) -> Response:
    request.session.clear()
    raise RuntimeError("a fault in the endpoint")


async def clear_later(request: Request) -> Response:
    return Response(status_code=204, background=BackgroundTask(request.session.clear))


async def clear_while_streaming(request: Request) -> Response:
    async def body():
        yield b"The headers are on their way. "
        request.session.clear()
        yield b"So is the session."

    return StreamingResponse(body())


async def me(request: Request) -> Response:
    return JSONResponse({"user": request.state.session_assurance.subject_identifier})


async def full(request: Request, _error: Exception) -> Response:
    request.session.clear()
    return PlainTextResponse("Too many sessions.", status_code=409)


ROUTES = [
    Route("/login/{name}", login, methods=["POST"]),
    Route("/enter/{name}", enter, methods=["POST"]),
    Route("/open/login/{name}", login, methods=["POST"]),
    Route("/logout", logout, methods=["POST"]),
    Route("/clear", clear, methods=["POST"]),
    Route("/open/clear", clear, methods=["POST"]),
    Route("/thread", clear_in_a_thread, methods=["POST"]),
    Route("/exchange", exchange, methods=["POST"]),
    Route("/refuse", refuse, methods=["POST"]),
    Route("/crash", crash, methods=["POST"]),
    Route("/later", clear_later, methods=["POST"]),
    Route("/stream", clear_while_streaming, methods=["POST"]),
    Route("/me", me),
]


def engine(registry: object = None, **config: object) -> SessionGuard:
    config.setdefault("require_establish", True)
    return SessionGuard(
        SessionArmorConfig(state_key="k" * 32, **config),  # type: ignore[arg-type]
        registry=registry,  # type: ignore[arg-type]
    )


def build(guard: SessionGuard, *, inside=(), routes=ROUTES, **options: object) -> Starlette:
    app = Starlette(routes=list(routes), exception_handlers={SessionLimitExceeded: full})
    for middleware in inside:
        app.add_middleware(BaseHTTPMiddleware, dispatch=middleware)
    app.add_middleware(
        SessionArmorMiddleware,
        guard=guard,
        identity_resolver=signed_in,
        exempt_paths=("/open",),
        **options,
    )
    app.add_middleware(SessionMiddleware, secret_key="s" * 32, https_only=False)
    return app


def client(app: Starlette, **options: object):
    return connected(app, client=PEER, headers=UA, **options)


@pytest.fixture
def audit(caplog: pytest.LogCaptureFixture) -> Iterator[Callable[[], list[dict]]]:
    """The audit events since it was last called."""

    caplog.set_level(logging.INFO, "security.audit")

    def events() -> list[dict]:
        found = [
            json.loads(item.getMessage().split(" ", 1)[1])
            for item in caplog.records
            if item.name == "security.audit"
        ]
        caplog.clear()
        return found

    yield events
    assert served._innermost.get() is None


def told(events: list[dict]) -> list[tuple[str, str | None, str]]:
    return [(event["event"], event.get("reason"), event["uid"]) for event in events]


@pytest.mark.parametrize("path", ["/logout", "/clear", "/thread", "/exchange", "/refuse"])
@pytest.mark.parametrize("in_thread", [False, True])
@pytest.mark.parametrize("recorded", [False, True])
def test_a_session_that_a_request_ends_is_audited_once(
    audit, recorded: bool, in_thread: bool, path: str
) -> None:
    registry = InMemorySessionRegistry() if recorded else None
    http = client(build(engine(registry), evaluate_in_thread=in_thread))

    http.post("/login/alice")
    (began,) = audit()
    assert (began["event"], began["methods"]) == ("session.established", ["pwd"])

    http.post(path)

    (ended,) = audit()
    assert ended == {
        "event": "session.ended",
        "reason": "signed_out",
        "uid": "alice",
        "sid": began["sid"],
        "count": 1,
        "ip_hash": began["ip_hash"],
    }
    assert http.get("/me").json() == {"user": None}
    assert registry is None or registry.records("alice") == ()


def test_another_user_who_signs_in_replaces_the_session(audit) -> None:
    registry = InMemorySessionRegistry()
    http = client(build(engine(registry)))
    http.post("/login/alice")
    audit()

    http.post("/login/bob")

    assert told(audit()) == [
        ("session.established", None, "bob"),
        ("session.ended", "replaced", "alice"),
    ]
    assert registry.records("alice") == () and len(registry.records("bob")) == 1


def test_a_session_bound_on_first_use_begins_where_it_is_first_used(audit) -> None:
    http = client(build(engine(require_establish=False)))

    http.post("/enter/alice")
    assert audit() == []
    http.get("/me")
    http.get("/me")

    (event,) = audit()
    assert (event["event"], event["first_use"]) == ("session.established", True)


def test_a_middleware_that_answers_for_the_endpoint_can_end_the_session(audit) -> None:
    banned: set[str] = set()

    async def refuse_the_banned(request: Request, call_next):
        if request.session.get("user") in banned:
            request.session.clear()
            return PlainTextResponse("Banned.", status_code=403)
        return await call_next(request)

    http = client(build(engine(InMemorySessionRegistry()), inside=[refuse_the_banned]))
    http.post("/login/alice")
    audit()

    banned.add("alice")
    assert http.get("/me").status_code == 403

    assert told(audit()) == [("session.ended", "signed_out", "alice")]


def test_an_application_mounted_in_another_reports_a_session_once(audit) -> None:
    """Both have the middleware, over one session and one registry."""

    registry = InMemorySessionRegistry()
    inner = Starlette(routes=ROUTES)
    inner.add_middleware(
        SessionArmorMiddleware, guard=engine(registry), identity_resolver=signed_in
    )
    http = client(build(engine(registry), routes=[Mount("/app", inner)]))

    http.post("/app/login/alice")
    http.post("/app/clear")

    assert told(audit()) == [
        ("session.established", None, "alice"),
        ("session.ended", "signed_out", "alice"),
    ]


def test_a_session_ends_only_if_the_browser_is_told(audit) -> None:
    """Nobody stores the session of a request that failed, nor what happens to
    it once the answer is on its way."""

    registry = InMemorySessionRegistry()
    http = client(build(engine(registry)), raise_server_exceptions=False)
    http.post("/login/alice")
    audit()

    assert http.post("/crash").status_code == 500
    assert http.post("/later").status_code == 204
    assert http.post("/stream").text.endswith("So is the session.")

    assert audit() == [] and len(registry.records("alice")) == 1
    assert http.get("/me").json() == {"user": "alice"}


def test_a_sign_in_over_the_limit_is_audited_and_the_user_told(audit) -> None:
    app = build(engine(InMemorySessionRegistry(), max_sessions=1, session_limit_action="refuse"))
    first, second = client(app), client(app)
    first.post("/login/alice")
    audit()

    assert second.post("/login/alice").status_code == 409

    assert told(audit()) == [("session.refused", "session_limit", "alice")]
    assert first.get("/me").json() == {"user": "alice"}


def test_a_terminated_session_does_not_end_twice(audit) -> None:
    http = client(build(engine()))
    http.post("/login/alice")
    audit()

    assert http.get("/me", headers={"user-agent": "Thief/1.0"}).status_code == 401

    assert told(audit()) == [("session.terminated", "fingerprint_mismatch", "alice")]


def test_on_an_exempt_path_only_what_the_guard_is_told_is_known(audit) -> None:
    registry = InMemorySessionRegistry()
    http = client(build(engine(registry)))

    http.post("/open/login/alice")
    assert told(audit()) == [("session.established", None, "alice")]
    http.post("/open/clear")

    assert audit() == [] and len(registry.records("alice")) == 1


@pytest.mark.parametrize("in_thread", [False, True])
def test_a_registry_that_waits_is_asked_in_a_thread(audit, in_thread: bool) -> None:
    """``evaluate_in_thread`` keeps it off the event loop here as well."""

    asked: list[str] = []

    class Slow(InMemorySessionRegistry):
        def remove(self, subject: str, session_identifier: str) -> bool:
            asked.append(threading.current_thread().name)
            return super().remove(subject, session_identifier)

    loop: list[str] = []

    async def note_the_loop(request: Request, call_next):
        loop.append(threading.current_thread().name)
        return await call_next(request)

    http = client(build(engine(Slow()), inside=[note_the_loop], evaluate_in_thread=in_thread))
    with http:
        http.post("/login/alice")
        http.post("/clear")

    assert len(asked) == 1 and (asked[0] in loop) is not in_thread
    assert told(audit())[-1] == ("session.ended", "signed_out", "alice")


def test_requests_that_share_a_task_leave_nothing_behind(audit) -> None:
    """A server may answer every request of a connection in one task."""

    app = build(engine(InMemorySessionRegistry()))

    async def visit() -> None:
        transport = httpx.ASGITransport(app=app, client=PEER, raise_app_exceptions=False)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver", headers=UA
        ) as http:
            for path in ("/login/alice", "/crash", "/open/clear", "/login/alice", "/clear"):
                await http.post(path)
                assert served._innermost.get() is None

    asyncio.run(visit())

    assert len(audit()) >= 3


def test_requests_that_are_answered_at_once_keep_their_sessions_apart(audit) -> None:
    registry = InMemorySessionRegistry()
    app = build(engine(registry), evaluate_in_thread=True)
    names = [f"user-{number}" for number in range(8)]
    ready = threading.Barrier(len(names))

    def visit(name: str) -> None:
        http = client(app)
        ready.wait()
        for _ in range(5):
            http.post(f"/login/{name}")
            assert http.get("/me").json() == {"user": name}
            http.post("/clear")

    threads = [threading.Thread(target=visit, args=(name,)) for name in names]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    events = audit()
    for name in names:
        story = [event for event in events if event["uid"] == name]
        assert [event["event"] for event in story] == [
            "session.established",
            "session.ended",
        ] * 5
        assert [event["sid"] for event in story[::2]] == [event["sid"] for event in story[1::2]]
        assert registry.records(name) == ()
