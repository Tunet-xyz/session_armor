"""Tests for the Starlette / FastAPI adapter."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import time

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
pytest.importorskip("itsdangerous")

from fastapi import Depends, FastAPI, Request, WebSocket  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.middleware.sessions import SessionMiddleware  # noqa: E402
from starlette.responses import JSONResponse, PlainTextResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from session_armor import (  # noqa: E402
    AssuranceStatus,
    SessionArmorConfig,
    SessionAssurance,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor.adapters.starlette import (  # noqa: E402
    SessionArmorMiddleware,
    establish_session,
    require_trusted_session,
)
from tests.starlette_client import connected  # noqa: E402

KEY = "k" * 32
UA = {"user-agent": "TestAgent/1.0"}
# Starlette's TestClient reports the peer as "testclient", which is not an
# address. The engine refuses to bind a session to that, so tests name one.
PEER = ("10.0.0.1", 50_000)


def identity(connection) -> SessionIdentity | None:
    user = connection.session.get("user")
    return None if user is None else SessionIdentity(user, (user, f"{user}@example.com"))


def build(*, guard: SessionGuard | None = None, establish: bool = True, **options) -> FastAPI:
    app = FastAPI()
    engine = guard or SessionGuard(SessionArmorConfig(state_key=KEY))

    @app.post("/login/{user}")
    async def login(user: str, request: Request) -> dict[str, str]:
        request.session["user"] = user
        if establish:
            establish_session(request, SessionIdentity(user, (user, f"{user}@example.com")))
        return {"user": user}

    @app.get("/me")
    async def me(request: Request) -> dict[str, object]:
        assurance = request.state.session_assurance
        return {"status": assurance.status.value, "reason": assurance.reason}

    @app.get("/health")
    async def health(request: Request) -> dict[str, str]:
        return {"reason": request.state.session_assurance.reason}

    @app.get("/cached")
    async def cached() -> PlainTextResponse:
        return PlainTextResponse("x", headers={"Cache-Control": "max-age=60"})

    @app.post("/transfer")
    async def transfer(
        assurance: SessionAssurance = Depends(require_trusted_session(max_age=300)),
    ) -> dict[str, str]:
        return {"subject": assurance.subject_identifier}

    @app.get("/device")
    async def device(
        _assurance: SessionAssurance = Depends(
            require_trusted_session(binding_factors=("device",))
        ),
    ) -> dict[str, bool]:
        return {"ok": True}

    @app.websocket("/ws")
    async def ws(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_text(websocket.state.session_assurance.status.value)
        await websocket.close()

    app.add_middleware(
        SessionArmorMiddleware,
        guard=engine,
        **{"identity_resolver": identity, "exempt_paths": ("/health",), **options},
    )
    app.add_middleware(SessionMiddleware, secret_key="s" * 32)
    return app


def client(app: FastAPI | None = None) -> TestClient:
    return connected(app or build(), headers=UA, client=PEER)


def test_an_anonymous_request_passes_with_unverified_evidence() -> None:
    response = client().get("/me")

    assert response.json() == {"status": "unverified", "reason": "unauthenticated"}
    assert "cache-control" not in response.headers


def test_a_signed_in_session_is_trusted_and_not_cached() -> None:
    http = client()
    http.post("/login/alice")

    response = http.get("/me")

    assert response.json() == {"status": "trusted", "reason": "validated"}
    assert response.headers["cache-control"] == "private, no-store"


def test_an_application_cache_header_is_kept_and_no_store_can_be_turned_off() -> None:
    http = client()
    http.post("/login/alice")
    assert http.get("/cached").headers["cache-control"] == "max-age=60"

    relaxed = client(build(no_store=False))
    relaxed.post("/login/alice")
    assert "cache-control" not in relaxed.get("/me").headers


def test_a_session_presented_by_another_client_is_terminated_before_the_app_runs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    http = client()
    http.post("/login/alice")

    with caplog.at_level(logging.INFO, logger="security.audit"):
        stolen = http.get("/me", headers={"user-agent": "Thief/1.0"})

    assert stolen.status_code == 401
    assert stolen.json() == {"detail": "Session terminated."}
    assert "fingerprint_mismatch" in caplog.text
    # The cookie was cleared: the browser is anonymous again.
    assert http.get("/me").json()["reason"] == "unauthenticated"


def test_a_violation_redirects_to_the_login_page_when_one_is_configured() -> None:
    http = client(build(login_url="/login"))
    http.post("/login/alice")

    response = http.get("/me", headers={"user-agent": "Thief/1.0"}, follow_redirects=False)

    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_a_violation_hook_can_replace_the_response_and_a_bad_hook_cannot_admit() -> None:
    def teapot(connection, reason: str):
        return JSONResponse({"reason": reason}, status_code=418)

    async def nothing(connection, reason: str):
        return None

    def wrong(connection, reason: str):
        return "ok"

    def broken(connection, reason: str):
        raise RuntimeError("hook failed")

    for hook, status in ((teapot, 418), (nothing, 401), (wrong, 401), (broken, 401)):
        http = client(build(on_violation=hook))
        http.post("/login/alice")
        assert http.get("/me", headers={"user-agent": "Thief/1.0"}).status_code == status


def test_an_exempt_path_is_not_evaluated() -> None:
    http = client()
    http.post("/login/alice")

    assert http.get("/health", headers={"user-agent": "Other/1.0"}).json() == {
        "reason": "exempt_path"
    }
    assert http.get("/me").json()["status"] == "trusted"


def test_without_establish_the_first_request_binds_and_require_establish_refuses() -> None:
    lazy = client(build(establish=False))
    lazy.post("/login/alice")
    assert lazy.get("/me").json()["status"] == "trusted"

    strict = client(
        build(
            establish=False,
            guard=SessionGuard(SessionArmorConfig(state_key=KEY, require_establish=True)),
        )
    )
    strict.post("/login/alice")
    assert strict.get("/me").status_code == 401


def test_sudo_mode_admits_a_recent_login_and_refuses_an_old_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    http = client()
    assert http.post("/transfer").status_code == 401
    assert http.post("/transfer").json() == {"detail": "trusted_session_required"}

    http.post("/login/alice")
    assert http.post("/transfer").json() == {"subject": "alice"}

    real = time.time
    monkeypatch.setattr("session_armor.adapters.starlette.time.time", lambda: real() + 600)
    refused = http.post("/transfer")
    assert refused.status_code == 403
    assert refused.json() == {"detail": "recent_login_required"}


def test_a_required_binding_factor_comes_from_the_client_factors_hook() -> None:
    plain = client()
    plain.post("/login/alice")
    assert plain.get("/device").status_code == 403

    bound = client(build(client_factors=lambda connection: {"device": "d-1"}))
    bound.post("/login/alice")
    assert bound.get("/device").json() == {"ok": True}


def test_revocation_signs_a_user_out_on_the_next_request() -> None:
    cutoff: dict[str, float | None] = {"at": None}
    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY), sessions_valid_after=lambda who: cutoff["at"]
    )
    http = client(build(guard=engine, evaluate_in_thread=True))
    http.post("/login/alice")
    assert http.get("/me").json()["status"] == "trusted"

    cutoff["at"] = time.time() + 60

    assert http.get("/me").status_code == 401


def test_a_websocket_is_accepted_only_for_an_established_session() -> None:
    http = client()
    with http.websocket_connect("/ws") as anonymous:
        assert anonymous.receive_text() == "unverified"

    http.post("/login/alice")
    with http.websocket_connect("/ws") as socket:
        assert socket.receive_text() == "trusted"

    with http.websocket_connect("/ws", headers={"origin": "http://testserver"}) as socket:
        assert socket.receive_text() == "trusted"

    for headers in ({"user-agent": "Thief/1.0"}, {"origin": "http://evil.example"}):
        with pytest.raises(WebSocketDisconnect) as refused:
            with http.websocket_connect("/ws", headers=headers):
                pass
        assert refused.value.code == 1008

    unbound = client(build(establish=False))
    unbound.post("/login/alice")
    with pytest.raises(WebSocketDisconnect):
        with unbound.websocket_connect("/ws"):
            pass


def test_the_middleware_refuses_to_run_outside_a_session_middleware() -> None:
    app = FastAPI()

    @app.get("/me")
    async def me() -> dict[str, bool]:
        return {"ok": True}

    app.add_middleware(SessionMiddleware, secret_key="s" * 32)
    # Wrong order: SessionArmor is now outside the session middleware.
    app.add_middleware(
        SessionArmorMiddleware,
        guard=SessionGuard(SessionArmorConfig(state_key=KEY)),
        identity_resolver=identity,
    )

    with pytest.raises(SessionConfigurationError, match="inside a session middleware"):
        TestClient(app).get("/me")


def test_a_resolver_that_returns_the_wrong_type_is_a_configuration_error() -> None:
    http = client(build(identity_resolver=lambda connection: "alice"))

    with pytest.raises(SessionConfigurationError, match="SessionIdentity"):
        http.get("/me")


def test_an_async_identity_resolver_is_awaited() -> None:
    async def resolver(connection) -> SessionIdentity | None:
        return identity(connection)

    http = client(build(identity_resolver=resolver))
    http.post("/login/alice")

    assert http.get("/me").json()["status"] == "trusted"


@pytest.mark.parametrize(
    "options",
    [
        {"guard": object()},
        {"identity_resolver": None},
        {"on_violation": "no"},
        {"client_factors": 1},
        {"on_binding_change": "log"},
        {"exempt_paths": "/health"},
        {"exempt_paths": ("health",)},
        {"login_url": ""},
        {"no_store": 1},
        {"evaluate_in_thread": "yes"},
    ],
)
def test_invalid_middleware_options_are_refused_at_start_up(options: dict[str, object]) -> None:
    arguments: dict[str, object] = {
        "guard": SessionGuard(SessionArmorConfig(state_key=KEY)),
        "identity_resolver": identity,
        **options,
    }

    with pytest.raises(SessionConfigurationError):
        SessionArmorMiddleware(lambda scope, receive, send: None, **arguments)  # type: ignore[arg-type]


def test_establish_session_needs_the_middleware() -> None:
    async def login(request):
        establish_session(request, SessionIdentity("alice"))
        return PlainTextResponse("ok")

    app = Starlette(routes=[Route("/login", login)])

    with pytest.raises(SessionConfigurationError, match="not installed"):
        TestClient(app).get("/login")


def test_the_middleware_works_in_plain_starlette_and_passes_lifespan_through() -> None:
    async def me(request):
        request.session.setdefault("user", "alice")
        return JSONResponse({"reason": request.state.session_assurance.reason})

    app = Starlette(routes=[Route("/me", me)])
    app.add_middleware(
        SessionArmorMiddleware,
        guard=SessionGuard(SessionArmorConfig(state_key=KEY)),
        identity_resolver=identity,
    )
    app.add_middleware(SessionMiddleware, secret_key="s" * 32)

    with connected(app, headers=UA, client=PEER) as http:
        assert http.get("/me").json() == {"reason": "unauthenticated"}
        assert http.get("/me").json() == {"reason": "validated"}


def test_forwarded_addresses_are_ignored_unless_a_proxy_is_trusted() -> None:
    http = client()
    http.post("/login/alice")

    spoofed = http.get("/me", headers={"x-forwarded-for": "203.0.113.7"})

    assert spoofed.json()["status"] == AssuranceStatus.TRUSTED.value


def test_importing_the_package_does_not_import_starlette() -> None:
    code = (
        "import sys, session_armor, session_armor.guard;"
        "assert 'starlette' not in sys.modules and 'flask' not in sys.modules"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


def test_the_violation_body_never_names_the_reason() -> None:
    http = client()
    http.post("/login/alice")

    body = http.get("/me", headers={"user-agent": "Thief/1.0"}).text

    assert "fingerprint" not in body and json.loads(body) == {"detail": "Session terminated."}


def test_a_peer_without_an_address_is_refused_rather_than_bound_to_nothing() -> None:
    http = TestClient(build(establish=False), headers=UA)
    http.post("/login/alice")

    assert http.get("/me").status_code == 401


def test_other_scope_types_pass_through_untouched() -> None:
    import asyncio

    seen: list[str] = []

    async def inner(scope, receive, send) -> None:
        seen.append(scope["type"])

    middleware = SessionArmorMiddleware(
        inner,
        guard=SessionGuard(SessionArmorConfig(state_key=KEY)),
        identity_resolver=identity,
    )
    asyncio.run(middleware({"type": "lifespan"}, None, None))  # type: ignore[arg-type]

    assert seen == ["lifespan"]


def test_establish_session_needs_a_session_middleware() -> None:
    async def login(request):
        establish_session(request, SessionIdentity("alice"))
        return PlainTextResponse("ok")

    app = Starlette(routes=[Route("/health/login", login)])
    app.add_middleware(
        SessionArmorMiddleware,
        guard=SessionGuard(SessionArmorConfig(state_key=KEY)),
        identity_resolver=identity,
        exempt_paths=("/health",),
    )

    with pytest.raises(SessionConfigurationError, match="needs a session middleware"):
        connected(app, client=PEER).get("/health/login")


def test_sign_out_removes_the_record_and_listing_shows_live_sessions() -> None:
    from session_armor import InMemorySessionRegistry
    from session_armor.adapters.starlette import sign_out_session

    registry = InMemorySessionRegistry()
    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True), registry=registry
    )
    app = build(guard=engine)

    @app.post("/logout")
    async def logout(request: Request) -> dict[str, bool]:
        removed = sign_out_session(
            request, SessionIdentity("alice", ("alice", "alice@example.com"))
        )
        request.session.clear()
        return {"ok": removed}

    @app.get("/sessions")
    async def my_sessions(request: Request) -> list[str]:
        return [record.client_label for record in engine.sessions("alice")]

    with connected(app, headers=UA, client=PEER) as client:
        client.post("/login/alice")
        assert client.get("/sessions").json() == ["TestAgent/1.0"]
        assert client.post("/logout").json() == {"ok": True}
        assert registry.records("alice") == ()


def test_sign_out_needs_a_session_middleware() -> None:
    from session_armor.adapters.starlette import sign_out_session

    async def logout(request):
        sign_out_session(request, SessionIdentity("alice"))
        return PlainTextResponse("ok")

    app = Starlette(routes=[Route("/health/logout", logout)])
    app.add_middleware(
        SessionArmorMiddleware,
        guard=SessionGuard(SessionArmorConfig(state_key=KEY)),
        identity_resolver=identity,
        exempt_paths=("/health",),
    )

    with pytest.raises(SessionConfigurationError, match="sign_out_session needs"):
        connected(app, client=PEER).get("/health/logout")


def step_up_app() -> FastAPI:
    from session_armor.adapters.starlette import record_authentication

    app = FastAPI()

    def who(request: Request) -> SessionIdentity:
        user = request.session["user"]
        return SessionIdentity(user, (user, f"{user}@example.com"))

    @app.post("/login/{user}")
    async def login(user: str, request: Request) -> dict[str, str]:
        request.session["user"] = user
        establish_session(
            request,
            SessionIdentity(user, (user, f"{user}@example.com")),
            authentication_methods=["pwd"],
        )
        return {"user": user}

    @app.post("/verify-code")
    async def verify_code(request: Request) -> dict[str, bool]:
        record_authentication(request, who(request), ["otp"])
        return {"ok": True}

    @app.post("/verify-as/{other}")
    async def verify_as(other: str, request: Request) -> dict[str, bool]:
        record_authentication(request, SessionIdentity(other), ["otp"])
        return {"ok": True}

    @app.get("/methods")
    async def methods(request: Request) -> list[str]:
        return list(request.state.session_assurance.authentication_methods)

    @app.post("/payout")
    async def payout(
        assurance: SessionAssurance = Depends(
            require_trusted_session(authentication_methods=["otp"], max_authentication_age=300)
        ),
    ) -> dict[str, str]:
        return {"subject": assurance.subject_identifier}

    app.add_middleware(
        SessionArmorMiddleware,
        guard=SessionGuard(SessionArmorConfig(state_key=KEY)),
        identity_resolver=identity,
    )
    app.add_middleware(SessionMiddleware, secret_key="s" * 32)
    return app


def test_step_up_by_authentication_method(monkeypatch: pytest.MonkeyPatch) -> None:
    http = client(step_up_app())
    http.post("/login/alice")
    assert http.get("/methods").json() == ["pwd"]

    refused = http.post("/payout")
    assert refused.status_code == 403
    assert refused.json() == {"detail": "authentication_method_required"}

    assert http.post("/verify-code").json() == {"ok": True}
    assert http.get("/methods").json() == ["otp", "pwd"]
    assert http.post("/payout").json() == {"subject": "alice"}

    real = time.time
    monkeypatch.setattr("session_armor.adapters.starlette.time.time", lambda: real() + 600)
    stale = http.post("/payout")
    assert stale.status_code == 403
    assert stale.json() == {"detail": "recent_authentication_required"}


def test_an_authentication_is_recorded_only_for_the_verified_session() -> None:
    anonymous = connected(step_up_app(), headers=UA, client=PEER, raise_server_exceptions=True)
    with pytest.raises(PermissionError, match="verified session"):
        anonymous.post("/verify-as/alice")

    http = client(step_up_app())
    http.post("/login/alice")
    with pytest.raises(PermissionError, match="verified session"):
        http.post("/verify-as/bob")
    assert http.get("/methods").json() == ["pwd"]


def test_an_observed_binding_change_is_served_and_reported_to_the_hook(
    caplog: pytest.LogCaptureFixture,
) -> None:
    seen: list[tuple[str, tuple[str, ...]]] = []

    async def changed(connection, factors: tuple[str, ...]) -> None:
        seen.append((connection.session["user"], factors))

    def failing(connection, factors: tuple[str, ...]) -> None:
        seen.append(("failing", factors))
        raise RuntimeError("a failing hook never stops the request")

    observing = SessionArmorConfig(state_key=KEY, binding_enforcement="observe")
    for hook in (changed, failing, None):
        http = client(build(guard=SessionGuard(observing), on_binding_change=hook))
        http.post("/login/alice")

        with caplog.at_level(logging.INFO, logger="security.audit"):
            moved = http.get("/me", headers={"user-agent": "Other/2.0"})
            again = http.get("/me", headers={"user-agent": "Other/2.0"})

        assert moved.json() == again.json() == {"status": "trusted", "reason": "validated"}
    assert seen == [("alice", ("user_agent",)), ("failing", ("user_agent",))]
    assert caplog.text.count("session.binding_changed") == 3
    assert "session.terminated" not in caplog.text


def test_a_stable_user_agent_binding_keeps_the_session_across_a_browser_update() -> None:
    stable = SessionGuard(SessionArmorConfig(state_key=KEY, user_agent_binding="stable"))
    http = client(build(guard=stable))
    http.post("/login/alice", headers={"user-agent": "Mozilla/5.0 Chrome/124.0.0.0"})

    updated = http.get("/me", headers={"user-agent": "Mozilla/5.0 Chrome/125.0.0.0"})
    other = http.get("/me", headers={"user-agent": "Mozilla/5.0 Firefox/125.0"})

    assert updated.json()["status"] == "trusted"
    assert other.status_code == 401


def test_an_observed_websocket_handshake_is_reported_once_and_changes_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # A handshake cannot store the re-binding, so the change is seen again. A
    # page that is cut off every few seconds must not fill the log with it.
    seen: list[tuple[str, ...]] = []
    observing = SessionArmorConfig(state_key=KEY, binding_enforcement="observe")
    http = client(
        build(
            guard=SessionGuard(observing),
            on_binding_change=lambda connection, factors: seen.append(factors),
        )
    )
    http.post("/login/alice")

    with caplog.at_level(logging.INFO, logger="security.audit"):
        for _ in range(2):
            with http.websocket_connect("/ws", headers={"user-agent": "Other/2.0"}) as socket:
                assert socket.receive_text() == "trusted"

    assert seen == [("user_agent",)]
    assert caplog.text.count("session.binding_changed") == 1
    # The session is still bound to the browser that signed in.
    enforcing = client(build())
    enforcing.cookies = http.cookies
    assert enforcing.get("/me").json()["status"] == "trusted"


# --- impersonation ----------------------------------------------------------------------------


def impersonation_app() -> FastAPI:
    from session_armor.adapters.starlette import end_impersonation, impersonate_session

    app = FastAPI()

    def who(connection) -> SessionIdentity | None:
        user = connection.session.get("user")
        return None if user is None else SessionIdentity(user)

    @app.post("/login/{user}")
    async def login(user: str, request: Request) -> dict[str, str]:
        request.session["user"] = user
        establish_session(request, SessionIdentity(user), authentication_methods=["pwd"])
        return {"user": user}

    @app.post("/login-as/{user}")
    async def login_as(user: str, request: Request) -> dict[str, str]:
        actor = SessionIdentity(request.session["user"])
        impersonate_session(request, actor, SessionIdentity(user), reason="t-1")
        request.session["user"] = user
        return {"user": user}

    @app.post("/back")
    async def back(request: Request) -> dict[str, bool]:
        actor = request.state.session_assurance.impersonator
        verdict = end_impersonation(
            request, SessionIdentity(request.session["user"]), SessionIdentity(actor)
        )
        request.session["user"] = actor
        return {"ok": verdict.ok}

    @app.get("/me")
    async def me(request: Request) -> dict[str, object]:
        evidence = request.state.session_assurance
        return {
            "user": evidence.subject_identifier,
            "impersonator": evidence.impersonator,
            "methods": list(evidence.authentication_methods),
        }

    @app.post("/transfer")
    async def transfer(
        assurance: SessionAssurance = Depends(require_trusted_session(max_age=300)),
    ) -> dict[str, bool]:
        return {"done": True}

    @app.post("/delete-account")
    async def delete_account(
        assurance: SessionAssurance = Depends(require_trusted_session(allow_impersonation=False)),
    ) -> dict[str, bool]:
        return {"done": True}

    app.add_middleware(
        SessionArmorMiddleware,
        guard=SessionGuard(SessionArmorConfig(state_key=KEY, require_establish=True)),
        identity_resolver=who,
    )
    app.add_middleware(SessionMiddleware, secret_key="s" * 32)
    return app


def test_impersonation_names_the_actor_and_returns_to_them() -> None:
    http = client(impersonation_app())
    http.post("/login/staff")
    assert http.post("/transfer").status_code == 200
    assert http.post("/delete-account").status_code == 200

    assert http.post("/login-as/alice").status_code == 200

    assert http.get("/me").json() == {"user": "alice", "impersonator": "staff", "methods": []}
    for path in ("/transfer", "/delete-account"):
        refused = http.post(path)
        assert refused.status_code == 403
        assert refused.json() == {"detail": "impersonation_not_allowed"}

    assert http.post("/back").json() == {"ok": True}
    assert http.get("/me").json() == {"user": "staff", "impersonator": None, "methods": ["pwd"]}


def test_impersonation_helpers_need_a_session_middleware() -> None:
    from starlette.requests import Request as StarletteRequest

    from session_armor.adapters.starlette import end_impersonation, impersonate_session

    engine = SessionGuard(SessionArmorConfig(state_key=KEY))
    middleware = SessionArmorMiddleware(lambda *_: None, guard=engine, identity_resolver=identity)
    bare = StarletteRequest({"type": "http", "headers": [], "session_armor": middleware})
    a, b = SessionIdentity("a"), SessionIdentity("b")

    with pytest.raises(SessionConfigurationError, match="session middleware"):
        impersonate_session(bare, a, b, reason="x")
    with pytest.raises(SessionConfigurationError, match="session middleware"):
        end_impersonation(bare, b, a)


# --- sign-outs an identity provider orders ----------------------------------------------------

ISSUER = "https://idp.example.com"
FORM = "application/x-www-form-urlencoded"


def provider_app(kind: str = "fastapi", **options):
    from session_armor import InMemorySessionRegistry
    from session_armor.adapters.starlette import signal_endpoint
    from session_armor.identity_provider import BackChannelLogout, ProviderSession

    from .provider_tokens import Provider

    guard = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True),
        registry=InMemorySessionRegistry(),
    )
    provider = Provider()
    receiver = BackChannelLogout(
        guard, issuer=ISSUER, audience="app", **{"verify": provider.verify, **options}
    )

    async def login(request: Request) -> JSONResponse:
        user, sid = request.path_params["user"], request.path_params["sid"]
        request.session["user"] = user
        establish_session(
            request,
            SessionIdentity(user, (user, f"{user}@example.com")),
            provider=ProviderSession(ISSUER, user, time.time() - 1, sid),
        )
        return JSONResponse({})

    async def me(request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": request.state.session_assurance.status.value,
                "user": request.session.get("user"),
            }
        )

    async def for_tenant(request):
        return receiver if request.path_params["tenant"] == "acme" else None

    routes = [
        ("/login/{user}/{sid}", login, "POST"),
        ("/me", me, "GET"),
        ("/logout", signal_endpoint(receiver), "POST"),
        ("/plain/logout", signal_endpoint(lambda request: receiver), "POST"),
        ("/{tenant}/logout", signal_endpoint(for_tenant), "POST"),
    ]
    if kind == "fastapi":
        app = FastAPI()
        for path, endpoint, method in routes:
            app.add_api_route(path, endpoint, methods=[method])
    else:
        app = Starlette(
            routes=[Route(path, endpoint, methods=[method]) for path, endpoint, method in routes]
        )
    app.add_middleware(SessionArmorMiddleware, guard=guard, identity_resolver=identity)
    app.add_middleware(SessionMiddleware, secret_key="s" * 32)
    app.state.provider = provider
    return app


def logout_body(app, **claims) -> bytes:
    from .provider_tokens import form

    now = time.time()
    events = {"http://schemas.openid.net/event/backchannel-logout": {}}
    return form(
        app.state.provider.token(
            {
                "iss": ISSUER,
                "aud": "app",
                "iat": now,
                "exp": now + 120,
                "jti": "1",
                "events": events,
                **claims,
            },
            "logout+jwt",
        )
    )


@pytest.mark.parametrize("url", ["/logout", "/acme/logout", "/plain/logout"])
@pytest.mark.parametrize("kind", ["fastapi", "starlette"])
def test_a_logout_at_the_provider_signs_the_user_out_here(kind: str, url: str) -> None:
    app = provider_app(kind)
    laptop, phone = client(app), client(app)
    laptop.post("/login/alice/laptop")
    phone.post("/login/alice/phone")
    assert laptop.get("/me").json() == {"status": "trusted", "user": "alice"}

    response = client(app).post(
        url,
        content=logout_body(app, sub="alice", sid="laptop"),
        headers={"content-type": FORM},
    )

    assert (response.status_code, response.content) == (200, b"")
    assert response.headers["cache-control"] == "no-store"
    assert laptop.get("/me").status_code == 401
    assert phone.get("/me").json()["status"] == "trusted"


def test_the_signal_endpoint_answers_what_it_cannot_use() -> None:
    app = provider_app()
    http = client(app)

    assert http.get("/logout").status_code == 405
    assert http.post("/other/logout", content=logout_body(app, sid="x")).status_code == 404
    refused = http.post("/logout", content=b"logout_token=x", headers={"content-type": FORM})
    assert refused.status_code == 400 and refused.json()["error"] == "invalid_request"
    # FastAPI describes it without a body it could validate.
    assert "/logout" in app.openapi()["paths"]


def test_the_signal_endpoint_refuses_other_methods_by_itself() -> None:
    from session_armor.adapters.starlette import signal_endpoint
    from session_armor.identity_provider import BackChannelLogout

    endpoint = signal_endpoint(lambda request: None)
    app = Starlette(routes=[Route("/logout", endpoint, methods=["GET", "POST"])])

    response = client(app).get("/logout")

    assert response.status_code == 405 and response.headers["allow"] == "POST"
    with pytest.raises(SessionConfigurationError, match="receiver"):
        signal_endpoint(BackChannelLogout)


def test_checking_a_signal_does_not_hold_up_the_event_loop() -> None:
    import threading

    loop_threads, verify_threads = [], []

    def slow_verify(token: str):
        verify_threads.append(threading.current_thread())
        raise ValueError(token)

    app = provider_app(verify=slow_verify)

    @app.get("/loop")
    async def loop() -> None:
        loop_threads.append(threading.current_thread())

    with client(app) as http:
        http.get("/loop")
        body = logout_body(app, sid="laptop")
        assert http.post("/logout", content=body, headers={"content-type": FORM}).status_code == 400

    assert verify_threads and verify_threads[0] is not loop_threads[0]


def test_the_signal_endpoint_reads_no_more_than_a_signal_can_have() -> None:
    import asyncio

    from session_armor.adapters.starlette import signal_endpoint
    from session_armor.identity_provider import (
        MAX_SIGNAL_BYTES,
        SignalReceiver,
        SignalResponse,
    )

    seen: list[int] = []

    class Receiver(SignalReceiver):
        def __init__(self) -> None:
            pass

        def handle(self, content_type, body, *, authorization=None, now=None):
            seen.append(len(body))
            return SignalResponse(400)

    async def call(messages: list[dict]) -> tuple[int, int]:
        left = list(messages)
        sent: list[dict] = []

        async def receive() -> dict:
            return left.pop(0)

        async def send(message: dict) -> None:
            sent.append(message)

        from starlette.requests import Request as StarletteRequest

        scope = {"type": "http", "method": "POST", "headers": [], "path": "/", "query_string": b""}
        request = StarletteRequest(scope, receive)
        response = await signal_endpoint(Receiver())(request)
        await response(scope, receive, send)
        return response.status_code, len(left)

    chunk = {"type": "http.request", "body": b"e" * 40_000, "more_body": True}
    assert asyncio.run(call([chunk] * 10)) == (400, 8)
    assert MAX_SIGNAL_BYTES < seen[0] <= 80_000

    # A connection that breaks off never reaches the receiver.
    assert asyncio.run(call([chunk, {"type": "http.disconnect"}])) == (400, 0)
    assert len(seen) == 1
