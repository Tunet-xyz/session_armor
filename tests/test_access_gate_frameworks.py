"""SessionArmor's evidence reaches AccessGate's FastAPI and Flask adapters."""

from __future__ import annotations

import time

import pytest

pytest.importorskip("access_gate.adapters.fastapi")
pytest.importorskip("access_gate.adapters.flask")
pytest.importorskip("fastapi")
pytest.importorskip("flask")
pytest.importorskip("httpx")
pytest.importorskip("itsdangerous")

import flask  # noqa: E402
from access_gate import (  # noqa: E402
    AuthenticatedPolicy,
    AuthorizationEngine,
    SessionAssurancePolicy,
    Subject,
)
from access_gate.adapters.fastapi import FastAPIAuthorizer  # noqa: E402
from access_gate.adapters.flask import FlaskAuthorizer  # noqa: E402
from fastapi import Depends, FastAPI, Request  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.middleware.sessions import SessionMiddleware  # noqa: E402

from session_armor import SessionArmorConfig, SessionGuard, SessionIdentity  # noqa: E402
from session_armor.adapters.flask import FlaskSessionArmor  # noqa: E402
from session_armor.adapters.starlette import (  # noqa: E402
    SessionArmorMiddleware,
    establish_session,
)

KEY = "k" * 32
PEER = ("10.0.0.1", 50_000)


class Decisions:
    def __init__(self) -> None:
        self.seen: list[tuple[str, bool, str, object]] = []

    def record(self, request, decision) -> None:
        self.seen.append(
            (
                request.action,
                decision.allowed,
                decision.policy or "",
                decision.metadata.get("assurance_failure"),
            )
        )


def engine(sink: Decisions) -> AuthorizationEngine:
    def now() -> float:
        # Looked up on each call, so a test that moves time moves both packages.
        return time.time()

    return AuthorizationEngine(
        [
            SessionAssurancePolicy(clock=now),
            SessionAssurancePolicy(
                actions={"account.close"}, max_session_age=300, name="recent_login", clock=now
            ),
            AuthenticatedPolicy(actions={"account.read", "account.close"}),
        ],
        audit_sink=sink,
    )


def guard() -> SessionGuard:
    return SessionGuard(SessionArmorConfig(state_key=KEY, require_establish=True))


def fastapi_app(sink: Decisions) -> FastAPI:
    def identity(connection) -> SessionIdentity | None:
        user = connection.session.get("user")
        return None if user is None else SessionIdentity(user, (user,))

    def subject(request: Request) -> Subject:
        user = request.session.get("user")
        return Subject("", authenticated=False) if user is None else Subject(user)

    authorizer = FastAPIAuthorizer(engine(sink), subject)
    app = FastAPI()

    @app.post("/login/{user}")
    async def login(user: str, request: Request) -> dict[str, str]:
        request.session["user"] = user
        establish_session(request, SessionIdentity(user, (user,)))
        return {"user": user}

    @app.post("/forge/{user}")
    async def forge(user: str, request: Request) -> dict[str, str]:
        # A sign-in that never established the session.
        request.session["user"] = user
        return {"user": user}

    @app.get("/account", dependencies=[Depends(authorizer.require("account.read"))])
    async def account() -> dict[str, bool]:
        return {"ok": True}

    app.add_middleware(SessionArmorMiddleware, guard=guard(), identity_resolver=identity)
    app.add_middleware(SessionMiddleware, secret_key="s" * 32)
    return app


def test_fastapi_allows_only_a_session_that_session_armor_verified() -> None:
    sink = Decisions()
    app = fastapi_app(sink)

    with TestClient(app, headers={"user-agent": "A/1"}, client=PEER) as client:
        assert client.get("/account").status_code == 403
        assert sink.seen[-1] == (
            "account.read",
            False,
            "session_assurance",
            "unauthenticated_subject",
        )

        assert client.post("/login/user-1").status_code == 200
        assert client.get("/account").json() == {"ok": True}
        assert sink.seen[-1][:2] == ("account.read", True)


def test_fastapi_refuses_a_session_that_was_never_established() -> None:
    sink = Decisions()
    app = fastapi_app(sink)

    with TestClient(app, headers={"user-agent": "A/1"}, client=PEER) as client:
        assert client.post("/forge/user-1").status_code == 200
        # SessionArmor ends the unestablished session before AccessGate is asked.
        assert client.get("/account").status_code == 401
        assert client.get("/account").status_code == 403


def test_fastapi_evidence_for_another_subject_is_denied() -> None:
    sink = Decisions()

    def identity(connection) -> SessionIdentity | None:
        user = connection.session.get("user")
        return None if user is None else SessionIdentity(user, (user,))

    # The application resolves a different subject from the one the session is for.
    authorizer = FastAPIAuthorizer(engine(sink), lambda request: Subject("someone-else"))
    app = FastAPI()

    @app.post("/login/{user}")
    async def login(user: str, request: Request) -> dict[str, str]:
        request.session["user"] = user
        establish_session(request, SessionIdentity(user, (user,)))
        return {"user": user}

    @app.get("/account", dependencies=[Depends(authorizer.require("account.read"))])
    async def account() -> dict[str, bool]:
        return {"ok": True}

    app.add_middleware(SessionArmorMiddleware, guard=guard(), identity_resolver=identity)
    app.add_middleware(SessionMiddleware, secret_key="s" * 32)

    with TestClient(app, headers={"user-agent": "A/1"}, client=PEER) as client:
        client.post("/login/user-1")
        assert client.get("/account").status_code == 403
        assert sink.seen[-1] == ("account.read", False, "session_assurance", "subject_mismatch")


def flask_app(sink: Decisions) -> flask.Flask:
    def identity() -> SessionIdentity | None:
        user = flask.session.get("user")
        return None if user is None else SessionIdentity(user, (user,))

    def subject() -> Subject:
        user = flask.session.get("user")
        return Subject("", authenticated=False) if user is None else Subject(user)

    app = flask.Flask(__name__)
    app.secret_key = "s" * 32
    armor = FlaskSessionArmor(guard(), identity_resolver=identity)
    armor.init_app(app)
    authorizer = FlaskAuthorizer(engine(sink), subject)

    @app.post("/login/<user>")
    def login(user: str):
        flask.session["user"] = user
        armor.establish(SessionIdentity(user, (user,)))
        return {"user": user}

    @app.get("/account")
    @authorizer.require("account.read")
    def account():
        return {"ok": True}

    @app.post("/account/close")
    @authorizer.require("account.close")
    def close():
        return {"closed": True}

    return app


def test_flask_allows_a_verified_session_and_steps_up_for_a_sensitive_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sink = Decisions()
    app = flask_app(sink)
    client = app.test_client()
    headers = {"User-Agent": "A/1"}

    assert client.get("/account", headers=headers).status_code == 403
    assert sink.seen[-1] == (
        "account.read",
        False,
        "session_assurance",
        "unauthenticated_subject",
    )

    assert client.post("/login/user-1", headers=headers).status_code == 200
    assert client.get("/account", headers=headers).get_json() == {"ok": True}
    assert client.post("/account/close", headers=headers).get_json() == {"closed": True}

    # Ten minutes later the session is still valid, but too old to close the account.
    start = time.time()
    monkeypatch.setattr(time, "time", lambda: start + 600)
    assert client.get("/account", headers=headers).status_code == 200
    assert client.post("/account/close", headers=headers).status_code == 403
    assert sink.seen[-1] == ("account.close", False, "recent_login", "session_too_old")
