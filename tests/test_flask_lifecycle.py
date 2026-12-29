"""What the audit log says about the sessions of a Flask application."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterator

import pytest

pytest.importorskip("flask")

from flask import Flask, abort, g, jsonify, session  # noqa: E402

from session_armor import (  # noqa: E402
    InMemorySessionRegistry,
    SessionArmorConfig,
    SessionGuard,
    SessionIdentity,
)
from session_armor import _served as served  # noqa: E402
from session_armor.adapters.flask import FlaskSessionArmor  # noqa: E402
from session_armor.registry import SessionLimitExceeded  # noqa: E402

UA = {"User-Agent": "TestAgent/1.0"}


def user(name: str) -> SessionIdentity:
    return SessionIdentity(name, (name,))


def build(registry: object = None, **config: object) -> Flask:
    app = Flask(__name__)
    app.secret_key = "s" * 32
    config.setdefault("require_establish", True)
    armor = FlaskSessionArmor(
        SessionGuard(
            SessionArmorConfig(state_key="k" * 32, **config),  # type: ignore[arg-type]
            registry=registry,  # type: ignore[arg-type]
        ),
        identity_resolver=lambda: user(session["user"]) if "user" in session else None,
        exempt_paths=("/open",),
    )

    @app.after_request
    def farewell(response):
        # Registered before init_app, and what it does is noticed all the same.
        if response.headers.get("X-Farewell"):
            session.clear()
        return response

    armor.init_app(app)

    @app.post("/login/<name>")
    @app.post("/open/login/<name>")
    def login(name: str):
        session["user"] = name
        armor.establish(user(name), authentication_methods=["pwd"])
        return "", 204

    @app.post("/enter/<name>")
    def enter(name: str):
        # A login that knows nothing of SessionArmor.
        session["user"] = name
        return "", 204

    @app.post("/logout")
    def logout():
        armor.sign_out(user(session["user"]))
        session.clear()
        return "", 204

    @app.post("/clear")
    @app.post("/open/clear")
    def clear():
        session.clear()
        return "", 204

    @app.post("/refuse")
    def refuse():
        session.clear()
        abort(401)

    @app.post("/crash")
    def crash():
        session.clear()
        raise RuntimeError("a fault in the view")

    @app.post("/farewell")
    def goodbye():
        return "", 204, {"X-Farewell": "1"}

    @app.get("/me")
    def me():
        return jsonify(user=g.session_assurance.subject_identifier)

    @app.get("/open/health")
    def health():
        return "ok"

    @app.post("/inside")
    def inside():
        # A batch endpoint: it makes the requests it was given to this same
        # application, in this same thread.
        before = g.session_assurance.subject_identifier
        browser = app.test_client()
        answers = [
            browser.post("/login/bob", headers=UA).status_code,
            browser.get("/me", headers=UA).get_json()["user"],
            browser.post("/clear", headers=UA).status_code,
            browser.get("/me", headers=UA).get_json()["user"],
        ]
        return jsonify(before=before, answers=answers, after=g.session_assurance.subject_identifier)

    @app.errorhandler(SessionLimitExceeded)
    def full(_error: SessionLimitExceeded):
        session.clear()
        return "Too many sessions.", 409

    app.extensions["armor"] = armor
    return app


@pytest.fixture(autouse=True)
def no_watch_is_left() -> Iterator[None]:
    yield
    assert served._innermost.get() is None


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


def told(events: list[dict]) -> list[tuple[str, str | None, str]]:
    return [(event["event"], event.get("reason"), event["uid"]) for event in events]


@pytest.mark.parametrize("path", ["/logout", "/clear", "/refuse", "/farewell"])
@pytest.mark.parametrize("recorded", [False, True])
def test_a_session_that_a_request_ends_is_audited_once(audit, recorded: bool, path: str) -> None:
    registry = InMemorySessionRegistry() if recorded else None
    browser = build(registry).test_client()

    browser.post("/login/alice", headers=UA)
    (began,) = audit()
    assert (began["event"], began["methods"]) == ("session.established", ["pwd"])

    browser.post(path, headers=UA)

    (ended,) = audit()
    assert ended == {
        "event": "session.ended",
        "reason": "signed_out",
        "uid": "alice",
        "sid": began["sid"],
        "count": 1,
        "ip_hash": began["ip_hash"],
    }
    assert browser.get("/me", headers=UA).get_json() == {"user": None}
    assert registry is None or registry.records("alice") == ()


def test_a_copy_of_a_session_that_a_view_cleared_no_longer_works(audit) -> None:
    app = build(InMemorySessionRegistry())
    browser, thief = app.test_client(), app.test_client()
    browser.post("/login/alice", headers=UA)
    copied = browser.get_cookie("session")
    assert copied is not None

    browser.post("/clear", headers=UA)
    thief.set_cookie("session", copied.value)

    assert thief.get("/me", headers=UA).status_code == 401
    assert told(audit())[-1] == ("session.terminated", "session_ended", "alice")


def test_another_user_who_signs_in_replaces_the_session(audit) -> None:
    registry = InMemorySessionRegistry()
    browser = build(registry).test_client()
    browser.post("/login/alice", headers=UA)
    audit()

    browser.post("/login/bob", headers=UA)

    assert told(audit()) == [
        ("session.established", None, "bob"),
        ("session.ended", "replaced", "alice"),
    ]
    assert registry.records("alice") == () and len(registry.records("bob")) == 1


def test_a_login_that_only_stores_another_user_ends_the_session(audit) -> None:
    """The next request then finds state that is not the new user's."""

    browser = build(InMemorySessionRegistry()).test_client()
    browser.post("/login/alice", headers=UA)
    audit()

    browser.post("/enter/bob", headers=UA)
    assert audit() == []
    assert browser.get("/me", headers=UA).status_code == 401

    assert told(audit()) == [("session.terminated", "state_integrity_failure", "bob")]


def test_a_session_bound_on_first_use_begins_where_it_is_first_used(audit) -> None:
    browser = build(require_establish=False).test_client()

    browser.post("/enter/alice", headers=UA)
    assert audit() == []
    browser.get("/me", headers=UA)
    browser.get("/me", headers=UA)

    (event,) = audit()
    assert (event["event"], event["first_use"], event["uid"]) == (
        "session.established",
        True,
        "alice",
    )


def test_a_hook_that_answers_for_the_view_can_end_the_session(audit) -> None:
    app = build(InMemorySessionRegistry())
    banned: set[str] = set()

    @app.before_request
    def refuse_the_banned():
        if session.get("user") in banned:
            session.clear()
            return "Banned.", 403
        return None

    browser = app.test_client()
    browser.post("/login/alice", headers=UA)
    audit()

    banned.add("alice")
    assert browser.get("/me", headers=UA).status_code == 403

    assert told(audit()) == [("session.ended", "signed_out", "alice")]


def test_a_session_ends_only_if_the_browser_is_told(audit) -> None:
    registry = InMemorySessionRegistry()
    app = build(registry)
    browser = app.test_client()
    browser.post("/login/alice", headers=UA)
    audit()

    # Flask in testing mode lets the error through and stores no session.
    app.testing = True
    with pytest.raises(RuntimeError):
        browser.post("/crash", headers=UA)
    assert audit() == [] and len(registry.records("alice")) == 1
    assert browser.get("/me", headers=UA).get_json() == {"user": "alice"}

    # In production it answers, and stores the session as the view left it.
    app.testing = False
    assert browser.post("/crash", headers=UA).status_code == 500
    assert told(audit()) == [("session.ended", "signed_out", "alice")]
    assert registry.records("alice") == ()


def test_a_sign_in_over_the_limit_is_audited_and_the_user_told(audit) -> None:
    app = build(InMemorySessionRegistry(), max_sessions=1, session_limit_action="refuse")
    first, second = app.test_client(), app.test_client()
    first.post("/login/alice", headers=UA)
    audit()

    assert second.post("/login/alice", headers=UA).status_code == 409

    assert told(audit()) == [("session.refused", "session_limit", "alice")]
    assert first.get("/me", headers=UA).get_json() == {"user": "alice"}


def test_a_terminated_session_does_not_end_twice(audit) -> None:
    browser = build().test_client()
    browser.post("/login/alice", headers=UA)
    audit()

    assert browser.get("/me", headers={"User-Agent": "Thief/1.0"}).status_code == 401

    assert told(audit()) == [("session.terminated", "fingerprint_mismatch", "alice")]


def test_a_registry_that_fails_costs_neither_the_answer_nor_the_event(audit, caplog) -> None:
    class Down(InMemorySessionRegistry):
        def remove(self, subject: str, session_identifier: str) -> bool:
            raise ConnectionError("the registry is down")

    browser = build(Down()).test_client()
    browser.post("/login/alice", headers=UA)
    audit()

    assert browser.post("/clear", headers=UA).status_code == 204

    assert "could not remove a session record" in caplog.text
    assert told(audit()) == [("session.ended", "signed_out", "alice")]


def test_on_an_exempt_path_only_what_the_guard_is_told_is_known(audit) -> None:
    registry = InMemorySessionRegistry()
    browser = build(registry).test_client()

    # The guard is told of a sign-in, wherever that is.
    browser.post("/open/login/alice", headers=UA)
    assert told(audit()) == [("session.established", None, "alice")]
    # But the session of a request that was not verified is not known.
    browser.post("/open/clear", headers=UA)

    assert audit() == [] and len(registry.records("alice")) == 1


def test_an_exempt_path_does_not_read_the_session() -> None:
    """Reading it would add ``Vary: Cookie``, and a cache could no longer share
    the answer."""

    browser = build().test_client()
    browser.post("/login/alice", headers=UA)

    assert "Vary" not in browser.get("/open/health", headers=UA).headers


@pytest.mark.parametrize("signed_in", [False, True])
def test_a_request_inside_a_request_keeps_to_itself(audit, signed_in: bool) -> None:
    """The view that makes one goes on with its own user's evidence, and its
    session is not mixed up with the one that the other request began."""

    registry = InMemorySessionRegistry()
    browser = build(registry).test_client()
    if signed_in:
        browser.post("/login/alice", headers=UA)
    audit()
    me = "alice" if signed_in else None

    answer = browser.post("/inside", headers=UA).get_json()

    assert answer == {"before": me, "answers": [204, "bob", 204, None], "after": me}
    assert told(audit()) == [
        ("session.established", None, "bob"),
        ("session.ended", "signed_out", "bob"),
    ]
    assert browser.get("/me", headers=UA).get_json() == {"user": me}
    assert len(registry.records("alice")) == signed_in and registry.records("bob") == ()


def test_a_session_that_began_inside_a_request_goes_on_after_it(audit) -> None:
    registry = InMemorySessionRegistry()
    app = build(registry)
    inner = app.test_client()

    @app.post("/invite")
    def invite():
        return "", inner.post("/login/bob", headers=UA).status_code

    outer = app.test_client()
    outer.post("/login/alice", headers=UA)
    audit()

    assert outer.post("/invite", headers=UA).status_code == 204

    assert told(audit()) == [("session.established", None, "bob")]
    for browser, name in ((outer, "alice"), (inner, "bob")):
        assert browser.get("/me", headers=UA).get_json() == {"user": name}
    assert len(registry.records("alice")) == len(registry.records("bob")) == 1


def test_a_request_that_was_answered_inside_another_leaves_no_headers_there() -> None:
    """An answer that nobody is signed in to is not marked as private."""

    app = build()

    @app.get("/look")
    def look():
        browser = app.test_client()
        browser.post("/login/bob", headers=UA)
        assert browser.get("/me", headers=UA).headers["Cache-Control"] == "private, no-store"
        return "public"

    answer = app.test_client().get("/look", headers=UA)

    assert answer.get_data(as_text=True) == "public"
    assert "Cache-Control" not in answer.headers


def test_evidence_can_still_be_read_after_the_request() -> None:
    """As a test does that holds the application's context open."""

    app = build()
    browser = app.test_client()
    browser.post("/login/alice", headers=UA)

    with app.app_context():
        app.test_client().get("/me", headers=UA)
        assert g.session_assurance.reason == "unauthenticated"
        browser.get("/me", headers=UA)
        assert g.session_assurance.subject_identifier == "alice"
