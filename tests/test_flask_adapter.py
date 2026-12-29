"""Tests for the Flask adapter."""

from __future__ import annotations

import logging
import time

import pytest

pytest.importorskip("flask")

from flask import Flask, g, jsonify, make_response, request, session  # noqa: E402

from session_armor import (  # noqa: E402
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
)
from session_armor.adapters.flask import FlaskSessionArmor  # noqa: E402

KEY = "k" * 32
UA = {"User-Agent": "TestAgent/1.0"}


def identity() -> SessionIdentity | None:
    user = session.get("user")
    return None if user is None else SessionIdentity(user, (user, f"{user}@example.com"))


def build(*, guard: SessionGuard | None = None, establish: bool = True, **options) -> Flask:
    app = Flask(__name__)
    app.secret_key = "s" * 32
    armor = FlaskSessionArmor(
        guard or SessionGuard(SessionArmorConfig(state_key=KEY)),
        **{"identity_resolver": identity, "exempt_paths": ("/health",), **options},
    )
    seen: list[str] = []
    app.config["SEEN"] = seen

    @app.before_request
    def earlier_hook() -> None:
        # Registered before init_app, and still runs after the session check.
        seen.append(g.session_assurance.reason)

    armor.init_app(app)

    @app.post("/login/<user>")
    def login(user: str):
        session["user"] = user
        if establish:
            armor.establish(SessionIdentity(user, (user, f"{user}@example.com")))
        return jsonify(user=user)

    @app.get("/me")
    def me():
        return jsonify(status=g.session_assurance.status.value, reason=g.session_assurance.reason)

    @app.get("/health")
    def health():
        return jsonify(reason=g.session_assurance.reason)

    @app.get("/cached")
    def cached():
        response = make_response("x")
        response.headers["Cache-Control"] = "max-age=60"
        return response

    @app.post("/transfer")
    @armor.require_trusted_session(max_age=300)
    def transfer():
        return jsonify(subject=g.session_assurance.subject_identifier)

    @app.get("/device")
    @armor.require_trusted_session(binding_factors=("device",))
    async def device():
        return jsonify(ok=True)

    return app


def test_an_anonymous_request_passes_with_unverified_evidence() -> None:
    response = build().test_client().get("/me", headers=UA)

    assert response.get_json() == {"status": "unverified", "reason": "unauthenticated"}
    assert "Cache-Control" not in response.headers


def test_a_signed_in_session_is_trusted_and_not_cached() -> None:
    http = build().test_client()
    http.post("/login/alice", headers=UA)

    response = http.get("/me", headers=UA)

    assert response.get_json() == {"status": "trusted", "reason": "validated"}
    assert response.headers["Cache-Control"] == "private, no-store"
    assert http.get("/cached", headers=UA).headers["Cache-Control"] == "max-age=60"


def test_no_store_can_be_turned_off() -> None:
    http = build(no_store=False).test_client()
    http.post("/login/alice", headers=UA)

    assert "Cache-Control" not in http.get("/me", headers=UA).headers


def test_the_session_check_runs_before_hooks_registered_earlier() -> None:
    app = build()
    http = app.test_client()
    http.post("/login/alice", headers=UA)
    http.get("/me", headers=UA)

    assert app.config["SEEN"] == ["unauthenticated", "validated"]


def test_a_session_presented_by_another_client_is_terminated_before_the_view_runs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = build()
    http = app.test_client()
    http.post("/login/alice", headers=UA)
    app.config["SEEN"].clear()

    with caplog.at_level(logging.INFO, logger="security.audit"):
        stolen = http.get("/me", headers={"User-Agent": "Thief/1.0"})

    assert stolen.status_code == 401
    assert stolen.get_json() == {"detail": "Session terminated."}
    assert "fingerprint" not in stolen.get_data(as_text=True)
    assert "fingerprint_mismatch" in caplog.text
    # No later hook and no view ran, and the cookie was cleared.
    assert app.config["SEEN"] == []
    assert http.get("/me", headers=UA).get_json()["reason"] == "unauthenticated"


def test_a_violation_redirects_to_the_login_page_when_one_is_configured() -> None:
    http = build(login_url="/login").test_client()
    http.post("/login/alice", headers=UA)

    response = http.get("/me", headers={"User-Agent": "Thief/1.0"})

    assert response.status_code == 303
    assert response.headers["Location"] == "/login"


def test_a_violation_hook_can_replace_the_response_and_a_bad_hook_cannot_admit() -> None:
    def teapot(reason: str):
        return make_response(reason, 418)

    def wrong(reason: str):
        return "ok"

    def broken(reason: str):
        raise RuntimeError("hook failed")

    for hook, status in ((teapot, 418), (lambda reason: None, 401), (wrong, 401), (broken, 401)):
        http = build(on_violation=hook).test_client()
        http.post("/login/alice", headers=UA)
        assert http.get("/me", headers={"User-Agent": "Thief/1.0"}).status_code == status


def test_an_exempt_path_is_not_evaluated() -> None:
    http = build().test_client()
    http.post("/login/alice", headers=UA)

    assert http.get("/health", headers={"User-Agent": "Other/1.0"}).get_json() == {
        "reason": "exempt_path"
    }
    assert http.get("/me", headers=UA).get_json()["status"] == "trusted"


def test_without_establish_the_first_request_binds_and_require_establish_refuses() -> None:
    lazy = build(establish=False).test_client()
    lazy.post("/login/alice", headers=UA)
    assert lazy.get("/me", headers=UA).get_json()["status"] == "trusted"

    strict = build(
        establish=False,
        guard=SessionGuard(SessionArmorConfig(state_key=KEY, require_establish=True)),
    ).test_client()
    strict.post("/login/alice", headers=UA)
    assert strict.get("/me", headers=UA).status_code == 401


def test_sudo_mode_admits_a_recent_login_and_refuses_an_old_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    http = build().test_client()
    assert http.post("/transfer", headers=UA).status_code == 401

    http.post("/login/alice", headers=UA)
    assert http.post("/transfer", headers=UA).get_json() == {"subject": "alice"}

    real = time.time
    monkeypatch.setattr("session_armor.adapters.flask.time.time", lambda: real() + 600)
    assert http.post("/transfer", headers=UA).status_code == 403


def test_a_required_binding_factor_comes_from_the_client_factors_hook() -> None:
    plain = build().test_client()
    plain.post("/login/alice", headers=UA)
    assert plain.get("/device", headers=UA).status_code == 403

    bound = build(client_factors=lambda: {"device": "d-1"}).test_client()
    bound.post("/login/alice", headers=UA)
    assert bound.get("/device", headers=UA).get_json() == {"ok": True}


def test_revocation_signs_a_user_out_on_the_next_request() -> None:
    cutoff: dict[str, float | None] = {"at": None}
    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY), sessions_valid_after=lambda who: cutoff["at"]
    )
    http = build(guard=engine).test_client()
    http.post("/login/alice", headers=UA)
    assert http.get("/me", headers=UA).get_json()["status"] == "trusted"

    cutoff["at"] = time.time() + 60

    assert http.get("/me", headers=UA).status_code == 401


def test_forwarded_addresses_are_ignored_unless_a_proxy_is_trusted() -> None:
    http = build().test_client()
    http.post("/login/alice", headers=UA)

    spoofed = http.get("/me", headers={**UA, "X-Forwarded-For": "203.0.113.7"})

    assert spoofed.get_json()["status"] == "trusted"


def test_a_resolver_that_returns_the_wrong_type_is_a_configuration_error() -> None:
    app = build(identity_resolver=lambda: "alice")
    app.testing = True

    with pytest.raises(SessionConfigurationError, match="SessionIdentity"):
        app.test_client().get("/me", headers=UA)


def test_the_extension_installs_once_and_decorates_only_views() -> None:
    app = build()
    armor = app.extensions["session_armor"]

    with pytest.raises(SessionConfigurationError, match="already installed"):
        armor.init_app(app)
    with pytest.raises(TypeError):
        armor.require_trusted_session()(None)


async def _never_awaited(*arguments: object) -> None:
    """A hook the adapter, which awaits nothing, would silently never run."""


@pytest.mark.parametrize(
    "options",
    [
        {"guard": object()},
        {"identity_resolver": None},
        {"identity_resolver": _never_awaited},
        {"on_binding_change": _never_awaited},
        {"on_violation": "no"},
        {"client_factors": 1},
        {"on_binding_change": "log"},
        {"exempt_paths": "/health"},
        {"exempt_paths": ("health",)},
        {"login_url": ""},
        {"no_store": 1},
    ],
)
def test_invalid_options_are_refused_at_start_up(options: dict[str, object]) -> None:
    arguments: dict[str, object] = {
        "guard": SessionGuard(SessionArmorConfig(state_key=KEY)),
        "identity_resolver": identity,
        **options,
    }
    guard = arguments.pop("guard")

    with pytest.raises(SessionConfigurationError):
        FlaskSessionArmor(guard, **arguments)  # type: ignore[arg-type]


def test_sign_out_removes_the_record() -> None:
    from session_armor import InMemorySessionRegistry

    registry = InMemorySessionRegistry()
    engine = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True), registry=registry
    )
    app = build(guard=engine)
    armor = FlaskSessionArmor(engine, identity_resolver=identity)

    @app.post("/logout")
    def logout():
        removed = armor.sign_out(SessionIdentity("alice", ("alice", "alice@example.com")))
        session.clear()
        return jsonify(ok=removed)

    client = app.test_client()
    client.post("/login/alice", headers=UA)
    assert len(registry.records("alice")) == 1
    assert client.post("/logout", headers=UA).get_json() == {"ok": True}
    assert registry.records("alice") == ()


def step_up_app() -> Flask:
    app = Flask(__name__)
    app.secret_key = "s" * 32
    armor = FlaskSessionArmor(
        SessionGuard(SessionArmorConfig(state_key=KEY)), identity_resolver=identity
    )
    armor.init_app(app)

    @app.post("/login/<user>")
    def login(user: str):
        session["user"] = user
        armor.establish(
            SessionIdentity(user, (user, f"{user}@example.com")), authentication_methods=["pwd"]
        )
        return jsonify(user=user)

    @app.post("/verify-code")
    def verify_code():
        armor.record_authentication(identity(), ["otp"])
        return jsonify(ok=True)

    @app.post("/verify-as/<other>")
    def verify_as(other: str):
        try:
            armor.record_authentication(SessionIdentity(other), ["otp"])
        except PermissionError as error:
            return jsonify(error=str(error)), 409
        return jsonify(ok=True)

    @app.get("/methods")
    def methods():
        return jsonify(list(g.session_assurance.authentication_methods))

    @app.post("/payout")
    @armor.require_trusted_session(authentication_methods=["otp"], max_authentication_age=300)
    def payout():
        return jsonify(subject=g.session_assurance.subject_identifier)

    return app


def test_step_up_by_authentication_method(monkeypatch: pytest.MonkeyPatch) -> None:
    http = step_up_app().test_client()
    http.post("/login/alice", headers=UA)
    assert http.get("/methods", headers=UA).get_json() == ["pwd"]

    refused = http.post("/payout", headers=UA)
    assert refused.status_code == 403
    assert "authentication_method_required" in refused.get_data(as_text=True)

    assert http.post("/verify-code", headers=UA).get_json() == {"ok": True}
    assert http.get("/methods", headers=UA).get_json() == ["otp", "pwd"]
    assert http.post("/payout", headers=UA).get_json() == {"subject": "alice"}

    real = time.time
    monkeypatch.setattr("session_armor.adapters.flask.time.time", lambda: real() + 600)
    stale = http.post("/payout", headers=UA)
    assert stale.status_code == 403
    assert "recent_authentication_required" in stale.get_data(as_text=True)


def test_an_authentication_is_recorded_only_for_the_verified_session() -> None:
    app = step_up_app()
    anonymous = app.test_client().post("/verify-as/alice", headers=UA)
    assert anonymous.status_code == 409

    http = app.test_client()
    http.post("/login/alice", headers=UA)
    assert http.post("/verify-as/bob", headers=UA).status_code == 409
    assert http.get("/methods", headers=UA).get_json() == ["pwd"]


def test_an_observed_binding_change_is_served_and_reported_to_the_hook(
    caplog: pytest.LogCaptureFixture,
) -> None:
    seen: list[tuple[str, ...]] = []

    def failing(factors: tuple[str, ...]) -> None:
        seen.append(factors)
        raise RuntimeError("a failing hook never stops the request")

    observing = SessionArmorConfig(state_key=KEY, binding_enforcement="observe")
    for hook in (seen.append, failing, None):
        http = build(guard=SessionGuard(observing), on_binding_change=hook).test_client()
        http.post("/login/alice", headers=UA)

        with caplog.at_level(logging.INFO, logger="security.audit"):
            moved = http.get("/me", headers={"User-Agent": "Other/2.0"})
            again = http.get("/me", headers={"User-Agent": "Other/2.0"})

        assert moved.get_json() == again.get_json()
        assert moved.get_json()["status"] == "trusted"
    assert seen == [("user_agent",), ("user_agent",)]
    assert caplog.text.count("session.binding_changed") == 3
    assert "session.terminated" not in caplog.text


def test_a_stable_user_agent_binding_keeps_the_session_across_a_browser_update() -> None:
    stable = SessionGuard(SessionArmorConfig(state_key=KEY, user_agent_binding="stable"))
    http = build(guard=stable).test_client()
    http.post("/login/alice", headers={"User-Agent": "Mozilla/5.0 Chrome/124.0.0.0"})

    updated = http.get("/me", headers={"User-Agent": "Mozilla/5.0 Chrome/125.0.0.0"})
    other = http.get("/me", headers={"User-Agent": "Mozilla/5.0 Firefox/125.0"})

    assert updated.get_json()["status"] == "trusted"
    assert other.status_code == 401


# --- impersonation ----------------------------------------------------------------------------


def impersonation_app() -> Flask:
    app = Flask(__name__)
    app.secret_key = "s" * 32
    armor = FlaskSessionArmor(
        SessionGuard(SessionArmorConfig(state_key=KEY, require_establish=True)),
        identity_resolver=lambda: (
            None if session.get("user") is None else SessionIdentity(session["user"])
        ),
    )
    armor.init_app(app)

    @app.post("/login/<user>")
    def login(user: str):
        session["user"] = user
        armor.establish(SessionIdentity(user), authentication_methods=["pwd"])
        return jsonify(user=user)

    @app.post("/login-as/<user>")
    def login_as(user: str):
        armor.impersonate(SessionIdentity(session["user"]), SessionIdentity(user), reason="t-1")
        session["user"] = user
        return jsonify(user=user)

    @app.post("/back")
    def back():
        actor = g.session_assurance.impersonator
        verdict = armor.end_impersonation(SessionIdentity(session["user"]), SessionIdentity(actor))
        session["user"] = actor
        return jsonify(ok=verdict.ok)

    @app.get("/me")
    def me():
        evidence = g.session_assurance
        return jsonify(
            user=evidence.subject_identifier,
            impersonator=evidence.impersonator,
            methods=list(evidence.authentication_methods),
        )

    @app.post("/transfer")
    @armor.require_trusted_session(max_age=300)
    def transfer():
        return jsonify(done=True)

    @app.post("/profile")
    @armor.require_trusted_session()
    def profile():
        return jsonify(done=True)

    return app


def test_impersonation_names_the_actor_and_returns_to_them() -> None:
    client = impersonation_app().test_client()
    client.post("/login/staff", headers=UA)
    assert client.post("/transfer", headers=UA).status_code == 200

    assert client.post("/login-as/alice", headers=UA).status_code == 200

    assert client.get("/me", headers=UA).get_json() == {
        "user": "alice",
        "impersonator": "staff",
        "methods": [],
    }
    # Sudo mode stays closed to the impersonator; an ordinary view does not.
    refused = client.post("/transfer", headers=UA)
    assert refused.status_code == 403 and b"impersonation_not_allowed" in refused.data
    assert client.post("/profile", headers=UA).status_code == 200

    assert client.post("/back", headers=UA).get_json() == {"ok": True}
    assert client.get("/me", headers=UA).get_json() == {
        "user": "staff",
        "impersonator": None,
        "methods": ["pwd"],
    }


# --- sign-outs an identity provider orders ----------------------------------------------------

ISSUER = "https://idp.example.com"


def provider_app(**options):
    from session_armor import InMemorySessionRegistry
    from session_armor.adapters.flask import signal_view
    from session_armor.identity_provider import BackChannelLogout, ProviderSession

    from .provider_tokens import Provider

    guard = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True),
        registry=InMemorySessionRegistry(),
    )
    provider = Provider()
    app = Flask(__name__)
    app.secret_key = "s" * 32
    armor = FlaskSessionArmor(guard, identity_resolver=identity)
    armor.init_app(app)
    receiver = BackChannelLogout(
        guard, issuer=ISSUER, audience="app", verify=provider.verify, **options
    )
    app.config.update(PROVIDER=provider, RECEIVER=receiver)

    @app.post("/login/<user>/<sid>")
    def login(user: str, sid: str):
        session["user"] = user
        armor.establish(
            SessionIdentity(user, (user, f"{user}@example.com")),
            provider=ProviderSession(ISSUER, user, time.time() - 1, sid),
        )
        return "", 204

    @app.get("/me")
    def me():
        return jsonify(status=g.session_assurance.status.value, user=session.get("user"))

    app.add_url_rule("/logout", view_func=signal_view(receiver))
    app.add_url_rule(
        "/<tenant>/logout",
        endpoint="tenant_logout",
        view_func=signal_view(lambda tenant: receiver if tenant == "acme" else None),
    )
    return app


def logout_body(app: Flask, **claims) -> bytes:
    from .provider_tokens import form

    now = time.time()
    events = {"http://schemas.openid.net/event/backchannel-logout": {}}
    return form(
        app.config["PROVIDER"].token(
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


FORM = "application/x-www-form-urlencoded"


@pytest.mark.parametrize("url", ["/logout", "/acme/logout"])
def test_a_logout_at_the_provider_signs_the_user_out_here(url: str) -> None:
    app = provider_app()
    laptop, phone = app.test_client(), app.test_client()
    laptop.post("/login/alice/laptop", headers=UA)
    phone.post("/login/alice/phone", headers=UA)
    assert laptop.get("/me", headers=UA).get_json() == {"status": "trusted", "user": "alice"}

    response = app.test_client().post(
        url, data=logout_body(app, sub="alice", sid="laptop"), content_type=FORM
    )

    assert (response.status_code, response.data) == (200, b"")
    assert response.headers["Cache-Control"] == "no-store"
    assert laptop.get("/me", headers=UA).status_code == 401
    assert phone.get("/me", headers=UA).get_json()["status"] == "trusted"


def test_the_signal_view_answers_what_it_cannot_use() -> None:
    app = provider_app()
    http = app.test_client()

    assert http.get("/logout").status_code == 405
    assert http.post("/other/logout", data=logout_body(app, sid="x")).status_code == 404
    refused = http.post("/logout", data=b"logout_token=x", content_type=FORM)
    assert refused.status_code == 400 and refused.is_json
    assert refused.get_json()["error"] == "invalid_request"


@pytest.mark.parametrize("length_is_known", [True, False])
def test_the_signal_view_reads_no_more_than_a_signal_can_have(length_is_known: bool) -> None:
    import io

    from session_armor.identity_provider import MAX_SIGNAL_BYTES

    stream = io.BytesIO(b"logout_token=" + b"e" * 1_000_000)
    # The second as a server passes on a chunked request.
    options: dict = {"content_length": 1_000_013}
    if not length_is_known:
        options = {
            "headers": {"Transfer-Encoding": "chunked"},
            "environ_overrides": {"wsgi.input_terminated": True},
        }

    response = (
        provider_app()
        .test_client()
        .post("/logout", input_stream=stream, content_type=FORM, **options)
    )

    assert response.status_code == 400 and b"too large" in response.data
    assert MAX_SIGNAL_BYTES < stream.tell() < 2 * MAX_SIGNAL_BYTES + 10_000


def test_a_chunked_signal_is_read() -> None:
    import io

    app = provider_app()
    http = app.test_client()
    http.post("/login/alice/laptop", headers=UA)

    response = app.test_client().post(
        "/logout",
        input_stream=io.BytesIO(logout_body(app, sid="laptop")),
        content_type=FORM,
        headers={"Transfer-Encoding": "chunked"},
        environ_overrides={"wsgi.input_terminated": True},
    )

    assert response.status_code == 200
    assert http.get("/me", headers=UA).status_code == 401


def test_a_signal_survives_whatever_reads_the_form_first() -> None:
    app = provider_app()

    @app.before_request
    def log_what_was_posted() -> None:
        str(request.form)

    http = app.test_client()
    http.post("/login/alice/laptop", headers=UA)

    response = app.test_client().post(
        "/logout", data=logout_body(app, sid="laptop"), content_type=FORM
    )

    assert response.status_code == 200
    assert http.get("/me", headers=UA).status_code == 401
    twice = logout_body(app, sid="laptop") + b"&logout_token=x"
    assert app.test_client().post("/logout", data=twice, content_type=FORM).status_code == 400


def test_a_signal_view_is_named_after_its_receiver_and_needs_one() -> None:
    from session_armor.adapters.flask import signal_view
    from session_armor.identity_provider import BackChannelLogout

    app = provider_app()

    assert "back_channel_logout" in app.view_functions
    with pytest.raises(SessionConfigurationError, match="receiver"):
        signal_view(BackChannelLogout)
