"""Clear-Site-Data when a session ends: at sign-out and at a termination."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from django.contrib.auth.models import AnonymousUser
from django.http import HttpResponse

from session_armor import SessionConfigurationError
from session_armor._primitives import CLEAR_SITE_DATA_DIRECTIVES, clear_site_data_value
from session_armor.adapters.django import SessionSecurityMiddleware
from session_armor.adapters.django.checks import check_configuration
from tests.test_session import initialize, make_request, ok_response

HEADER = "Clear-Site-Data"
BOTH = '"cache", "storage"'


def again(middleware: Any, request: Any) -> Any:
    """A later request of the session that initialize() started at 1000."""

    with patch("session_armor.adapters.django.session.time.time", return_value=1_001.0):
        return middleware(request)


# --- the header value ---------------------------------------------------------------------


def test_the_value_quotes_each_directive_in_the_order_given() -> None:
    assert clear_site_data_value(("cache", "storage")) == BOTH
    assert clear_site_data_value(["storage", "cache", "cookies"]) == '"storage", "cache", "cookies"'
    assert clear_site_data_value(("*",)) == '"*"'
    assert all(clear_site_data_value((name,)) == f'"{name}"' for name in CLEAR_SITE_DATA_DIRECTIVES)


@pytest.mark.parametrize("nothing", [(), [], None])
def test_nothing_named_means_no_header(nothing: object) -> None:
    assert clear_site_data_value(nothing) is None


@pytest.mark.parametrize(
    "value",
    [
        "cache",  # a string is not five directives
        '"cache", "storage"',  # nor a header value written by hand
        b"cache",
        {"cache"},  # no order
        ("Cache",),
        ("cache", "localStorage"),
        ('cache", "cookies',),
        ("cache\r\nSet-Cookie: x=1",),
        (1,),
        ("cache", "cache"),
        ("*", "cache"),
        True,
        5,
    ],
)
def test_anything_else_is_refused_and_names_the_setting(value: object) -> None:
    with pytest.raises(ValueError, match="^SESSION_ARMOR_CLEAR_SITE_DATA "):
        clear_site_data_value(value, "SESSION_ARMOR_CLEAR_SITE_DATA")


# --- Django -------------------------------------------------------------------------------


def test_django_sends_nothing_by_default(settings: Any) -> None:
    request = make_request()
    middleware = SessionSecurityMiddleware(ok_response)
    initialize(middleware, request)
    request.META["REMOTE_ADDR"] = "203.0.113.9"

    assert HEADER not in again(middleware, request).headers


def test_django_clears_when_a_session_is_terminated(settings: Any) -> None:
    settings.SESSION_ARMOR_CLEAR_SITE_DATA = ("cache", "storage")
    request = make_request()
    middleware = SessionSecurityMiddleware(ok_response)

    assert HEADER not in initialize(middleware, request).headers  # an ordinary request

    request.META["REMOTE_ADDR"] = "203.0.113.9"
    response = again(middleware, request)

    assert response.status_code == 302
    assert request.session_assurance.reason == "fingerprint_mismatch"
    assert response.headers[HEADER] == BOTH


def test_django_clears_on_a_violation_hooks_own_response(settings: Any) -> None:
    settings.SESSION_ARMOR_CLEAR_SITE_DATA = ("cache",)

    class Custom(SessionSecurityMiddleware):
        def on_violation(self, request, reason):
            return HttpResponse("signed out", status=401)

    class Chosen(SessionSecurityMiddleware):
        def on_violation(self, request, reason):
            response = HttpResponse("signed out", status=401)
            response.headers[HEADER] = '"cookies"'
            return response

    for middleware, expected in (
        (Custom(ok_response), '"cache"'),
        (Chosen(ok_response), '"cookies"'),
    ):
        request = make_request()
        initialize(middleware, request)
        request.META["REMOTE_ADDR"] = "203.0.113.9"
        response = again(middleware, request)

        assert response.status_code == 401
        assert response.headers[HEADER] == expected


def test_django_clears_when_the_view_signs_the_user_out(settings: Any) -> None:
    settings.SESSION_ARMOR_CLEAR_SITE_DATA = ("cache", "storage")

    def sign_out(request):
        request.session.flush()
        request.user = AnonymousUser()
        return HttpResponse("bye")

    request = make_request()
    initialize(SessionSecurityMiddleware(ok_response), request)
    response = again(SessionSecurityMiddleware(sign_out), request)

    assert response.status_code == 200
    assert response.headers[HEADER] == BOTH


def test_django_does_not_clear_for_a_visitor_who_was_never_signed_in(settings: Any) -> None:
    settings.SESSION_ARMOR_CLEAR_SITE_DATA = ("cache", "storage")
    request = make_request()
    request.user = AnonymousUser()

    assert HEADER not in SessionSecurityMiddleware(ok_response)(request).headers


@pytest.mark.parametrize("value", ["cache", ("cache", "everything"), 5])
def test_django_refuses_an_invalid_setting(settings: Any, value: object) -> None:
    settings.SESSION_ARMOR_CLEAR_SITE_DATA = value

    with pytest.raises(SessionConfigurationError, match="SESSION_ARMOR_CLEAR_SITE_DATA"):
        SessionSecurityMiddleware(ok_response)(make_request())
    errors = [message for message in check_configuration() if message.id == "session_armor.E001"]
    assert any("SESSION_ARMOR_CLEAR_SITE_DATA" in message.msg for message in errors)


# --- Flask --------------------------------------------------------------------------------


def test_flask_clears_at_sign_out_and_at_a_termination() -> None:
    pytest.importorskip("flask")
    from flask import jsonify, session

    from session_armor import SessionIdentity
    from tests.test_flask_adapter import UA, build

    for options, expected in (({}, None), ({"clear_site_data": ("cache", "storage")}, BOTH)):
        app = build(**options)
        armor = app.extensions["session_armor"]

        @app.post("/logout")
        def logout(armor: Any = armor):
            armor.sign_out(SessionIdentity("alice", ("alice", "alice@example.com")))
            session.clear()
            return jsonify(ok=True)

        client = app.test_client()
        assert HEADER not in client.post("/login/alice", headers=UA).headers
        assert HEADER not in client.get("/me", headers=UA).headers
        assert client.post("/logout", headers=UA).headers.get(HEADER) == expected
        assert HEADER not in client.get("/me", headers=UA).headers  # anonymous now

        client.post("/login/alice", headers=UA)
        terminated = client.get("/me", headers={"User-Agent": "Other/2.0"})
        assert terminated.status_code == 401
        assert terminated.headers.get(HEADER) == expected


def test_flask_refuses_an_invalid_option() -> None:
    pytest.importorskip("flask")
    from tests.test_flask_adapter import build

    with pytest.raises(SessionConfigurationError, match="clear_site_data"):
        build(clear_site_data="cache")


# --- Starlette and FastAPI ----------------------------------------------------------------


def test_starlette_clears_at_sign_out_and_at_a_termination() -> None:
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from starlette.responses import JSONResponse

    from session_armor import SessionIdentity
    from session_armor.adapters.starlette import sign_out_session
    from tests.test_starlette_adapter import build, client

    cases = (
        ({}, None),
        ({"clear_site_data": ("cache", "storage")}, BOTH),
        ({"clear_site_data": ("cache", "storage"), "no_store": False}, BOTH),
    )
    for options, expected in cases:
        app = build(**options)

        async def logout(request: Any) -> Any:
            sign_out_session(request, SessionIdentity("alice", ("alice", "alice@example.com")))
            request.session.clear()
            return JSONResponse({"ok": True})

        app.add_route("/logout", logout, methods=["POST"])

        browser = client(app)
        assert HEADER not in browser.post("/login/alice").headers
        assert HEADER not in browser.get("/me").headers
        assert browser.post("/logout").headers.get(HEADER) == expected
        assert HEADER not in browser.get("/me").headers

        browser.post("/login/alice")
        terminated = browser.get("/me", headers={"user-agent": "Other/2.0"})
        assert terminated.status_code == 401
        assert terminated.headers.get(HEADER) == expected


def test_starlette_refuses_an_invalid_option() -> None:
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from tests.test_starlette_adapter import build, client

    with pytest.raises(SessionConfigurationError, match="clear_site_data"):
        client(build(clear_site_data=("cache", "everything"))).get("/me")
