"""Tests for the Django test-client helper."""

from __future__ import annotations

import pytest
from django.contrib.auth.models import User
from django.http import JsonResponse
from django.test import Client, override_settings
from django.urls import path

from session_armor.adapters.django import SessionSecurityMiddleware
from session_armor.adapters.django.testing import force_login


def whoami(request):
    return JsonResponse(
        {"user": request.user.get_username(), "session": request.session_assurance.status.value}
    )


urlpatterns = [path("whoami/", whoami)]

STACK = override_settings(
    ROOT_URLCONF=__name__,
    MIDDLEWARE=[
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
        "session_armor.adapters.django.SessionSecurityMiddleware",
    ],
    SESSION_ARMOR_REQUIRE_ESTABLISH=True,
)


class DeviceBound(SessionSecurityMiddleware):
    def get_fingerprint_factors(self, request):
        return {**super().get_fingerprint_factors(request), "device": "test-device"}


@pytest.fixture
def user(db) -> User:
    return User.objects.create_user("alice", password="correct horse battery")


@STACK
def test_djangos_own_force_login_leaves_the_session_unbound(user: User) -> None:
    client = Client()
    client.force_login(user)

    assert client.get("/whoami/").status_code == 302


@STACK
def test_the_helper_signs_in_with_a_session_the_middleware_trusts(user: User) -> None:
    client = Client()

    force_login(client, user)

    assert client.get("/whoami/").json() == {"user": "alice", "session": "trusted"}
    assert client.get("/whoami/").json()["session"] == "trusted"


@STACK
def test_the_helper_binds_to_the_user_agent_it_is_given(user: User) -> None:
    client = Client(headers={"user-agent": "TestBrowser/1.0"})
    force_login(client, user, user_agent="TestBrowser/1.0")
    assert client.get("/whoami/").json()["session"] == "trusted"

    other = Client(headers={"user-agent": "TestBrowser/1.0"})
    force_login(other, user)  # bound to "no User-Agent"
    assert other.get("/whoami/").status_code == 302


@STACK
def test_the_helper_keeps_an_existing_test_session_and_accepts_a_backend(user: User) -> None:
    client = Client()
    session = client.session
    session["cart"] = ["a"]
    session.save()

    force_login(client, user, backend="django.contrib.auth.backends.ModelBackend")

    assert client.get("/whoami/").json()["session"] == "trusted"
    assert client.session["cart"] == ["a"]


@STACK
@override_settings(
    MIDDLEWARE=[
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
        f"{__name__}.DeviceBound",
    ]
)
def test_the_helper_binds_with_a_middleware_subclass(user: User) -> None:
    client = Client()
    force_login(client, user, middleware=DeviceBound)
    assert client.get("/whoami/").json()["session"] == "trusted"

    plain = Client()
    force_login(plain, user)  # bound without the "device" factor
    assert plain.get("/whoami/").status_code == 302
