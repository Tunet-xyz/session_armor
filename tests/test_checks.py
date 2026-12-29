"""Django system checks: broken or bypassed setups are reported before a request."""

from __future__ import annotations

import sys
from importlib import import_module
from types import ModuleType

import pytest
from django.apps import apps
from django.conf import settings
from django.contrib.sessions.backends.base import SessionBase
from django.core import checks as django_checks
from django.test import override_settings

from session_armor.adapters.django import (
    GateMiddleware,
    SessionSecurityMiddleware,
)
from session_armor.adapters.django import checks as armor_checks
from session_armor.adapters.django.apps import SessionArmorConfig
from session_armor.decisions import GateDecision

SESSIONS = "django.contrib.sessions.middleware.SessionMiddleware"
AUTH = "django.contrib.auth.middleware.AuthenticationMiddleware"
ARMOR = "session_armor.adapters.django.SessionSecurityMiddleware"
GOOD = [SESSIONS, AUTH, ARMOR]
LONG_KEY = "k" * 32
ENGINES = "session_armor.adapters.django.backends"

HARDENED = {
    "MIDDLEWARE": GOOD,
    "SECRET_KEY": LONG_KEY,
    "SESSION_ARMOR_AUDIT_PEPPER": "p" * 32,
    "SESSION_ENGINE": f"{ENGINES}.db",
    "SESSION_COOKIE_SECURE": True,
    "SESSION_COOKIE_HTTPONLY": True,
    "SESSION_COOKIE_SAMESITE": "Lax",
    "SESSION_ARMOR_REQUIRE_ESTABLISH": True,
}


class RevocableMiddleware(SessionSecurityMiddleware):
    def get_sessions_valid_after(self, user):
        return None


class CoarseMiddleware(SessionSecurityMiddleware):
    last_active_resolution = 1_800


class NegativeMiddleware(SessionSecurityMiddleware):
    last_active_resolution = -1


class OpenGate(GateMiddleware):
    def check(self, request):
        return GateDecision.allow()


class TrustedGate(OpenGate):
    requires_trusted_session = True


class AnonymousGate(OpenGate):
    requires_auth = False


def function_middleware(get_response):
    return get_response


def ids(messages) -> list[str]:
    return sorted(message.id for message in messages)


def configuration(**settings) -> list[str]:
    with override_settings(**{"MIDDLEWARE": GOOD, **settings}):
        return ids(armor_checks.check_configuration())


def deployment(**settings) -> list[str]:
    with override_settings(**{**HARDENED, **settings}):
        return ids(armor_checks.check_deployment())


def test_a_correct_setup_reports_nothing() -> None:
    assert configuration() == []
    assert deployment() == []


def test_a_subclass_and_unrelated_middleware_are_recognised() -> None:
    middleware = [
        SESSIONS,
        AUTH,
        "tests.test_checks.function_middleware",
        "tests.test_checks.RevocableMiddleware",
        "missing.module.Middleware",
        None,
    ]

    assert configuration(MIDDLEWARE=middleware) == []


@pytest.mark.parametrize("middleware", [[], [SESSIONS, AUTH], None])
def test_missing_middleware_is_reported(middleware) -> None:
    assert configuration(MIDDLEWARE=middleware) == ["session_armor.W001"]
    assert deployment(MIDDLEWARE=middleware) == []


@pytest.mark.parametrize(
    "settings",
    [
        {"SESSION_ARMOR_ABSOLUTE_TIMEOUT": 0},
        {"SESSION_ARMOR_ABSOLUTE_TIMEOUT": "8h"},
        {"SESSION_ARMOR_IDLE_TIMEOUT": True},
        {"SESSION_ARMOR_CLOCK_SKEW": -1},
        {"SESSION_ARMOR_LAST_ACTIVE_RESOLUTION": 1.5},
        {"SESSION_ARMOR_STATE_KEY": "short"},
        {"SESSION_ARMOR_STATE_KEY": 12345678901234567890},
        {"SESSION_ARMOR_STATE_KEY_FALLBACKS": "one-key-not-a-list"},
        {"SESSION_ARMOR_STATE_KEY_FALLBACKS": ["short"]},
        {"SESSION_ARMOR_AUDIT_PEPPER": "short"},
        {"SESSION_ARMOR_TRUSTED_PROXY_DEPTH": 17},
        {"SESSION_ARMOR_TRUSTED_PROXY_DEPTH": "1"},
        {"SESSION_ARMOR_TRUSTED_PROXY_CIDRS": "10.0.0.0/8"},
        {"SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ["not-a-network"]},
        {"SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ["0.0.0.0/0"]},
        {"SESSION_ARMOR_TRUSTED_PROXY_DEPTH": 1},
        {"SESSION_ARMOR_CLIENT_IP_HEADER": "X-Forwarded-For"},
        {"SESSION_ARMOR_CLIENT_IP_HEADER": "not a header"},
        {"SESSION_ARMOR_CLIENT_IP_HEADER": "Host"},
        {"SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ["0.0.0.0/1", "128.0.0.0/1"]},
        {"SESSION_ARMOR_CLIENT_IP_HEADER": "CF-Connecting-IP"},  # no trusted networks
        {
            "SESSION_ARMOR_CLIENT_IP_HEADER": "CF-Connecting-IP",
            "SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ["198.51.100.0/24"],
            "SESSION_ARMOR_TRUSTED_PROXY_DEPTH": 1,
        },
        {"SESSION_ARMOR_BIND_IP": "yes"},
        {"SESSION_ARMOR_BIND_USER_AGENT": 1},
        {"SESSION_ARMOR_USER_AGENT_BINDING": "family"},
        {"SESSION_ARMOR_USER_AGENT_BINDING": True},
        {"SESSION_ARMOR_BINDING_ENFORCEMENT": "off"},
        {"SESSION_ARMOR_BINDING_ENFORCEMENT": None},
        {"SESSION_ARMOR_DETECT_CLAIM_DRIFT": None},
        {"SESSION_ARMOR_REQUIRE_BINDING": "true"},
        {"SESSION_ARMOR_REQUIRE_ESTABLISH": 0},
        {"SESSION_ARMOR_NO_STORE": "on"},
        {"SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS": "yes"},
        {"SESSION_ARMOR_RECHECK_INTERVAL": 0},
        {"SESSION_ARMOR_RECHECK_INTERVAL": 86_401},
        {"SESSION_ARMOR_RECHECK_INTERVAL": True},
        {"SESSION_ARMOR_RECHECK_INTERVAL": 2.5},
        {"SESSION_ARMOR_LIVE_MEDIA_TYPES": "text/event-stream"},
        {"SESSION_ARMOR_LIVE_MEDIA_TYPES": None},
        {"SESSION_ARMOR_LIVE_MEDIA_TYPES": ["text/event-stream; charset=utf-8"]},
        {"SESSION_ARMOR_PASSIVE_PATHS": "/unread/"},
        {"SESSION_ARMOR_PASSIVE_PATHS": None},
        {"SESSION_ARMOR_PASSIVE_PATHS": ["unread/"]},
        {"SESSION_ARMOR_PASSIVE_PATHS": ["/unread/?all=1"]},
        {"SESSION_ARMOR_STATUS_PATH": "session/"},
        {"SESSION_ARMOR_STATUS_PATH": "/"},
        {"SESSION_ARMOR_STATUS_PATH": ["/session/"]},
        {"SESSION_ARMOR_LAST_ACTIVE_RESOLUTION": 1_800},
        {"SESSION_ARMOR_IDLE_TIMEOUT": 60, "SESSION_ARMOR_LAST_ACTIVE_RESOLUTION": 61},
    ],
)
def test_each_invalid_setting_is_an_error(settings) -> None:
    assert configuration(**settings) == ["session_armor.E001"]


@pytest.mark.parametrize(
    "settings",
    [
        {"SESSION_ARMOR_BINDING_ENFORCEMENT": "off"},
        {"SESSION_ARMOR_USER_AGENT_BINDING": "family"},
        {"SESSION_ARMOR_BIND_IPV6_PREFIX": 8},
    ],
)
def test_the_deployment_check_leaves_an_invalid_setting_to_the_configuration_check(
    settings,
) -> None:
    assert configuration(**settings) == ["session_armor.E001"]
    assert "session_armor.W019" not in deployment(**settings)


def test_every_invalid_setting_is_reported_at_once() -> None:
    messages = configuration(
        SESSION_ARMOR_ABSOLUTE_TIMEOUT=0,
        SESSION_ARMOR_BIND_IP="yes",
        SESSION_ARMOR_STATE_KEY="short",
    )

    assert messages == ["session_armor.E001"] * 3


def test_the_error_carries_the_message_the_middleware_would_raise() -> None:
    with override_settings(MIDDLEWARE=GOOD, SESSION_ARMOR_IDLE_TIMEOUT=0):
        (message,) = armor_checks.check_configuration()

    assert message.level == django_checks.ERROR
    assert message.msg == (
        "SESSION_ARMOR_IDLE_TIMEOUT must be a positive integer no greater than one year."
    )
    assert "first signed-in request" in message.hint


def test_valid_proxy_and_resolution_settings_pass() -> None:
    assert (
        configuration(
            SESSION_ARMOR_TRUSTED_PROXY_DEPTH=2,
            SESSION_ARMOR_TRUSTED_PROXY_CIDRS=("10.0.0.0/8",),
            SESSION_ARMOR_LAST_ACTIVE_RESOLUTION=1_799,
            SESSION_ARMOR_CLOCK_SKEW=0,
        )
        == []
    )


def test_valid_settings_for_open_connections_pass() -> None:
    for interval in (None, 1, 20, 86_400):
        assert configuration(SESSION_ARMOR_RECHECK_INTERVAL=interval) == []
    assert configuration(SESSION_ARMOR_LIVE_MEDIA_TYPES=("text/csv",)) == []
    assert configuration(SESSION_ARMOR_LIVE_MEDIA_TYPES=[]) == []


def test_the_installed_subclass_resolution_is_checked() -> None:
    coarse = [SESSIONS, AUTH, "tests.test_checks.CoarseMiddleware"]
    negative = [SESSIONS, AUTH, "tests.test_checks.NegativeMiddleware"]

    assert configuration(MIDDLEWARE=coarse) == ["session_armor.E001"]
    assert configuration(MIDDLEWARE=coarse, SESSION_ARMOR_IDLE_TIMEOUT=1_801) == []
    assert configuration(MIDDLEWARE=negative) == ["session_armor.E001"]


def test_session_middleware_must_come_first() -> None:
    assert configuration(MIDDLEWARE=[ARMOR, SESSIONS]) == ["session_armor.E002"]
    assert configuration(MIDDLEWARE=[ARMOR]) == ["session_armor.E002"]
    assert configuration(MIDDLEWARE=[SESSIONS, ARMOR]) == []


def test_running_before_authentication_is_a_silent_bypass() -> None:
    with override_settings(MIDDLEWARE=[SESSIONS, ARMOR, AUTH]):
        (message,) = armor_checks.check_configuration()

    assert message.id == "session_armor.E003"
    assert message.level == django_checks.ERROR
    assert "protects no session" in message.msg


def test_a_gate_before_authentication_is_reported() -> None:
    gate = "tests.test_checks.OpenGate"

    assert configuration(MIDDLEWARE=[SESSIONS, gate, AUTH, ARMOR]) == ["session_armor.E004"]
    assert configuration(MIDDLEWARE=[SESSIONS, AUTH, ARMOR, gate]) == []
    assert configuration(MIDDLEWARE=[SESSIONS, AUTH, gate, ARMOR]) == []
    # A gate that does not need a signed-in user may run first.
    anonymous = "tests.test_checks.AnonymousGate"
    assert configuration(MIDDLEWARE=[SESSIONS, anonymous, AUTH, ARMOR]) == []


def test_a_trusted_session_gate_needs_the_session_middleware_before_it() -> None:
    gate = "tests.test_checks.TrustedGate"

    assert configuration(MIDDLEWARE=[SESSIONS, AUTH, gate, ARMOR]) == ["session_armor.E005"]
    assert configuration(MIDDLEWARE=[SESSIONS, AUTH, gate]) == [
        "session_armor.E005",
        "session_armor.W001",
    ]
    assert configuration(MIDDLEWARE=[SESSIONS, AUTH, ARMOR, gate]) == []


@pytest.mark.parametrize(
    "settings, expected",
    [
        ({"SESSION_COOKIE_SECURE": False}, "session_armor.W010"),
        ({"SESSION_COOKIE_SECURE": "yes"}, "session_armor.W010"),
        ({"SESSION_COOKIE_HTTPONLY": False}, "session_armor.W011"),
        ({"SESSION_COOKIE_SAMESITE": "None"}, "session_armor.W012"),
        ({"SESSION_COOKIE_SAMESITE": None}, "session_armor.W012"),
        ({"SESSION_COOKIE_SAMESITE": False}, "session_armor.W012"),
        ({"SECRET_KEY": "k" * 31}, "session_armor.W013"),
        ({"SESSION_ARMOR_STATE_KEY": b"k" * 16}, "session_armor.W013"),
        ({"SESSION_ARMOR_AUDIT_PEPPER": "p" * 31}, "session_armor.W013"),
        (
            {"SESSION_ENGINE": "django.contrib.sessions.backends.signed_cookies"},
            "session_armor.W014",
        ),
        ({"SESSION_ARMOR_REQUIRE_ESTABLISH": False}, "session_armor.W015"),
        ({"SECURE_PROXY_SSL_HEADER": ("HTTP_X_FORWARDED_PROTO", "https")}, "session_armor.W016"),
        ({"USE_X_FORWARDED_HOST": True}, "session_armor.W016"),
        ({"SESSION_ARMOR_REQUIRE_BINDING": False}, "session_armor.W017"),
        ({"SESSION_ARMOR_BINDING_ENFORCEMENT": "observe"}, "session_armor.W019"),
    ],
)
def test_each_deployment_weakness_is_a_warning(settings, expected) -> None:
    with override_settings(**{**HARDENED, **settings}):
        messages = armor_checks.check_deployment()

    assert ids(messages) == [expected]
    assert all(message.level == django_checks.WARNING for message in messages)
    assert all(message.hint for message in messages)


def test_strict_samesite_and_exact_key_length_pass() -> None:
    assert deployment(SESSION_COOKIE_SAMESITE="Strict", SECRET_KEY="k" * 32) == []


def test_a_short_shared_key_is_reported_for_each_use() -> None:
    with override_settings(
        **{**HARDENED, "SECRET_KEY": "k" * 20, "SESSION_ARMOR_AUDIT_PEPPER": ""}
    ):
        messages = armor_checks.check_deployment()

    assert ids(messages) == ["session_armor.W013", "session_armor.W013"]
    assert {message.msg.split(" ")[0] for message in messages} == {
        "SESSION_ARMOR_STATE_KEY",
        "SESSION_ARMOR_AUDIT_PEPPER",
    }


def test_signed_cookies_are_accepted_once_sessions_can_be_revoked() -> None:
    middleware = [SESSIONS, AUTH, "tests.test_checks.RevocableMiddleware"]

    assert (
        deployment(
            MIDDLEWARE=middleware,
            SESSION_ENGINE="django.contrib.sessions.backends.signed_cookies",
        )
        == []
    )


def test_a_configured_proxy_topology_or_no_ip_binding_clears_the_proxy_warning() -> None:
    proxied = {"SECURE_PROXY_SSL_HEADER": ("HTTP_X_FORWARDED_PROTO", "https")}

    assert (
        deployment(
            **proxied,
            SESSION_ARMOR_TRUSTED_PROXY_DEPTH=1,
            SESSION_ARMOR_TRUSTED_PROXY_CIDRS=("10.0.0.0/8",),
        )
        == []
    )
    assert deployment(**proxied, SESSION_ARMOR_BIND_IP=False) == []


def test_deployment_advice_stops_at_an_invalid_setting() -> None:
    assert deployment(SESSION_ARMOR_REQUIRE_ESTABLISH="no", SESSION_COOKIE_SECURE=False) == [
        "session_armor.W010"
    ]


def test_the_defaults_of_a_new_project_get_actionable_advice() -> None:
    with override_settings(MIDDLEWARE=GOOD, SECRET_KEY=LONG_KEY):
        messages = armor_checks.check_deployment()

    assert ids(messages) == [
        "session_armor.W010",
        "session_armor.W013",
        "session_armor.W015",
        "session_armor.W027",
    ]


# --- whether the server stores session keys ----------------------------------------------------


def engine_of_the_site(monkeypatch: pytest.MonkeyPatch, *bases: type) -> str:
    """An engine that the site itself has, made from these."""

    module = ModuleType("engine_of_the_site")
    module.SessionStore = type("SessionStore", bases, {})  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, module.__name__, module)
    return module.__name__


@pytest.mark.parametrize(
    ("engine", "ours"),
    [("db", "db"), ("cached_db", "cached_db"), ("cache", "cache"), ("file", "db")],
)
@pytest.mark.parametrize("extended", [False, True])
def test_an_engine_that_stores_session_keys_is_reported_with_ours(
    monkeypatch, engine: str, ours: str, extended: bool
) -> None:
    name = f"django.contrib.sessions.backends.{engine}"
    if extended:
        name = engine_of_the_site(monkeypatch, import_module(name).SessionStore)

    with override_settings(**{**HARDENED, "SESSION_ENGINE": name}):
        [message] = armor_checks.check_deployment()

    assert (message.id, message.level) == ("session_armor.W027", django_checks.WARNING)
    assert message.msg.startswith(f"SESSION_ENGINE is {name}, ")
    assert message.hint.startswith(f"Use {ENGINES}.{ours}, or extend it ")
    # What it advises is there, and the check is content with it.
    assert deployment(SESSION_ENGINE=f"{ENGINES}.{ours}") == []


def test_the_default_engine_is_djangos_and_stores_session_keys() -> None:
    with override_settings(**HARDENED):
        del settings.SESSION_ENGINE
        assert ids(armor_checks.check_deployment()) == ["session_armor.W027"]


def test_nothing_is_said_about_an_engine_that_is_none_of_these(monkeypatch) -> None:
    ours = import_module(f"{ENGINES}.cached_db").SessionStore

    assert deployment(SESSION_ENGINE=engine_of_the_site(monkeypatch, ours)) == []
    # Whether that one stores keys is not known.
    assert deployment(SESSION_ENGINE=engine_of_the_site(monkeypatch, SessionBase)) == []
    # Django itself says that there is no such engine, at the first request.
    for missing in ("no.such.engine", "session_armor", "", None):
        assert deployment(SESSION_ENGINE=missing) == []


@pytest.mark.parametrize(
    ("engine", "says", "advises"),
    [
        (f"{ENGINES}.db", "are accepted", "run manage.py hash_session_keys and remove"),
        (f"{ENGINES}.cached_db", "are accepted", "run manage.py hash_session_keys and remove"),
        (f"{ENGINES}.cache", "does nothing with", "Remove it."),
        ("django.contrib.sessions.backends.db", "does nothing with", "Remove it."),
        ("django.contrib.sessions.backends.signed_cookies", "does nothing with", "Remove it."),
    ],
)
def test_the_transition_to_our_engine_does_not_go_on_unnoticed(
    engine: str, says: str, advises: str
) -> None:
    changed = {"SESSION_ENGINE": engine, "SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS": True}

    with override_settings(**{**HARDENED, **changed}):
        messages = armor_checks.check_deployment()

    [message] = [found for found in messages if found.id == "session_armor.W028"]
    assert message.level == django_checks.WARNING
    assert says in message.msg and advises in message.hint
    changed["SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS"] = False
    assert "session_armor.W028" not in deployment(**changed)


@pytest.mark.parametrize(
    ("engine", "clears"),
    [(f"{ENGINES}.db", True), (f"{ENGINES}.cached_db", True), (f"{ENGINES}.cache", False)],
)
def test_a_list_of_sessions_that_has_their_keys_is_reported(
    monkeypatch, engine: str, clears: bool
) -> None:
    monkeypatch.setattr(
        armor_checks.apps, "is_installed", lambda name: name == "allauth.usersessions"
    )

    with override_settings(**{**HARDENED, "SESSION_ENGINE": engine}):
        [message] = armor_checks.check_deployment()

    assert (message.id, message.level) == ("session_armor.W029", django_checks.WARNING)
    assert ("clear_usersessions" in message.msg) == clears
    assert ("clear_usersessions" in message.hint) == clears
    # With an engine that stores the keys itself, that list is not what gives them away.
    found = deployment(SESSION_ENGINE="django.contrib.sessions.backends.db")
    assert found == ["session_armor.W027"]


class ByQueryMiddleware(SessionSecurityMiddleware):
    def is_passive(self, request) -> bool:
        return request.GET.get("query") == "unread-count"


def test_saving_the_session_with_every_answer_undoes_activity() -> None:
    polling = {"SESSION_ARMOR_PASSIVE_PATHS": ["/unread/"]}
    own = {"MIDDLEWARE": [SESSIONS, AUTH, "tests.test_checks.ByQueryMiddleware"]}
    every = {"SESSION_SAVE_EVERY_REQUEST": True}

    assert deployment(**polling, **every) == ["session_armor.W030"]
    assert deployment(**own, **every) == ["session_armor.W030"]
    assert deployment(**every) == deployment(**polling) == deployment(**own) == []


def test_the_checks_are_registered_with_django() -> None:
    with override_settings(MIDDLEWARE=[SESSIONS, ARMOR, AUTH]):
        ordinary = django_checks.run_checks(tags=[django_checks.Tags.security])
        deploy = django_checks.run_checks(
            tags=[django_checks.Tags.security], include_deployment_checks=True
        )

    assert "session_armor.E003" in ids(ordinary)
    assert not any(message.id.startswith("session_armor.W01") for message in ordinary)
    assert "session_armor.W010" in ids(deploy)


def test_the_optional_app_registers_the_checks_and_loads_cleanly() -> None:
    with override_settings(
        INSTALLED_APPS=[
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "django.contrib.sessions",
            "session_armor.adapters.django",
        ]
    ):
        config = apps.get_app_config("session_armor")

        assert isinstance(config, SessionArmorConfig)
        assert config.name == "session_armor.adapters.django"
        assert config.verbose_name == "SessionArmor"


def test_a_client_address_header_is_a_configured_proxy_topology() -> None:
    proxied = {"SECURE_PROXY_SSL_HEADER": ("HTTP_X_FORWARDED_PROTO", "https")}
    header = {
        "SESSION_ARMOR_CLIENT_IP_HEADER": "CF-Connecting-IP",
        "SESSION_ARMOR_TRUSTED_PROXY_CIDRS": ["198.51.100.0/24"],
    }

    assert configuration(**header) == []
    assert "session_armor.W016" in deployment(**proxied)
    assert "session_armor.W016" not in deployment(**proxied, **header)
