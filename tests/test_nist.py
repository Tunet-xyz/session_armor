"""NIST SP 800-63B-4: timeout limits by assurance level, and the opt-in deploy checks."""

from __future__ import annotations

import pytest
from django.test import override_settings

from session_armor.adapters.django import checks as armor_checks
from session_armor.nist import AAL_LIMITS, NistFinding, timeout_findings

HOUR, DAY = 3_600, 86_400

MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.SessionSecurityMiddleware",
]
HARDENED = {
    "MIDDLEWARE": MIDDLEWARE,
    "SECRET_KEY": "k" * 32,
    "SESSION_ARMOR_AUDIT_PEPPER": "p" * 32,
    "SESSION_ENGINE": "session_armor.adapters.django.backends.db",
    "SESSION_COOKIE_SECURE": True,
    "SESSION_COOKIE_HTTPONLY": True,
    "SESSION_COOKIE_SAMESITE": "Lax",
    "SESSION_ARMOR_REQUIRE_ESTABLISH": True,
}


def configuration(**settings) -> list[str]:
    with override_settings(**{"MIDDLEWARE": MIDDLEWARE, **settings}):
        return sorted(message.id for message in armor_checks.check_configuration())


def deployment(**settings) -> list[str]:
    with override_settings(**{**HARDENED, **settings}):
        return sorted(message.id for message in armor_checks.check_deployment())


# What a deployment that follows section 5.1.1 sets, on top of the hardened base.
COOKIE = {
    "SESSION_COOKIE_NAME": "__Host-sessionid",
    "SESSION_COOKIE_AGE": 28_800,
}


def test_the_limits_are_the_published_ones() -> None:
    assert {
        level: (limits.overall, limits.overall_required, limits.inactivity, limits.section)
        for level, limits in AAL_LIMITS.items()
    } == {
        1: (30 * DAY, False, None, "2.1.3"),
        2: (24 * HOUR, False, HOUR, "2.2.3"),
        3: (12 * HOUR, True, 15 * 60, "2.3.3"),
    }


@pytest.mark.parametrize(
    ("aal", "absolute", "idle"),
    [
        (1, 30 * DAY, 29 * DAY),  # no inactivity limit at AAL1
        (2, 24 * HOUR, HOUR),
        (3, 12 * HOUR, 15 * 60),
        (3, 1, 1),
    ],
)
def test_values_at_or_under_the_limits_have_no_finding(aal, absolute, idle) -> None:
    assert timeout_findings(aal, absolute_timeout=absolute, idle_timeout=idle) == ()


def test_each_limit_is_reported_with_its_section_and_strength() -> None:
    assert timeout_findings(1, absolute_timeout=30 * DAY + 1, idle_timeout=60) == (
        NistFinding(
            "2.1.3",
            "should",
            "The absolute timeout is 2592001 seconds; at AAL1 the overall timeout should "
            "be no more than 30 days.",
        ),
    )
    assert timeout_findings(2, absolute_timeout=2 * DAY, idle_timeout=2 * HOUR) == (
        NistFinding(
            "2.2.3",
            "should",
            "The absolute timeout is 2 days; at AAL2 the overall timeout should be no "
            "more than 1 day.",
        ),
        NistFinding(
            "2.2.3",
            "should",
            "The idle timeout is 2 hours; at AAL2 the inactivity timeout should be no "
            "more than 1 hour.",
        ),
    )
    # The default configuration: eight hours and thirty minutes.
    assert timeout_findings(2, absolute_timeout=28_800, idle_timeout=1_800) == ()
    overall, inactivity = timeout_findings(3, absolute_timeout=13 * HOUR, idle_timeout=1_800)
    # At AAL3 the overall limit is a requirement, not a recommendation.
    assert (overall.requirement, inactivity.requirement) == ("shall", "should")
    assert overall.message.endswith("the overall timeout shall be no more than 12 hours.")
    assert inactivity.message == (
        "The idle timeout is 30 minutes; at AAL3 the inactivity timeout should be no "
        "more than 15 minutes."
    )


@pytest.mark.parametrize("aal", [0, 4, True, "2", None, 2.0])
def test_an_unknown_level_is_refused(aal) -> None:
    with pytest.raises(ValueError, match="must be 1, 2 or 3"):
        timeout_findings(aal, absolute_timeout=60, idle_timeout=60)


@pytest.mark.parametrize("value", [0, -1, True, "60", 1.5, None])
def test_a_timeout_that_is_not_a_positive_integer_is_refused(value) -> None:
    with pytest.raises(ValueError, match="positive number of seconds"):
        timeout_findings(2, absolute_timeout=value, idle_timeout=60)
    with pytest.raises(ValueError, match="positive number of seconds"):
        timeout_findings(2, absolute_timeout=60, idle_timeout=value)


# --- the deploy checks -----------------------------------------------------------------------

NIST = {"session_armor.W021", "session_armor.W022", "session_armor.W023", "session_armor.W024"}


def test_nothing_changes_for_a_deployment_that_does_not_name_a_level() -> None:
    # The defaults of Django would trip three of the four.
    found = deployment(SESSION_ENGINE="django.contrib.sessions.backends.signed_cookies")
    assert not NIST & set(found)
    assert "session_armor.E007" not in configuration()


def test_a_deployment_within_the_level_reports_nothing() -> None:
    assert deployment(SESSION_ARMOR_NIST_AAL=2, **COOKIE) == []
    assert (
        deployment(
            SESSION_ARMOR_NIST_AAL=3,
            SESSION_ARMOR_IDLE_TIMEOUT=900,
            SESSION_COOKIE_NAME="__Host-sid",
            SESSION_EXPIRE_AT_BROWSER_CLOSE=True,
        )
        == []
    )


def test_timeouts_over_the_level_are_reported_one_by_one() -> None:
    with override_settings(
        **HARDENED,
        SESSION_ARMOR_NIST_AAL=3,
        SESSION_ARMOR_ABSOLUTE_TIMEOUT=13 * HOUR,
        SESSION_COOKIE_NAME="__Host-sessionid",
        SESSION_COOKIE_AGE=13 * HOUR,
    ):
        messages = armor_checks.check_deployment()
    assert [message.id for message in messages] == ["session_armor.W021"] * 2
    assert messages[0].msg == (
        "The absolute timeout is 13 hours; at AAL3 the overall timeout shall be no more "
        "than 12 hours. (NIST SP 800-63B-4, section 2.3.3; SESSION_ARMOR_NIST_AAL = 3.)"
    )
    assert "The idle timeout is 30 minutes" in messages[1].msg
    assert deployment(SESSION_ARMOR_NIST_AAL=1, **COOKIE) == []


def test_the_cookie_prefix_is_asked_for() -> None:
    assert deployment(SESSION_ARMOR_NIST_AAL=2, SESSION_COOKIE_AGE=28_800) == ["session_armor.W022"]


@pytest.mark.parametrize(
    "broken",
    [{"SESSION_COOKIE_PATH": "/app/"}, {"SESSION_COOKIE_DOMAIN": ".example.com"}],
)
def test_a_prefixed_cookie_browsers_would_refuse_is_reported(broken) -> None:
    with override_settings(**HARDENED, **COOKIE, SESSION_ARMOR_NIST_AAL=2, **broken):
        (message,) = armor_checks.check_deployment()
    assert message.id == "session_armor.W022"
    assert "browsers refuse such a cookie" in message.msg


def test_a_cookie_that_outlives_the_session_is_reported() -> None:
    longer = {**COOKIE, "SESSION_COOKIE_AGE": 28_801}
    assert deployment(SESSION_ARMOR_NIST_AAL=2, **longer) == ["session_armor.W023"]
    # Django's default of two weeks, against the default eight hours.
    assert deployment(SESSION_ARMOR_NIST_AAL=2, SESSION_COOKIE_NAME="__Host-sessionid") == [
        "session_armor.W023"
    ]
    # A cookie the browser drops when it closes has no age to compare.
    assert (
        deployment(SESSION_ARMOR_NIST_AAL=2, SESSION_EXPIRE_AT_BROWSER_CLOSE=True, **longer) == []
    )


def test_session_data_in_the_cookie_is_reported_even_when_it_can_be_revoked() -> None:
    found = deployment(
        SESSION_ARMOR_NIST_AAL=1,
        SESSION_ENGINE="django.contrib.sessions.backends.signed_cookies",
        **COOKIE,
    )
    assert found == ["session_armor.W014", "session_armor.W024"]


@pytest.mark.parametrize("level", [0, 4, "2", True, 2.0])
def test_an_unknown_level_is_a_configuration_error(level) -> None:
    assert configuration(SESSION_ARMOR_NIST_AAL=level) == ["session_armor.E007"]
    # The deployment advice says nothing more about it.
    assert not NIST & set(deployment(SESSION_ARMOR_NIST_AAL=level))


def test_a_valid_level_is_not_an_error() -> None:
    for level in (None, 1, 2, 3):
        assert configuration(SESSION_ARMOR_NIST_AAL=level) == []
