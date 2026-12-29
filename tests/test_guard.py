"""Adversarial tests for the framework-neutral session engine."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from unittest.mock import patch

import pytest
from django.http import HttpResponse
from django.test import RequestFactory, override_settings

from session_armor import (
    AssuranceStatus,
    ClientContext,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
    verify_audit_log,
)
from session_armor.adapters.django import SessionSecurityMiddleware
from session_armor.adapters.django.utils import hash_ip

KEY = "k" * 32
NOW = 1_000_000.0
ALICE = SessionIdentity("user-123", ("user-123", "alice@example.com"))
CLIENT = ClientContext(remote_addr="10.0.0.1", user_agent="TestAgent/1.0")


def guard(**options: object) -> SessionGuard:
    revoked = options.pop("sessions_valid_after", None)
    return SessionGuard(
        SessionArmorConfig(state_key=KEY, **options),  # type: ignore[arg-type]
        sessions_valid_after=revoked,  # type: ignore[arg-type]
    )


def established(engine: SessionGuard | None = None) -> dict[str, object]:
    session: dict[str, object] = {}
    (engine or guard()).establish(session, ALICE, CLIENT, now=NOW)
    return session


# -- the valid path -----------------------------------------------------------


def test_first_request_binds_the_session_and_reports_trusted_evidence() -> None:
    session: dict[str, object] = {"cart": ["a"]}

    verdict = guard().evaluate(session, ALICE, CLIENT, now=NOW)

    assert verdict.ok and verdict.violation is None
    assurance = verdict.assurance
    assert assurance.status is AssuranceStatus.TRUSTED
    assert assurance.subject_identifier == "user-123"
    assert assurance.established_at == assurance.verified_at == NOW
    assert assurance.binding_factors == ("ip", "user_agent")
    assert assurance.claims_bound is True
    assert session["cart"] == ["a"]
    assert len(str(session["_sa_nonce"])) == 64


def test_a_later_request_from_the_same_client_stays_trusted_and_records_activity() -> None:
    engine = guard()
    session = established(engine)

    verdict = engine.evaluate(session, ALICE, CLIENT, now=NOW + 300)

    assert verdict.ok
    assert verdict.assurance.established_at == NOW
    assert verdict.assurance.last_activity_at == NOW + 300
    assert session["_sa_seen_at"] == NOW + 300


def test_the_session_identifier_is_stable_and_differs_between_sessions() -> None:
    engine = guard()
    first, second = established(engine), established(engine)

    one = engine.evaluate(first, ALICE, CLIENT, now=NOW + 1).assurance.session_identifier
    again = engine.evaluate(first, ALICE, CLIENT, now=NOW + 2).assurance.session_identifier
    other = engine.evaluate(second, ALICE, CLIENT, now=NOW + 1).assurance.session_identifier

    assert one == again
    assert one != other


def test_last_active_resolution_skips_writes_inside_the_window() -> None:
    engine = guard(last_active_resolution=60)
    session = established(engine)

    engine.evaluate(session, ALICE, CLIENT, now=NOW + 30)
    assert session["_sa_seen_at"] == NOW
    engine.evaluate(session, ALICE, CLIENT, now=NOW + 61)
    assert session["_sa_seen_at"] == NOW + 61


def test_session_state_survives_a_json_round_trip() -> None:
    engine = guard()
    session = json.loads(json.dumps(established(engine)))

    assert engine.evaluate(session, ALICE, CLIENT, now=NOW + 1).ok


# -- violations ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("client", "identity", "elapsed", "reason"),
    [
        (ClientContext("10.0.0.2", user_agent="TestAgent/1.0"), ALICE, 1, "fingerprint_mismatch"),
        (ClientContext("10.0.0.1", user_agent="Other/2.0"), ALICE, 1, "fingerprint_mismatch"),
        (ClientContext("10.0.0.1"), ALICE, 1, "fingerprint_mismatch"),
        (
            CLIENT,
            SessionIdentity("user-123", ("user-123", "mallory@example.com")),
            1,
            "claim_drift",
        ),
        (CLIENT, SessionIdentity("user-999", ALICE.claims), 1, "state_integrity_failure"),
        (CLIENT, ALICE, 28_801, "absolute_timeout"),
        (CLIENT, ALICE, 1_801, "idle_timeout"),
        (CLIENT, ALICE, -120, "future_security_state"),
    ],
)
def test_a_changed_client_identity_or_clock_terminates_the_session(
    client: ClientContext, identity: SessionIdentity, elapsed: int, reason: str
) -> None:
    engine = guard()
    session = established(engine)
    session["cart"] = ["a"]

    verdict = engine.evaluate(session, identity, client, now=NOW + elapsed)

    assert not verdict.ok
    assert verdict.violation == reason
    assert verdict.assurance.status is AssuranceStatus.UNVERIFIED
    assert verdict.assurance.reason == reason
    assert session == {}


@pytest.mark.parametrize(
    "tamper",
    [
        lambda s: s.__setitem__("_sa_started_at", NOW - 100_000),
        lambda s: s.__setitem__("_sa_seen_at", NOW + 5),
        lambda s: s.__setitem__("_sa_nonce", "0" * 64),
        lambda s: s.__setitem__("_sa_binding_mac", "0" * 64),
        lambda s: s.__setitem__("_sa_claims_mac", "0" * 64),
        lambda s: s.__setitem__("_sa_state_mac", "0" * 64),
    ],
)
def test_altered_state_fails_integrity_before_any_timestamp_is_acted_on(tamper) -> None:
    engine = guard()
    session = established(engine)
    tamper(session)

    assert engine.evaluate(session, ALICE, CLIENT, now=NOW + 1).violation == (
        "state_integrity_failure"
    )


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda s: s.__setitem__("_sa_version", 2), "unsupported_security_state"),
        (lambda s: s.__setitem__("_sa_version", True), "unsupported_security_state"),
        (lambda s: s.pop("_sa_state_mac"), "partial_security_state"),
        (lambda s: s.pop("_sa_version"), "partial_security_state"),
        (lambda s: s.__setitem__("_sa_nonce", "short"), "invalid_security_state"),
        (lambda s: s.__setitem__("_sa_started_at", "then"), "invalid_security_state"),
        (lambda s: s.__setitem__("_sa_seen_at", float("nan")), "invalid_security_state"),
        (lambda s: s.__setitem__("_sa_seen_at", NOW - 5), "invalid_security_state"),
        (lambda s: s.__setitem__("_sa_state_mac", 7), "invalid_security_state"),
    ],
)
def test_malformed_state_is_refused(change, reason: str) -> None:
    engine = guard()
    session = established(engine)
    change(session)

    assert engine.evaluate(session, ALICE, CLIENT, now=NOW + 1).violation == reason


def test_state_signed_with_another_key_is_refused() -> None:
    session = established(guard())
    other = SessionGuard(SessionArmorConfig(state_key="z" * 32))

    assert other.evaluate(session, ALICE, CLIENT, now=NOW + 1).violation == (
        "state_integrity_failure"
    )


def test_require_establish_refuses_a_session_that_was_never_bound_at_login() -> None:
    engine = guard(require_establish=True)
    session: dict[str, object] = {"cart": ["a"]}

    assert engine.evaluate(session, ALICE, CLIENT, now=NOW).violation == "session_not_established"
    assert session == {}

    bound = established(engine)
    assert engine.evaluate(bound, ALICE, CLIENT, now=NOW + 1).ok


def test_establish_replaces_existing_state_with_a_new_nonce() -> None:
    engine = guard()
    session = established(engine)
    before = session["_sa_nonce"]

    engine.establish(session, ALICE, ClientContext("10.0.0.9", user_agent="New/1"), now=NOW + 5)

    assert session["_sa_nonce"] != before
    assert engine.evaluate(session, ALICE, CLIENT, now=NOW + 6).violation == "fingerprint_mismatch"


def test_an_untrusted_client_address_is_a_violation_not_a_binding_to_nothing() -> None:
    engine = guard()

    verdict = engine.evaluate({}, ALICE, ClientContext(remote_addr="not-an-ip"), now=NOW)

    assert verdict.violation == "session_evaluation_error"


def test_a_failure_inside_the_evaluation_fails_closed(caplog: pytest.LogCaptureFixture) -> None:
    def broken(_identity: SessionIdentity) -> float:
        raise RuntimeError("database down: secret-detail")

    engine = guard(sessions_valid_after=broken)
    session = established(engine)

    with caplog.at_level(logging.WARNING, logger="session_armor.session"):
        verdict = engine.evaluate(session, ALICE, CLIENT, now=NOW + 1)

    assert verdict.violation == "session_evaluation_error"
    assert session == {}


def test_a_session_that_cannot_be_cleared_raises_instead_of_reporting_success() -> None:
    class Stuck(dict):  # type: ignore[type-arg]
        def clear(self) -> None:
            raise OSError("store unavailable")

    engine = guard()
    session = Stuck(established(engine))

    with pytest.raises(RuntimeError, match="could not invalidate"):
        engine.evaluate(session, ALICE, ClientContext("10.0.0.2", user_agent="x"), now=NOW + 1)


# -- revocation ---------------------------------------------------------------


def test_sessions_established_before_the_revocation_time_are_terminated() -> None:
    cutoff: dict[str, float | None] = {"at": None}
    engine = guard(sessions_valid_after=lambda identity: cutoff["at"])
    old = established(engine)
    assert engine.evaluate(old, ALICE, CLIENT, now=NOW + 1).ok

    cutoff["at"] = NOW + 10
    fresh: dict[str, object] = {}
    engine.establish(fresh, ALICE, CLIENT, now=NOW + 10)

    assert engine.evaluate(old, ALICE, CLIENT, now=NOW + 11).violation == "session_revoked"
    assert engine.evaluate(fresh, ALICE, CLIENT, now=NOW + 11).ok


@pytest.mark.parametrize("answer", ["soon", True, float("inf"), -1.0])
def test_an_unusable_revocation_answer_never_keeps_a_session(answer: object) -> None:
    engine = guard(sessions_valid_after=lambda identity: answer)
    session = established(engine)

    assert engine.evaluate(session, ALICE, CLIENT, now=NOW + 1).violation == (
        "session_evaluation_error"
    )


# -- key rotation -------------------------------------------------------------


def test_state_signed_with_a_retired_key_is_accepted_once_and_re_signed() -> None:
    session = established(SessionGuard(SessionArmorConfig(state_key="o" * 32)))
    rotated = SessionGuard(SessionArmorConfig(state_key=KEY, state_key_fallbacks=("o" * 32,)))

    assert rotated.evaluate(session, ALICE, CLIENT, now=NOW + 1).ok
    # Re-signed with the current key: the fallback is no longer needed.
    assert guard().evaluate(session, ALICE, CLIENT, now=NOW + 2).ok


def test_a_retired_key_does_not_excuse_a_changed_client() -> None:
    session = established(SessionGuard(SessionArmorConfig(state_key="o" * 32)))
    rotated = SessionGuard(SessionArmorConfig(state_key=KEY, state_key_fallbacks=("o" * 32,)))

    verdict = rotated.evaluate(session, ALICE, ClientContext("10.9.9.9", user_agent="x"), now=NOW)

    assert verdict.violation == "fingerprint_mismatch"


# -- binding factors and proxies ---------------------------------------------


def test_custom_factors_are_bound_and_named_in_the_evidence() -> None:
    engine = guard()
    device = ClientContext("10.0.0.1", user_agent="TestAgent/1.0", factors={"device": "d-1"})
    session: dict[str, object] = {}
    engine.establish(session, ALICE, device, now=NOW)

    verdict = engine.evaluate(session, ALICE, device, now=NOW + 1)
    assert verdict.assurance.binding_factors == ("device", "ip", "user_agent")

    moved = ClientContext("10.0.0.1", user_agent="TestAgent/1.0", factors={"device": "d-2"})
    assert engine.evaluate(session, ALICE, moved, now=NOW + 2).violation == "fingerprint_mismatch"


def test_disabling_every_factor_is_refused_unless_binding_is_not_required() -> None:
    unbound = guard(bind_ip=False, bind_user_agent=False)
    with pytest.raises(SessionConfigurationError, match="require_binding"):
        unbound.evaluate({}, ALICE, CLIENT, now=NOW)

    allowed = guard(bind_ip=False, bind_user_agent=False, require_binding=False)
    assert allowed.evaluate({}, ALICE, CLIENT, now=NOW).assurance.binding_factors == ()


@pytest.mark.parametrize(
    "factors",
    [{"": "x"}, {"device": ""}, {"n" * 65: "x"}, {"device": 5}, ["device"]],
)
def test_malformed_custom_factors_fail_closed(factors: object) -> None:
    client = ClientContext("10.0.0.1", user_agent="a", factors=factors)  # type: ignore[arg-type]

    assert guard().evaluate({}, ALICE, client, now=NOW).violation == "session_evaluation_error"


def test_forwarded_headers_are_ignored_without_a_trusted_proxy_topology() -> None:
    engine = guard()
    spoofed = ClientContext("10.0.0.1", forwarded_for="203.0.113.7", user_agent="TestAgent/1.0")

    assert engine.client_ip(spoofed) == "10.0.0.1"
    session = established(engine)
    assert engine.evaluate(session, ALICE, spoofed, now=NOW + 1).ok


def test_the_client_is_read_from_the_entry_left_of_the_trusted_hops() -> None:
    engine = guard(trusted_proxy_depth=2, trusted_proxy_cidrs=("10.0.0.0/8",))

    def ip(forwarded: str, remote: str = "10.0.0.5") -> str:
        return engine.client_ip(ClientContext(remote, forwarded_for=forwarded))

    assert ip("198.51.100.66, 203.0.113.7, 10.0.0.7") == "203.0.113.7"
    assert ip("203.0.113.7, 198.51.100.66") == ""
    assert ip("203.0.113.7") == ""
    assert ip("not-an-ip, 10.0.0.7") == ""
    assert ip("203.0.113.7, 10.0.0.7", remote="192.0.2.1") == ""
    assert ip("", remote="10.0.0.5") == "10.0.0.5"


# -- configuration ------------------------------------------------------------


@pytest.mark.parametrize(
    "options",
    [
        {"state_key": "short"},
        {"state_key": 12345678901234567890},
        {"state_key": KEY, "state_key_fallbacks": "o" * 32},
        {"state_key": KEY, "state_key_fallbacks": ("short",)},
        {"state_key": KEY, "absolute_timeout": 0},
        {"state_key": KEY, "idle_timeout": True},
        {"state_key": KEY, "idle_timeout": 31_536_001},
        {"state_key": KEY, "clock_skew": -1},
        {"state_key": KEY, "last_active_resolution": 1_800},
        {"state_key": KEY, "require_establish": 1},
        {"state_key": KEY, "bind_ip": "yes"},
        {"state_key": KEY, "trusted_proxy_depth": 17},
        {"state_key": KEY, "trusted_proxy_depth": 1},
        {"state_key": KEY, "trusted_proxy_depth": 1, "trusted_proxy_cidrs": ("0.0.0.0/0",)},
        {"state_key": KEY, "trusted_proxy_cidrs": "10.0.0.0/8"},
        {"state_key": KEY, "trusted_proxy_cidrs": ("not-a-network",)},
        {"state_key": KEY, "audit_pepper": "short"},
        {"state_key": KEY, "audit_signing_key": "too-short"},
        {"state_key": KEY, "audit_logger_name": ""},
    ],
)
def test_invalid_configuration_is_refused_when_it_is_created(options: dict[str, object]) -> None:
    with pytest.raises(SessionConfigurationError):
        SessionArmorConfig(**options)  # type: ignore[arg-type]


def test_the_guard_and_its_inputs_reject_the_wrong_types() -> None:
    with pytest.raises(TypeError):
        SessionGuard({"state_key": KEY})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        SessionGuard(SessionArmorConfig(state_key=KEY), sessions_valid_after=5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        guard().evaluate({}, "user-123", CLIENT)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        guard().establish({}, "user-123", CLIENT)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        SessionIdentity("")
    with pytest.raises(TypeError):
        SessionIdentity("u", "email@example.com")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        SessionIdentity("u", (1,))  # type: ignore[arg-type]


def test_the_engine_does_not_import_django() -> None:
    code = (
        "import sys, session_armor.guard, session_armor.testing;"
        "assert 'django' not in sys.modules, sorted(m for m in sys.modules if 'django' in m)"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


# -- audit --------------------------------------------------------------------


def _events(caplog: pytest.LogCaptureFixture) -> list[tuple[str, dict[str, object]]]:
    events = []
    for record in caplog.records:
        prefix, _, payload = record.getMessage().partition(" ")
        events.append((prefix, json.loads(payload)))
    return events


def test_a_termination_is_audited_without_the_address_or_user_agent(
    caplog: pytest.LogCaptureFixture,
) -> None:
    engine = guard(audit_pepper="p" * 32)
    session = established(engine)
    identifier = engine.session_identifier(session, ALICE)
    assert identifier is not None
    thief = ClientContext("203.0.113.9", user_agent="Thief/1.0")

    with caplog.at_level(logging.INFO, logger="security.audit"):
        engine.evaluate(session, ALICE, thief, now=NOW + 1)

    ((prefix, event),) = _events(caplog)
    assert prefix == "AUDIT_DENIED"
    assert event == {
        "event": "session.terminated",
        "reason": "fingerprint_mismatch",
        "uid": "user-123",
        "sid": identifier[:16],
        "ip_hash": engine.hash_ip("203.0.113.9", length=32),
        # Which factors changed, by name.
        "factors": ["ip", "user_agent"],
    }
    assert "203.0.113.9" not in caplog.text and "Thief" not in caplog.text


def test_a_timeout_is_audited_as_routine(caplog: pytest.LogCaptureFixture) -> None:
    engine = guard()
    session = established(engine)

    with caplog.at_level(logging.INFO, logger="security.audit"):
        engine.evaluate(session, ALICE, CLIENT, now=NOW + 1_801)

    ((prefix, event),) = _events(caplog)
    assert prefix == "AUDIT" and event["reason"] == "idle_timeout"
    assert caplog.records[0].levelno == logging.INFO


def test_every_event_is_sealed_when_a_signing_key_is_set(
    caplog: pytest.LogCaptureFixture,
) -> None:
    signing_key = "s" * 32
    engine = guard(audit_signing_key=signing_key, audit_logger_name="custom.audit")

    with caplog.at_level(logging.INFO, logger="custom.audit"):
        for _ in range(2):
            session = established(engine)
            engine.evaluate(session, ALICE, ClientContext("10.0.0.2", user_agent="x"), now=NOW)

    report = verify_audit_log([record.getMessage() for record in caplog.records], signing_key)
    assert [event["event"] for _, event in _events(caplog)] == [
        "session.established",
        "session.terminated",
    ] * 2
    assert report.ok and report.verified == 4


def test_a_failing_audit_logger_never_undoes_the_termination(
    caplog: pytest.LogCaptureFixture,
) -> None:
    engine = guard()
    session = established(engine)

    with (
        patch("session_armor.guard.json.dumps", side_effect=ValueError("boom")),
        caplog.at_level(logging.CRITICAL, logger="security.audit"),
    ):
        verdict = engine.evaluate(session, ALICE, ClientContext("10.0.0.2"), now=NOW + 1)

    assert verdict.violation == "fingerprint_mismatch"
    assert session == {}
    assert "Security audit failed" in caplog.text


# -- agreement with the Django middleware -------------------------------------


class _User:
    is_authenticated = True
    sub = "user-123"
    email = "alice@example.com"


class _DjangoSession(dict):  # type: ignore[type-arg]
    def cycle_key(self) -> None:
        return None

    def flush(self) -> None:
        self.clear()


def _django_request(session: dict[str, object]):
    request = RequestFactory().get("/")
    request.user = _User()
    request.session = session
    request.META["REMOTE_ADDR"] = "10.0.0.1"
    request.META["HTTP_USER_AGENT"] = "TestAgent/1.0"
    return request


@override_settings(SESSION_ARMOR_STATE_KEY=KEY)
def test_the_django_middleware_accepts_state_the_engine_established() -> None:
    session = _DjangoSession(established())
    middleware = SessionSecurityMiddleware(lambda request: HttpResponse("OK"))
    request = _django_request(session)

    with patch("session_armor.adapters.django.session.time.time", return_value=NOW + 5):
        response = middleware(request)

    assert response.status_code == 200
    assert request.session_assurance.status is AssuranceStatus.TRUSTED


@override_settings(SESSION_ARMOR_STATE_KEY=KEY)
def test_the_engine_accepts_state_the_django_middleware_established() -> None:
    session = _DjangoSession()
    middleware = SessionSecurityMiddleware(lambda request: HttpResponse("OK"))
    request = _django_request(session)
    with patch("session_armor.adapters.django.session.time.time", return_value=NOW):
        middleware(request)

    verdict = guard().evaluate(session, ALICE, CLIENT, now=NOW + 5)

    assert verdict.ok
    assert verdict.assurance.session_identifier == request.session_assurance.session_identifier
    assert verdict.assurance.binding_factors == request.session_assurance.binding_factors


@override_settings(SESSION_ARMOR_AUDIT_PEPPER="p" * 32)
def test_the_engine_and_the_django_adapter_pseudonymise_an_address_alike() -> None:
    engine = guard(audit_pepper="p" * 32)

    assert engine.hash_ip("203.0.113.9", length=32) == hash_ip("203.0.113.9", length=32)
    assert engine.hash_ip("session-armor:state:v1") == hash_ip("session-armor:state:v1")
