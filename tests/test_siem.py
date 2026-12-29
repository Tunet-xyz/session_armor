"""Audit events in OCSF and ECS form: valid, complete, never lost, still verifiable."""

from __future__ import annotations

import json
import logging
import logging.config
import logging.handlers
import queue
import random
import re
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest

from session_armor import (
    AuditSealer,
    ClientContext,
    InMemorySessionRegistry,
    SessionArmorConfig,
    SessionConfigurationError,
    SessionGuard,
    SessionIdentity,
    __version__,
    parse_audit_line,
    verify_audit_log,
)
from session_armor import siem as module
from session_armor.siem import ECSFormatter, OCSFFormatter, to_ecs, to_ocsf
from session_armor.verify_audit import main as verify

from .siem_schemas import ecs_problems, ocsf_problems

KEY = "k" * 32
NOW = 1_798_550_000.123
HASH = "9f86d081884c7d659a2feaa0c55ad015"
SID = "5c18b8afe84d4777"
REQUEST = {
    "event": "request.completed",
    "rid": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
    "uid": "42",
    "sid": SID,
    "method": "GET",
    "path": "/orders/7",
    "status": 200,
    "ip_hash": HASH,
    "ua": "Mozilla/5.0",
    "duration_ms": 12,
}
IMPERSONATION = {
    "uid": "42",
    "actor": "7",
    "sid": SID,
    "actor_sid": "71f8e3b20c9d4a56",
    "why": "ticket 311",
    "expires_at": 1_798_554_000,
    "ip_hash": HASH,
}
EVENTS: dict[str, dict[str, object]] = {
    "signed in": {
        "event": "session.established",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
        "methods": ["pwd", "otp", "mfa"],
        "rid": REQUEST["rid"],
    },
    "signed in at a provider": {
        "event": "session.established",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
        "issuer": "https://idp.example.com/",
    },
    "bound on first use": {
        "event": "session.established",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
        "first_use": True,
    },
    "not let in": {
        "event": "session.refused",
        "reason": "session_limit",
        "uid": "42",
        "ip_hash": HASH,
    },
    "timeout": {
        "event": "session.terminated",
        "reason": "idle_timeout",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
    },
    "stolen": {
        "event": "session.terminated",
        "reason": "fingerprint_mismatch",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
        "factors": ["ip", "user_agent"],
    },
    "nobody": {
        "event": "session.terminated",
        "reason": "session_evaluation_error",
        "uid": None,
        "ip_hash": HASH,
    },
    "signed out": {
        "event": "session.ended",
        "reason": "signed_out",
        "uid": "42",
        "sid": SID,
        "count": 1,
        "ip_hash": HASH,
        "rid": REQUEST["rid"],
    },
    "ended": {
        "event": "session.ended",
        "reason": "credential_changed",
        "uid": "42",
        "sid": SID,
        "count": 1,
        "credential": "password",
    },
    "ended by a provider": {
        "event": "session.ended",
        "reason": "identity_provider",
        "uid": "42",
        "sid": None,
        "sids": [SID, "0a1b2c3d4e5f6071"],
        "count": 2,
        "signal": "jti-1",
    },
    "ended by the actor": {
        "event": "session.ended",
        "reason": "ended_on_request",
        "uid": "42",
        "sid": None,
        "count": 2,
        "impersonations": 1,
        "actor": "7",
    },
    "connection closed": {
        "event": "session.connection_closed",
        "reason": "session_ended",
        "connection": "websocket",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
        "actor": "7",
    },
    "connection timed out": {
        "event": "session.connection_closed",
        "reason": "idle_timeout",
        "connection": "stream",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
    },
    "connection refused": {
        "event": "session.connection_refused",
        "reason": "foreign_origin",
        "connection": "websocket",
        "origin": "https://elsewhere.example",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
        "actor": "7",
    },
    "connection refused after a timeout": {
        "event": "session.connection_refused",
        "reason": "idle_timeout",
        "connection": "websocket",
        "uid": "42",
        "ip_hash": HASH,
    },
    "connection refused to a stolen cookie": {
        "event": "session.connection_refused",
        "reason": "fingerprint_mismatch",
        "connection": "websocket",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
        "factors": ["user_agent"],
    },
    "binding": {
        "event": "session.binding_changed",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
        "factors": ["ip"],
    },
    "leaked": {
        "event": "session.store_leaked",
        "uid": "42",
        "sid": SID,
        "ip_hash": HASH,
        "rid": REQUEST["rid"],
    },
    "methods": {
        "event": "session.authentication_recorded",
        "uid": "42",
        "sid": SID,
        "methods": ["mfa", "otp", "recovery_code"],
    },
    "impersonation started": {"event": "session.impersonation_started", **IMPERSONATION},
    "impersonation ended": {"event": "session.impersonation_ended", **IMPERSONATION},
    "impersonation failed": {"event": "session.impersonation_failed", **IMPERSONATION},
    "signal": {
        "event": "session.provider_signal",
        "type": "logout",
        "issuer": "https://idp.example.com/",
        "signal": "jti-1",
        "issued_at": 1_798_549_990,
        "count": 2,
    },
    "request": REQUEST,
    "refused": {**REQUEST, "status": 403},
    "failed": {
        **REQUEST,
        "event": "request.failed",
        "status": 500,
        "error_type": "ValueError",
    },
    "impersonated request": {**REQUEST, "actor": "7"},
    "the application's own": {"event": "invoice.exported", "uid": "42", "invoice": "INV-7"},
}


def line(event: Mapping[str, object], sealer: AuditSealer | None = None) -> str:
    sealed = event if sealer is None else sealer.seal(event)
    return "AUDIT " + json.dumps(sealed, sort_keys=True, separators=(",", ":"))


def record(text: str, level: int = logging.INFO, **options: object) -> logging.LogRecord:
    made = logging.LogRecord("security.audit", level, __file__, 1, "%s", (text,), None)
    for name, value in options.items():
        setattr(made, name, value)
    return made


def ocsf(event: Mapping[str, object], level: int = logging.INFO) -> dict:
    return to_ocsf(event, service="shop", time=NOW, level=level)


def ecs(event: Mapping[str, object], level: int = logging.INFO) -> dict:
    return to_ecs(event, service="shop", time=NOW, level=level)


def scalars(value: object) -> Iterator[object]:
    if isinstance(value, Mapping):
        for item in value.values():
            yield from scalars(item)
    elif isinstance(value, list):
        for item in value:
            yield from scalars(item)
    elif value not in (None, ""):
        yield value


# --- valid, and complete ----------------------------------------------------------------------


@pytest.mark.parametrize("name", EVENTS)
def test_every_event_is_valid_in_both_schemas(name: str) -> None:
    assert ocsf_problems(ocsf(EVENTS[name])) == []
    assert ecs_problems(ecs(EVENTS[name])) == []


def test_every_event_the_library_writes_has_its_place() -> None:
    source = Path(module.__file__).parent
    names: set[str] = set()
    for path in source.rglob("*.py"):
        if path.name != "siem.py":
            text = path.read_text(encoding="utf-8")
            names.update(re.findall(r'"((?:session|request)\.[a-z_]+)"', text))

    assert len(names) == 15
    assert names == set(module._OCSF_EVENTS) == set(module._ECS_EVENTS)


@pytest.mark.parametrize("name", EVENTS)
def test_no_value_is_left_out(name: str) -> None:
    event = EVENTS[name]
    for document in (ocsf(event), ecs(event)):
        found = {str(value) for value in scalars(document)}
        for value in scalars(event):
            # Milliseconds for seconds, nanoseconds for milliseconds.
            forms = {str(value)}
            if isinstance(value, int):
                forms |= {str(value * 1000), str(value * 1_000_000)}
            assert forms & found, (name, value)


def test_random_events_are_valid_and_complete() -> None:
    """Whatever a hook of the application makes of a field, the event stays
    valid, and what does not fit the schema keeps its own name."""

    rng = random.Random(20261229)
    odd = [
        None,
        "",
        "x",
        7,
        -1,
        0,
        True,
        1.5,
        [],
        ["a", 2],
        {},
        {"deep": ["b"]},
        "\u202e\u0085'\"<",
    ]
    for _ in range(6000):
        event = dict(rng.choice(list(EVENTS.values())))
        for name in rng.sample(sorted(event), k=min(2, len(event))):
            if rng.random() < 0.3:
                del event[name]
            else:
                event[name] = rng.choice(odd)
        if rng.random() < 0.3:
            more = ["tenant", "truncated", "signal", "actor", "actor_sid", "type", "sid", "rid"]
            more += ["issuer", "first_use", "sids"]
            event[rng.choice(more)] = rng.choice(odd)

        for document, problems in ((ocsf(event), ocsf_problems), (ecs(event), ecs_problems)):
            assert problems(document) == [], event
            found = {str(value) for value in scalars(document)}
            for value in scalars(event):
                forms = {str(value)}
                if isinstance(value, int) and not isinstance(value, bool):
                    forms |= {str(value * 1000), str(value * 1_000_000)}
                assert forms & found, (event, value)


# --- what each event becomes ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "activity", "status", "disposition"),
    [
        ("signed in", "Authentication: Logon", "Success", None),
        ("signed in at a provider", "Authentication: Logon", "Success", None),
        ("bound on first use", "Authentication: Logon", "Success", None),
        ("not let in", "Authentication: Logon", "Failure", "Blocked"),
        ("signed out", "Authentication: Logoff", "Success", None),
        ("timeout", "Authentication: Logoff", "Success", None),
        ("stolen", "Authentication: Logoff", "Success", "Access Revoked"),
        ("nobody", "Authentication: Logoff", "Success", "Access Revoked"),
        ("ended", "Authentication: Logoff", "Success", None),
        (
            "connection closed",
            "Authentication: Connection Closed",
            "Success",
            "Access Revoked",
        ),
        ("connection timed out", "Authentication: Connection Closed", "Success", None),
        ("connection refused", "Authentication: Connection Refused", "Failure", "Blocked"),
        (
            "connection refused after a timeout",
            "Authentication: Connection Refused",
            "Failure",
            None,
        ),
        ("binding", "Authentication: Binding Changed", None, "Detected"),
        ("leaked", "Authentication: Logon", "Failure", "Blocked"),
        ("methods", "Authentication: Authentication Recorded", "Success", None),
        ("impersonation started", "Authentication: Account Switch", "Success", None),
        ("impersonation ended", "Authentication: Logoff", "Success", None),
        ("impersonation failed", "Authentication: Account Switch", "Failure", "Blocked"),
        ("signal", "API Activity: Delete", "Success", None),
        ("request", "HTTP Activity: Get", "Success", None),
        ("refused", "HTTP Activity: Get", "Failure", "Unauthorized"),
        ("failed", "HTTP Activity: Get", "Failure", None),
        ("the application's own", "Base Event: invoice.exported", None, None),
    ],
)
def test_ocsf_says_what_happened(
    name: str, activity: str, status: str | None, disposition: str | None
) -> None:
    event = ocsf(EVENTS[name])

    assert event["type_name"] == activity
    assert event.get("status") == status
    assert event.get("disposition") == disposition


@pytest.mark.parametrize(
    ("name", "category", "kind", "outcome"),
    [
        ("signed in", "authentication session", "start", "success"),
        ("signed in at a provider", "authentication session", "start", "success"),
        # Nobody signed in: a request came with a session that had no binding yet.
        ("bound on first use", "session", "start", "success"),
        ("not let in", "authentication session", "start", "failure"),
        ("signed out", "session", "end", None),
        ("timeout", "session", "end", None),
        ("stolen", "session", "end", None),
        ("nobody", "session", "end", None),
        ("ended", "session", "end", None),
        ("connection closed", "session", "info", None),
        ("connection refused", "session", "info", "failure"),
        ("binding", "session", "info", None),
        ("leaked", "intrusion_detection", "denied", "failure"),
        ("methods", "authentication", "info", "success"),
        ("impersonation started", "session", "start", "success"),
        ("impersonation ended", "session", "end", None),
        ("impersonation failed", "session", "end", "failure"),
        ("signal", "session", "info", None),
        ("request", "web", "access", "success"),
        ("refused", "web", "access", "failure"),
        ("failed", "web", "error", "failure"),
    ],
)
def test_ecs_says_what_happened(name: str, category: str, kind: str, outcome: str | None) -> None:
    event = ecs(EVENTS[name])["event"]

    assert (event["category"], event["type"]) == (category.split(), [kind])
    assert event.get("outcome") == outcome
    assert event["action"] == EVENTS[name]["event"]


@pytest.mark.parametrize("name", EVENTS)
def test_only_what_no_mistake_causes_is_an_alert(name: str) -> None:
    alert = name == "leaked"

    assert ocsf(EVENTS[name]).get("is_alert") == (True if alert else None)
    assert ecs(EVENTS[name])["event"]["kind"] == ("alert" if alert else "event")


def test_a_whole_event_in_both_forms() -> None:
    assert ocsf(EVENTS["stolen"], logging.WARNING) == {
        "time": 1_798_550_000_123,
        "message": "session.terminated: fingerprint_mismatch",
        "severity_id": 2,
        "severity": "Low",
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "class_uid": 3002,
        "class_name": "Authentication",
        "activity_id": 2,
        "activity_name": "Logoff",
        "type_uid": 300202,
        "type_name": "Authentication: Logoff",
        "status_id": 1,
        "status": "Success",
        "status_detail": "fingerprint_mismatch",
        "action_id": 2,
        "action": "Denied",
        "disposition_id": 24,
        "disposition": "Access Revoked",
        "user": {"uid": "42"},
        "session": {"uid": SID},
        "service": {"name": "shop"},
        "src_endpoint": {"uid": HASH},
        "metadata": {
            "version": "1.10.0",
            "product": {"name": "SessionArmor", "vendor_name": "Tunet", "version": __version__},
            "profiles": ["security_control"],
            "source": "shop",
            "log_level": "WARNING",
            "event_code": "session.terminated",
        },
        "unmapped": {"factors": ["ip", "user_agent"]},
    }
    assert ecs(EVENTS["stolen"], logging.WARNING) == {
        "@timestamp": "2026-12-29T13:13:20.123Z",
        "log": {"level": "warning"},
        "message": "session.terminated: fingerprint_mismatch",
        "ecs": {"version": "9.5.0"},
        "service": {"name": "shop"},
        "event": {
            "kind": "event",
            "action": "session.terminated",
            "category": ["session"],
            "type": ["end"],
            "reason": "fingerprint_mismatch",
            "module": "session_armor",
            "dataset": "session_armor.audit",
            "severity": 30,
        },
        "user": {"id": "42"},
        "related": {"user": ["42"], "hash": [HASH]},
        "session_armor": {"factors": ["ip", "user_agent"], "ip_hash": HASH, "sid": SID},
    }


def test_a_sign_in_says_how_and_where_the_user_signed_in() -> None:
    event, document = ocsf(EVENTS["signed in"]), ecs(EVENTS["signed in"])

    assert event["auth_factors"] == [
        {"factor_type_id": 11, "factor_type": "Password"},
        {"factor_type_id": 7, "factor_type": "OTP"},
    ]
    assert event["is_mfa"] is True and event["session"] == {"uid": SID}
    assert document["session_armor"]["methods"] == ["pwd", "otp", "mfa"]
    # The identity provider vouched for the user, who is the one acting.
    vouched = ocsf(EVENTS["signed in at a provider"])
    issuer = "https://idp.example.com/"
    assert vouched["actor"] == {"user": {"uid": "42"}, "idp": {"uid": issuer, "issuer": issuer}}
    assert "actor" not in event and "is_mfa" not in vouched
    assert ecs(EVENTS["signed in at a provider"])["session_armor"]["issuer"] == issuer
    # A field of that name from the application is not lost to the provider's.
    named = ocsf({**EVENTS["signed in at a provider"], "actor": "7", "actor_sid": "a1"})["actor"]
    assert (named["user"], named["session"], named["idp"]["uid"]) == (
        {"uid": "7"},
        {"uid": "a1"},
        issuer,
    )
    first = EVENTS["bound on first use"]
    assert ocsf(first)["unmapped"] == {"first_use": True}
    assert ecs(first)["session_armor"]["first_use"] is True
    # Of a request, a field with that name is the application's own.
    assert ecs({**REQUEST, "first_use": True})["event"]["category"] == ["web"]


@pytest.mark.parametrize("name", ["signed in", "signed out", "request"])
def test_what_happened_in_a_request_is_found_with_the_request(name: str) -> None:
    rid = REQUEST["rid"]

    assert ocsf(EVENTS[name])["http_request"]["uid"] == rid
    assert ecs(EVENTS[name])["http"]["request"]["id"] == rid


def test_a_request_names_the_session_it_was_made_in() -> None:
    assert ocsf(REQUEST)["actor"] == {"user": {"uid": "42"}, "session": {"uid": SID}}
    assert ecs(REQUEST)["session_armor"]["sid"] == SID
    # Also without a user: a session alone can be the actor.
    assert ocsf({**REQUEST, "uid": None})["actor"] == {"session": {"uid": SID}}


def test_an_impersonation_names_both_sessions() -> None:
    event = ocsf(EVENTS["impersonation started"])

    assert event["session"]["uid"] == SID
    assert event["actor"] == {"user": {"uid": "7"}, "session": {"uid": "71f8e3b20c9d4a56"}}
    assert ecs(EVENTS["impersonation started"])["session_armor"]["actor_sid"] == "71f8e3b20c9d4a56"


@pytest.mark.parametrize(
    "name", ["impersonation started", "impersonated request", "ended by the actor"]
)
def test_an_impersonated_session_names_who_acted_and_for_whom(name: str) -> None:
    event, document = ocsf(EVENTS[name]), ecs(EVENTS[name])

    assert event["actor"]["user"] == {"uid": "7"}
    assert (event.get("user") or event["unmapped"])["uid"] == "42"
    assert document["user"] == {"id": "7", "effective": {"id": "42"}}
    assert document["related"]["user"] == ["42", "7"]


def test_times_are_in_the_units_of_each_schema() -> None:
    started = ocsf(EVENTS["impersonation started"])

    assert started["session"] == {"uid": SID, "expiration_time": 1_798_554_000_000}
    assert ocsf(REQUEST)["http_response"] == {"code": 200, "latency": 12}
    assert ecs(REQUEST)["event"]["duration"] == 12_000_000


def test_the_reason_a_person_gave_is_the_events_reason() -> None:
    assert ecs(EVENTS["impersonation started"])["event"]["reason"] == "ticket 311"
    assert ocsf(EVENTS["impersonation started"])["unmapped"] == {"why": "ticket 311"}


@pytest.mark.parametrize(
    ("status", "outcome", "disposition"),
    [
        (200, "Success", None),
        (399, "Success", None),
        (400, "Failure", None),
        (401, "Failure", "Unauthorized"),
        (403, "Failure", "Unauthorized"),
        (404, "Failure", None),
        (500, "Failure", None),
    ],
)
def test_the_status_of_a_request_decides_its_outcome(
    status: int, outcome: str, disposition: str | None
) -> None:
    event = ocsf({**REQUEST, "status": status})

    assert (event["status"], event.get("disposition")) == (outcome, disposition)
    assert event["status_code"] == str(status)
    assert ecs({**REQUEST, "status": status})["event"]["outcome"] == outcome.lower()


def test_only_text_and_whole_numbers_identify_a_user() -> None:
    request = {name: value for name, value in REQUEST.items() if name != "sid"}
    assert ocsf({**request, "uid": 42})["actor"] == {"user": {"uid": "42"}}
    for odd in (True, 4.2, ["42"], {"id": "42"}):
        event, document = ocsf({**request, "uid": odd}), ecs({**request, "uid": odd})
        assert "actor" not in event and event["unmapped"] == {"uid": odd}
        assert "user" not in document and document["session_armor"]["uid"] == odd


def test_a_user_who_is_not_known_is_told_from_one_who_is() -> None:
    assert ocsf(EVENTS["nobody"])["user"] == {"name": "unknown"}
    assert ocsf({**EVENTS["nobody"], "uid": "unknown"})["user"] == {"uid": "unknown"}
    assert "user" not in ecs(EVENTS["nobody"])


def test_a_request_without_impersonation_is_the_users_own() -> None:
    assert ocsf(REQUEST)["actor"]["user"] == {"uid": "42"}
    assert ecs(REQUEST)["user"] == {"id": "42"}
    assert "unmapped" not in ocsf(REQUEST)


def test_a_signal_and_the_sessions_it_ended_share_an_identifier() -> None:
    signal, ended = ocsf(EVENTS["signal"]), ocsf(EVENTS["ended by a provider"])

    assert signal["metadata"]["correlation_uid"] == ended["metadata"]["correlation_uid"] == "jti-1"
    assert signal["actor"]["user"] == {
        "uid": "https://idp.example.com/",
        "type_id": 4,
        "type": "Service",
    }
    assert ecs(EVENTS["signal"])["session_armor"]["signal"] == "jti-1"


def test_authentication_methods_become_factors() -> None:
    methods = [*sorted(module._FACTORS), "social"]
    event = ocsf({**EVENTS["methods"], "methods": methods})

    assert ocsf_problems(event) == []
    assert len(event["auth_factors"]) == len(methods)
    assert event["auth_factors"][-1] == {"factor_type_id": 99, "factor_type": "social"}
    assert "is_mfa" not in event
    # "mfa" is no factor: it says that there was more than one.
    told = ocsf(EVENTS["methods"])
    assert told["is_mfa"] is True
    assert [factor["factor_type"] for factor in told["auth_factors"]] == ["OTP", "recovery_code"]


@pytest.mark.parametrize("method", ["PURGE", "PROPFIND", "get", "", None])
def test_a_method_ocsf_has_no_number_for_keeps_its_name(method: str | None) -> None:
    event = ocsf({**REQUEST, "method": method})

    assert ocsf_problems(event) == []
    assert event["activity_id"] == 99
    assert event["activity_name"] == (method or "Other")
    assert event.get("unmapped", {}).get("method") == (method or None)


@pytest.mark.parametrize(
    ("level", "severity"),
    [
        (logging.DEBUG, "Informational"),
        (logging.INFO, "Informational"),
        (logging.WARNING, "Low"),
        (logging.ERROR, "Medium"),
        (logging.CRITICAL, "High"),
        (25, "Informational"),
    ],
)
def test_the_severity_follows_the_log_level(level: int, severity: str) -> None:
    assert ocsf(REQUEST, level)["severity"] == severity
    assert ecs(REQUEST, level)["event"]["severity"] == level
    assert ocsf_problems(ocsf(REQUEST, level)) == ecs_problems(ecs(REQUEST, level)) == []


def test_a_field_of_the_applications_own_is_not_mistaken_for_ours() -> None:
    extra = {"signal": "red", "reason": "export", "truncated": "no", "type": "bulk"}

    event, document = ocsf({**REQUEST, **extra}), ecs({**REQUEST, **extra})

    assert event["unmapped"] == extra
    assert "correlation_uid" not in event["metadata"] and "status_detail" not in event
    assert {name: document["session_armor"][name] for name in extra} == extra
    assert "reason" not in document["event"]
    # An event of its own keeps every name: what they mean is not known here.
    own = ecs({"event": "invoice.exported", "uid": "42", "reason": "asked"})
    assert own["session_armor"] == {"uid": "42", "reason": "asked"} and "user" not in own


def test_a_reduced_event_says_so() -> None:
    event = ocsf({**REQUEST, "truncated": True})

    assert event["metadata"]["is_truncated"] is True and "unmapped" not in event
    assert ecs({**REQUEST, "truncated": True})["session_armor"]["truncated"] is True


# --- the formatters ---------------------------------------------------------------------------


@pytest.mark.parametrize("formatter", [OCSFFormatter, ECSFormatter])
def test_logging_configured_as_documented_writes_the_engines_events(formatter: type) -> None:
    logging.config.dictConfig(
        {
            "version": 1,
            "disable_existing_loggers": False,
            "formatters": {
                "siem": {"()": f"session_armor.siem.{formatter.__name__}", "service": "shop"}
            },
            "handlers": {
                "siem": {
                    "class": "logging.handlers.BufferingHandler",
                    "capacity": 1000,
                    "formatter": "siem",
                }
            },
            "loggers": {"siem.test": {"handlers": ["siem"], "level": "INFO", "propagate": False}},
        }
    )
    (handler,) = logging.getLogger("siem.test").handlers
    guard = SessionGuard(
        SessionArmorConfig(state_key=KEY, require_establish=True, audit_logger_name="siem.test"),
        registry=InMemorySessionRegistry(),
    )
    alice, desk = SessionIdentity("alice"), ClientContext("192.0.2.7", "Desk/1.0")
    session: dict = {}
    guard.establish(session, alice, desk, now=NOW)

    guard.evaluate(session, alice, ClientContext("198.51.100.9", "Other/1.0"), now=NOW + 5)

    began, written = [json.loads(handler.format(item)) for item in handler.buffer]
    if formatter is OCSFFormatter:
        assert ocsf_problems(began) == ocsf_problems(written) == []
        assert began["type_name"] == "Authentication: Logon"
        assert began["session"] == written["session"]
        assert written["user"] == {"uid": "alice"} and written["disposition"] == "Access Revoked"
        assert written["metadata"]["log_name"] == "siem.test"
    else:
        assert ecs_problems(began) == ecs_problems(written) == []
        assert began["event"]["category"] == ["authentication", "session"]
        assert written["user"] == {"id": "alice"} and written["log"]["logger"] == "siem.test"


@pytest.mark.parametrize("formatter", [OCSFFormatter, ECSFormatter])
@pytest.mark.parametrize("service", [None, "", "  ", 7, b"shop"])
def test_a_formatter_needs_the_applications_name(formatter: type, service: object) -> None:
    with pytest.raises(SessionConfigurationError, match="service"):
        formatter(service=service)
    with pytest.raises(TypeError):
        formatter()


@pytest.mark.parametrize("name", EVENTS)
def test_the_formatter_and_the_function_say_the_same(name: str) -> None:
    text = line(EVENTS[name])
    parsed = parse_audit_line(text)
    assert parsed is not None
    made = record(text, logging.WARNING, created=NOW)

    event = json.loads(OCSFFormatter(service="shop").format(made))
    document = json.loads(ECSFormatter(service="shop").format(made))

    assert event["metadata"].pop("log_name") == document["log"].pop("logger") == "security.audit"
    assert event == ocsf(parsed, logging.WARNING)
    assert document == ecs(parsed, logging.WARNING)


@pytest.mark.parametrize("formatter", [OCSFFormatter, ECSFormatter])
def test_an_event_is_one_line_of_ascii(formatter: type) -> None:
    hostile = {**REQUEST, "path": "/a\r\nAUDIT {}\u2028\u0000", "ua": "\x1b[31mé"}

    text = formatter(service="shop\n").format(record(line(hostile)))

    assert text.isascii() and text.isprintable()


def test_a_record_that_went_through_a_queue_is_translated() -> None:
    waiting: queue.Queue = queue.Queue()
    handler = logging.handlers.QueueHandler(waiting)
    # The library writes its lines like this, and a queue joins the two parts.
    handler.emit(
        logging.LogRecord(
            "security.audit",
            logging.INFO,
            __file__,
            1,
            "%s %s",
            ("AUDIT_DENIED", json.dumps(EVENTS["stolen"])),
            None,
        )
    )

    written = json.loads(OCSFFormatter(service="shop").format(waiting.get_nowait()))

    assert written["type_name"] == "Authentication: Logoff"


@pytest.mark.parametrize(
    "text",
    [
        'AUDIT {"event":"session.ended","uid"',
        'AUDIT {"event":"session.ended","uid":"1","uid":"2"}',
        'AUDIT {"event":"session.ended"} and more',
        'AUDIT_DENIED {"status": NaN, "event": "request.completed", "tenant": NaN}',
    ],
)
def test_an_audit_line_that_cannot_be_read_is_reported_and_kept(text: str) -> None:
    event = json.loads(OCSFFormatter(service="shop").format(record(text)))
    document = json.loads(ECSFormatter(service="shop").format(record(text)))

    assert ocsf_problems(event) == ecs_problems(document) == []
    assert event["type_name"] == "Application Error: Translation Error"
    assert event["severity"] == "Medium" and event["raw_data"] == text
    assert document["event"]["kind"] == "pipeline_error"
    assert document["event"]["original"] == text


@pytest.mark.parametrize(
    ("level", "severity"), [(logging.INFO, "Medium"), (logging.CRITICAL, "High")]
)
def test_an_unreadable_line_asks_for_action_whatever_its_level(level: int, severity: str) -> None:
    made = record('AUDIT {"event":', level)

    event = json.loads(OCSFFormatter(service="shop").format(made))
    document = json.loads(ECSFormatter(service="shop").format(made))

    assert event["severity"] == severity
    assert event["metadata"]["log_level"] == logging.getLevelName(level)
    assert document["log"]["level"] == logging.getLevelName(level).lower()


def test_other_records_keep_their_text_and_traceback() -> None:
    try:
        raise RuntimeError("the store is gone")
    except RuntimeError as error:
        failure = (type(error), error, error.__traceback__)
    text = "Security audit failed while recording an ended session"
    failed = record(text, logging.CRITICAL, exc_info=failure)
    routine = record("The log was rotated", logging.INFO)

    event = json.loads(OCSFFormatter(service="shop").format(failed))
    document = json.loads(ECSFormatter(service="shop").format(failed))
    plain = json.loads(OCSFFormatter(service="shop").format(routine))
    simple = json.loads(ECSFormatter(service="shop").format(routine))

    assert ocsf_problems(event) == ocsf_problems(plain) == []
    assert ecs_problems(document) == ecs_problems(simple) == []
    assert event["type_name"] == "Application Error: General Error"
    assert (event["severity"], event["message"]) == ("High", text)
    assert event["raw_data"].startswith(text + "\nTraceback")
    assert document["error"]["type"] == "RuntimeError"
    assert document["error"]["message"] == "the store is gone"
    assert document["error"]["stack_trace"].endswith("RuntimeError: the store is gone")
    assert (plain["type_name"], plain["message"]) == ("Base Event: Unknown", "The log was rotated")
    assert "raw_data" not in plain and "error" not in simple
    short = json.loads(OCSFFormatter(service="shop").format(record("Not saved", logging.ERROR)))
    assert short["type_name"] == "Application Error: General Error" and "raw_data" not in short


@pytest.mark.parametrize("formatter", [OCSFFormatter, ECSFormatter])
def test_a_line_another_logger_quotes_is_no_audit_event(formatter: type) -> None:
    quoted = f"Not Found: /{line(EVENTS['ended'])}"

    written = json.loads(formatter(service="shop").format(record(quoted, logging.WARNING)))

    assert written["message"] == quoted
    assert "user" not in written


def test_an_application_adds_fields_of_its_own() -> None:
    class Tenanted(ECSFormatter):
        def document(self, record: logging.LogRecord) -> dict[str, object]:
            document = super().document(record)
            document["organization"] = {"id": "acme"}
            return document

    written = json.loads(Tenanted(service="shop").format(record(line(REQUEST))))

    assert written["organization"] == {"id": "acme"} and written["user"] == {"id": "42"}


@pytest.mark.parametrize("formatter", [OCSFFormatter, ECSFormatter])
@pytest.mark.parametrize("broken", ["raises", "returns what is no JSON"])
def test_a_broken_override_loses_no_event(formatter: type, broken: str) -> None:
    class Broken(formatter):  # type: ignore[misc, valid-type]
        def document(self, record: logging.LogRecord) -> dict[str, object]:
            if broken == "raises":
                raise KeyError("tenant")
            return {"tenant": object()}

    text = line(EVENTS["stolen"])
    written = Broken(service="shop").format(record(text))

    assert json.dumps(text)[1:-1] in written
    assert "could not be translated" in written


# --- stored lines -----------------------------------------------------------------------------


@pytest.mark.parametrize("translate", [to_ocsf, to_ecs])
@pytest.mark.parametrize(
    ("arguments", "error"),
    [
        ({"event": "AUDIT {}"}, TypeError),
        ({"event": None}, TypeError),
        ({"service": ""}, SessionConfigurationError),
        ({"time": "2026-12-29"}, TypeError),
        ({"time": True}, TypeError),
        ({"time": float("nan")}, TypeError),
        ({"level": "WARNING"}, TypeError),
        ({"level": True}, TypeError),
    ],
)
def test_the_functions_refuse_what_they_cannot_use(translate, arguments, error) -> None:
    good = {"event": REQUEST, "service": "shop", "time": NOW, "level": logging.INFO}
    assert translate(**good)

    call = {**good, **arguments}
    with pytest.raises(error):
        translate(call.pop("event"), **call)


# --- sealed events ----------------------------------------------------------------------------

FORMATTERS = pytest.mark.parametrize("formatter", [OCSFFormatter, ECSFormatter])


def written_by(formatter: type, *events: Mapping[str, object]) -> list[str]:
    sealer = AuditSealer(KEY)
    return [formatter(service="shop").format(record(line(event, sealer))) for event in events]


@FORMATTERS
def test_a_sealed_log_verifies_in_either_form(formatter: type, tmp_path: Path, monkeypatch) -> None:
    lines = written_by(formatter, *EVENTS.values())

    report = verify_audit_log(lines, KEY)

    assert report.ok and report.verified == len(EVENTS)
    log = tmp_path / "audit.log"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    monkeypatch.setenv("SESSION_ARMOR_AUDIT_SIGNING_KEY", KEY)
    assert verify([str(log), "--from-start"]) == 0


def test_a_sealed_event_has_a_number_and_an_identifier_of_its_own() -> None:
    sealer = AuditSealer(KEY)
    texts = [line(REQUEST, sealer) for _ in range(2)]
    events = [json.loads(OCSFFormatter(service="shop").format(record(text))) for text in texts]
    documents = [json.loads(ECSFormatter(service="shop").format(record(text))) for text in texts]

    for number, (event, document) in enumerate(zip(events, documents, strict=True), start=1):
        assert ocsf_problems(event) == ecs_problems(document) == []
        assert event["metadata"]["sequence"] == document["event"]["sequence"] == number
        assert event["metadata"]["original_event_uid"] == f"{sealer.chain}:{number}"
        assert document["event"]["id"] == f"{sealer.chain}:{number}"
        assert event["raw_data"] == document["event"]["original"] == texts[number - 1]
        assert "unmapped" not in event and "mac" not in document["session_armor"]


@FORMATTERS
def test_the_line_of_a_sealed_event_is_kept_as_it_was_written(formatter: type) -> None:
    sealed = AuditSealer(KEY).seal(EVENTS["stolen"])
    text = "AUDIT_DENIED " + json.dumps(sealed)  # with spaces, and in another order

    written = json.loads(formatter(service="shop").format(record(text)))

    assert text in (written.get("raw_data"), written.get("event", {}).get("original"))


def test_an_unsealed_event_has_no_second_copy() -> None:
    assert "raw_data" not in ocsf(REQUEST) and "original" not in ecs(REQUEST)["event"]


@FORMATTERS
def test_a_changed_removed_or_repeated_event_is_found(formatter: type) -> None:
    lines = written_by(formatter, *[{**REQUEST, "path": f"/{number}"} for number in range(5)])

    changed = [*lines[:2], lines[2].replace(r"\"path\":\"/2\"", r"\"path\":\"/9\""), *lines[3:]]
    assert changed != lines
    assert verify_audit_log(changed, KEY).invalid == (3,)
    assert verify_audit_log([*lines[:2], *lines[3:]], KEY).gaps[0][0] == 3
    assert verify_audit_log([*lines, lines[1]], KEY).replayed == (6,)
    assert not verify_audit_log(lines, "x" * 32).ok


@FORMATTERS
@pytest.mark.parametrize("field", ["path", "ua", "uid", "tenant"])
def test_no_text_of_a_client_disturbs_the_check(formatter: type, field: str) -> None:
    """A visitor who asks for ``/AUDIT {...}`` must not make a line look altered."""

    forged = AuditSealer("another key, " * 4)
    texts = [
        line(EVENTS["ended"]),
        "/" + line(EVENTS["ended"]),
        line(EVENTS["ended"], forged),
        'AUDIT {"event":',
        '{"chain":"0","seq":1,"mac":"0"}',
        json.dumps({"raw_data": line(EVENTS["ended"])}),
    ]
    lines = written_by(formatter, *[{**REQUEST, field: text} for text in texts])

    report = verify_audit_log(lines, KEY)

    assert report.ok and report.verified == len(texts)


@FORMATTERS
def test_a_second_event_in_the_message_is_found(formatter: type) -> None:
    (text,) = written_by(formatter, REQUEST)
    document = json.loads(text)

    document["message"] = line({**REQUEST, "status": 500})
    assert verify_audit_log([json.dumps(document)], KEY).invalid == (1,)
    document["message"] = "anything else"
    assert verify_audit_log([json.dumps(document)], KEY).ok


@FORMATTERS
def test_a_translated_event_inside_a_shippers_record_verifies(formatter: type) -> None:
    lines = written_by(formatter, {**REQUEST, "path": "/" + line(EVENTS["ended"])}, REQUEST)

    wrapped = [json.dumps({"log": text, "stream": "stdout", "host": "web-1"}) for text in lines]
    stored = [json.dumps({"_index": "logs", "_source": json.loads(text)}) for text in lines]

    assert verify_audit_log(wrapped, KEY).verified == 2 and verify_audit_log(wrapped, KEY).ok
    assert verify_audit_log(stored, KEY).verified == 2 and verify_audit_log(stored, KEY).ok


@FORMATTERS
def test_a_translation_without_its_line_is_unsigned(formatter: type) -> None:
    (text,) = written_by(formatter, REQUEST)
    document = json.loads(text)
    if formatter is OCSFFormatter:
        document["raw_data"] = "gone"
    else:
        document["event"]["original"] = "gone"

    report = verify_audit_log([json.dumps(document)], KEY)

    assert (report.verified, report.unsigned, report.skipped) == (0, (1,), 0)
    assert parse_audit_line(json.dumps(document)) is None
    # Nor does it hide what another field holds.
    document["note"] = line(REQUEST, AuditSealer("another key, " * 4))
    assert verify_audit_log([json.dumps(document)], KEY).invalid == (1,)


@FORMATTERS
@pytest.mark.parametrize("name", EVENTS)
def test_an_event_forged_in_the_translated_form_is_unsigned(formatter: type, name: str) -> None:
    """Whoever can write to the log need not write an ``AUDIT`` line."""

    lines = written_by(formatter, REQUEST, REQUEST)
    forged = formatter(service="shop").format(record(line(EVENTS[name])))

    report = verify_audit_log([lines[0], forged, lines[1], json.dumps({"log": forged})], KEY)

    assert (report.verified, report.unsigned) == (2, (2, 4))


@FORMATTERS
def test_a_forged_event_that_names_no_event_is_unsigned(formatter: type) -> None:
    document = json.loads(formatter(service="shop").format(record(line(EVENTS["methods"]))))

    if formatter is OCSFFormatter:
        del document["metadata"]["event_code"]
    else:
        del document["event"]["action"]
    assert verify_audit_log([json.dumps(document)], KEY).unsigned == (1,)


@FORMATTERS
def test_other_records_of_the_formatter_are_no_audit_events(formatter: type) -> None:
    text = "Security audit failed while recording an ended session"
    try:
        raise RuntimeError("the store is gone")
    except RuntimeError as error:
        failure = (type(error), error, error.__traceback__)
    lines = [
        *written_by(formatter, REQUEST),
        formatter(service="shop").format(record(text, logging.CRITICAL, exc_info=failure)),
        formatter(service="shop").format(record("The log was rotated")),
    ]

    report = verify_audit_log(lines, KEY)

    assert report.ok and (report.verified, report.skipped) == (1, 2)
    unreadable = formatter(service="shop").format(record('AUDIT {"event":'))
    assert verify_audit_log([unreadable], KEY).invalid == (1,)


@FORMATTERS
def test_a_search_result_with_flat_names_verifies(formatter: type) -> None:
    """Elasticsearch returns fields as lists under names with dots."""

    def flat(value: object, prefix: str = "") -> Iterator[tuple[str, object]]:
        for name, item in value.items() if isinstance(value, dict) else ():
            if isinstance(item, dict):
                yield from flat(item, f"{prefix}{name}.")
            else:
                yield prefix + name, item if isinstance(item, list) else [item]

    (text,) = written_by(formatter, {**REQUEST, "path": "/" + line(EVENTS["ended"])})
    fields = dict(flat(json.loads(text)))

    assert verify_audit_log([json.dumps({"_id": "1", "fields": fields})], KEY).verified == 1
    del fields["raw_data" if formatter is OCSFFormatter else "event.original"]
    del fields["http_request.url.path" if formatter is OCSFFormatter else "url.path"]
    fields = {name: item for name, item in fields.items() if "AUDIT" not in json.dumps(item)}
    assert verify_audit_log([json.dumps({"_id": "1", "fields": fields})], KEY).unsigned == (1,)


def test_a_line_that_a_pipeline_moved_is_still_found() -> None:
    (text,) = written_by(OCSFFormatter, REQUEST)
    document = json.loads(text)
    moved = {"event": {"original": document.pop("raw_data")}, "ocsf": document}

    assert verify_audit_log([json.dumps(moved)], KEY).verified == 1


@pytest.mark.parametrize(
    "document",
    [
        {"metadata": {"product": {"name": "Another"}}, "raw_data": ""},
        {"event": {"module": "another", "original": ""}},
        {"metadata": "SessionArmor", "event": "session_armor", "raw_data": ""},
    ],
)
def test_only_our_own_translation_may_quote_a_second_event(document: dict) -> None:
    """In any other record two events that differ are as ambiguous as ever."""

    original = line(REQUEST, AuditSealer(KEY))
    if document.get("raw_data") == "":
        document = {**document, "raw_data": original}
    else:
        document = {"event": {**document["event"], "original": original}}

    assert verify_audit_log([json.dumps(document)], KEY).ok
    quoting = {**document, "path": line(EVENTS["ended"])}
    assert verify_audit_log([json.dumps(quoting)], KEY).invalid == (1,)


def test_a_stored_sealed_event_translates_into_one_that_verifies() -> None:
    parsed = parse_audit_line(line(REQUEST, AuditSealer(KEY)))
    assert parsed is not None

    lines = [json.dumps(ocsf(parsed)), json.dumps(ecs(parsed))]

    assert all(verify_audit_log([text], KEY).verified == 1 for text in lines)
    assert "mac" not in ocsf(parsed).get("unmapped", {})
