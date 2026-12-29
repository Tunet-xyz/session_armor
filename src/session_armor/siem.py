"""Write audit events in the two forms security tools read: OCSF and ECS.

SessionArmor writes an audit event as ``AUDIT`` and a JSON object with names of
its own. A SIEM can store such a line, but its rules, dashboards and joins are
written for a common schema. Each formatter here writes the events in one:

* :class:`OCSFFormatter`: the Open Cybersecurity Schema Framework.
* :class:`ECSFormatter`: the Elastic Common Schema.

They are formatters of the standard ``logging`` module, for the handler of the
audit logger, and need no other package::

    LOGGING = {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "siem": {"()": "session_armor.siem.OCSFFormatter", "service": "shop"},
        },
        "handlers": {
            "siem": {"class": "logging.StreamHandler", "formatter": "siem"},
        },
        "loggers": {
            "security.audit": {"handlers": ["siem"], "level": "INFO", "propagate": False},
        },
    }

No field with a value is left out: one the schema has no place for is under
``unmapped`` (OCSF) or ``session_armor`` (ECS), with its own name.

An event that was sealed (``SESSION_ARMOR_AUDIT_SIGNING_KEY``) keeps its own
line, whole, in ``raw_data`` (OCSF) or ``event.original`` (ECS), and
``python -m session_armor.verify_audit`` verifies it there. The seal covers
that line. It does not cover the fields around it, which are a translation.
"""

from __future__ import annotations

import json
import logging
import math
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import NamedTuple

from . import __version__
from .audit_integrity import SEAL_FIELDS, _is_sealed, _object_at
from .exceptions import SessionConfigurationError

__all__ = [
    "ECS_VERSION",
    "OCSF_VERSION",
    "ECSFormatter",
    "OCSFFormatter",
    "to_ecs",
    "to_ocsf",
]

#: The version of the Open Cybersecurity Schema Framework the events follow.
OCSF_VERSION = "1.10.0"
#: The version of the Elastic Common Schema the events follow.
ECS_VERSION = "9.5.0"

PRODUCT = "SessionArmor"
VENDOR = "Tunet"
NAMESPACE = "session_armor"

# The audit logger's own lines begin with the marker. A marker further on in a
# line is text that some other logger quotes, such as a requested path.
_LINE = re.compile(r"AUDIT(?:_DENIED)? (?=\{)")
_TIMEOUTS = frozenset({"idle_timeout", "absolute_timeout"})
_UNREADABLE = "An audit event could not be translated."


class _Class(NamedTuple):
    """An OCSF event class."""

    uid: int
    name: str
    category_uid: int
    category_name: str


_AUTHENTICATION = _Class(3002, "Authentication", 3, "Identity & Access Management")
_HTTP_ACTIVITY = _Class(4002, "HTTP Activity", 4, "Network Activity")
_API_ACTIVITY = _Class(6003, "API Activity", 6, "Application Activity")
_APPLICATION_ERROR = _Class(6008, "Application Error", 6, "Application Activity")
_BASE_EVENT = _Class(0, "Base Event", 0, "Uncategorized")

_SUCCESS: dict[str, object] = {"status_id": 1, "status": "Success"}
_FAILURE: dict[str, object] = {"status_id": 2, "status": "Failure"}
# What the check that wrote the event did about it.
_REVOKED: dict[str, object] = {
    "action_id": 2,
    "action": "Denied",
    "disposition_id": 24,
    "disposition": "Access Revoked",
}
_BLOCKED: dict[str, object] = {
    "action_id": 2,
    "action": "Denied",
    "disposition_id": 2,
    "disposition": "Blocked",
}
_UNAUTHORIZED: dict[str, object] = {
    "action_id": 2,
    "action": "Denied",
    "disposition_id": 26,
    "disposition": "Unauthorized",
}
_DETECTED: dict[str, object] = {
    "action_id": 3,
    "action": "Observed",
    "disposition_id": 15,
    "disposition": "Detected",
}

# OCSF knows more methods, those of WebDAV among them. They count as "Other"
# with their own name, as does whatever else a client sends.
_HTTP_METHODS = {
    "CONNECT": 1,
    "DELETE": 2,
    "GET": 3,
    "HEAD": 4,
    "OPTIONS": 5,
    "POST": 6,
    "PUT": 7,
    "TRACE": 8,
    "PATCH": 9,
}

# Method names are the application's own. These are the ones of RFC 8176 and
# those the allauth integration writes that OCSF has a number for.
# The "nosec" line holds method names, which a linter reads as credentials.
_FACTORS = {
    "sms": (1, "SMS"),
    "kba": (2, "Security Question"),
    "tel": (3, "Phone Call"),
    "face": (4, "Biometric"),
    "fpt": (4, "Biometric"),
    "iris": (4, "Biometric"),
    "retina": (4, "Biometric"),
    "vbm": (4, "Biometric"),
    "push": (5, "Push Notification"),
    "hwk": (6, "Hardware Token"),
    "sc": (6, "Hardware Token"),
    "otp": (7, "OTP"),
    "totp": (7, "OTP"),
    "hotp": (7, "OTP"),
    "email": (8, "Email"),
    "u2f": (9, "U2F"),
    "webauthn": (10, "WebAuthn"),
    "passkey": (10, "WebAuthn"),
    "pwd": (11, "Password"),  # nosec B105
    "password": (11, "Password"),  # nosec B105
}

# ECS: the categories and the type of each event, and its outcome if it has one.
# The status of a request decides its outcome.
_ECS_EVENTS: dict[str, tuple[tuple[str, ...], str, str | None]] = {
    "session.established": (("authentication", "session"), "start", "success"),
    "session.refused": (("authentication", "session"), "start", "failure"),
    "session.terminated": (("session",), "end", None),
    "session.ended": (("session",), "end", None),
    "session.connection_closed": (("session",), "info", None),
    "session.connection_refused": (("session",), "info", "failure"),
    "session.binding_changed": (("session",), "info", None),
    "session.store_leaked": (("intrusion_detection",), "denied", "failure"),
    "session.provider_signal": (("session",), "info", None),
    "session.authentication_recorded": (("authentication",), "info", "success"),
    "session.impersonation_started": (("session",), "start", "success"),
    "session.impersonation_ended": (("session",), "end", None),
    "session.impersonation_failed": (("session",), "end", "failure"),
    "request.completed": (("web",), "access", None),
    "request.failed": (("web",), "error", None),
}
# Events that no mistake of a user, a browser or a network causes.
_ALERTS = frozenset({"session.store_leaked"})


def _text(value: object) -> str | None:
    """A name or an identifier as text. An application may use whole numbers."""

    if isinstance(value, str):
        return value or None
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


class _Event:
    """A native event while it is translated.

    A field that is taken has found its place in the schema. What is left when
    the translation is done goes to ``unmapped`` or ``session_armor``: a field
    with a value of a kind the schema does not accept is left as well.
    """

    def __init__(self, event: Mapping[str, object]) -> None:
        self.sealed = _is_sealed(event)
        self.left = {
            name: value
            for name, value in event.items()
            if value not in (None, "") and not (self.sealed and name in SEAL_FIELDS)
        }
        self.message = _message(event)
        self.name = self.text("event")
        self.chain = str(event["chain"]) if self.sealed else None
        self.sequence = event["seq"] if self.sealed else None

    def text(self, name: str) -> str | None:
        found = _text(self.left.get(name))
        if found is not None:
            del self.left[name]
        return found

    def number(self, name: str) -> int | None:
        found = self.left.get(name)
        if isinstance(found, bool) or not isinstance(found, int) or found < 0:
            return None
        del self.left[name]
        return found

    def names(self, name: str) -> list[str]:
        """The names in a list. The list stays: a schema has its own words for them."""

        found = self.left.get(name)
        return [item for item in found if isinstance(item, str)] if isinstance(found, list) else []


def _message(event: Mapping[str, object]) -> str:
    """One line for a person: which event, and what it is about."""

    name = _text(event.get("event")) or "audit event"
    about: list[str | None]
    if name in ("request.completed", "request.failed"):
        outcome = _text(event.get("error_type")) or _text(event.get("status"))
        about = [_text(event.get("method")), _text(event.get("path")), outcome]
        detail = " ".join(part for part in about if part)
    else:
        about = [_text(event.get(field)) for field in ("reason", "why", "type")]
        listed = event.get("factors") or event.get("methods")
        if isinstance(listed, list):
            about.append(", ".join(item for item in listed if isinstance(item, str)))
        detail = next((part for part in about if part), "")
    return f"{name}: {detail}" if detail else name


def _without_nothing(fields: Mapping[str, object]) -> dict[str, object]:
    return {name: value for name, value in fields.items() if value not in (None, {}, [])}


# ---------------------------------------------------------------- OCSF ----


def _of_class(kind: _Class, activity_id: int, activity: str) -> dict[str, object]:
    return {
        "category_uid": kind.category_uid,
        "category_name": kind.category_name,
        "class_uid": kind.uid,
        "class_name": kind.name,
        "activity_id": activity_id,
        "activity_name": activity,
        "type_uid": kind.uid * 100 + activity_id,
        "type_name": f"{kind.name}: {activity}",
    }


def _actor(identifier: str | None, session: str | None = None) -> dict[str, object]:
    """Who acted, and in which session of theirs."""

    return _without_nothing(
        {
            "user": None if identifier is None else {"uid": identifier},
            "session": None if session is None else {"uid": session},
        }
    )


def _factor(method: str) -> dict[str, object]:
    number, name = _FACTORS.get(method, (99, method))
    return {"factor_type_id": number, "factor_type": name}


def _factors(event: _Event) -> dict[str, object]:
    methods = event.names("methods")
    return {
        "auth_factors": [_factor(method) for method in methods if method != "mfa"],
        # "mfa" says that there was more than one, not which.
        "is_mfa": True if "mfa" in methods else None,
    }


def _endpoint(event: _Event) -> dict[str, object] | None:
    # The keyed hash of the address: it identifies the endpoint to whoever
    # holds the key, and is no address.
    address = event.text("ip_hash")
    return None if address is None else {"uid": address}


def _authentication(event: _Event, service: str) -> dict[str, object]:
    """An event about a user's session."""

    name = str(event.name)
    activity = (2, "Logoff")
    outcome: dict[str, object] = _SUCCESS
    control: dict[str, object] = {}
    more: dict[str, object] = {}
    detail, uid = event.text("reason"), event.text("uid")
    # The class needs a user. One that is known has a "uid", never a name.
    user = {"name": "unknown"} if uid is None else {"uid": uid}
    actor = _actor(event.text("actor"), event.text("actor_sid"))
    if name in ("session.established", "session.refused"):
        activity, more = (1, "Logon"), _factors(event)
        issuer = event.text("issuer")
        if issuer is not None:
            # The user acts, unless the event names somebody else.
            actor = {"user": user, **actor, "idp": {"uid": issuer, "issuer": issuer}}
        if name == "session.refused":
            outcome, control = _FAILURE, _BLOCKED
    elif name == "session.terminated":
        control = {} if detail in _TIMEOUTS else _REVOKED
    elif name in ("session.impersonation_started", "session.impersonation_failed"):
        activity = (7, "Account Switch")
        more = {"account_switch_type_id": 2, "account_switch_type": "Impersonate"}
        if name == "session.impersonation_failed":
            outcome, control = _FAILURE, _BLOCKED
    elif name == "session.connection_closed":
        # The session is over already. Its end is an event of its own, or a timeout.
        activity = (99, "Connection Closed")
        control = {} if detail in _TIMEOUTS else _REVOKED
    elif name == "session.connection_refused":
        # Nothing ended: the session may be a good one, asked for by another site.
        activity, outcome = (99, "Connection Refused"), _FAILURE
        control = {} if detail in _TIMEOUTS else _BLOCKED
    elif name == "session.binding_changed":
        activity, outcome, control = (99, "Binding Changed"), {}, _DETECTED
    elif name == "session.store_leaked":
        # Somebody tried to get in as this user, with what the store has.
        activity, outcome, control = (1, "Logon"), _FAILURE, _BLOCKED
    elif name == "session.authentication_recorded":
        activity, more = (99, "Authentication Recorded"), _factors(event)
    expires_at = event.number("expires_at")
    return {
        **_of_class(_AUTHENTICATION, *activity),
        **outcome,
        "status_detail": detail,
        **control,
        "is_alert": True if name in _ALERTS else None,
        "user": user,
        "actor": actor,
        "session": _without_nothing(
            {
                "uid": event.text("sid"),
                "expiration_time": None if expires_at is None else expires_at * 1000,
            }
        ),
        "service": {"name": service},
        "src_endpoint": _endpoint(event),
        "http_request": _without_nothing({"uid": event.text("rid")}),
        **more,
    }


def _provider_signal(event: _Event, service: str) -> dict[str, object] | None:
    """An identity provider told the application to sign users out. The event
    names no user, so it is not one of authentication: the provider called."""

    operation, issuer = _text(event.left.get("type")), _text(event.left.get("issuer"))
    if operation is None or issuer is None:
        return None
    del event.left["type"], event.left["issuer"]
    return {
        **_of_class(_API_ACTIVITY, 4, "Delete"),
        **_SUCCESS,
        "actor": {
            "user": {"uid": issuer, "type_id": 4, "type": "Service"},
            "idp": {"uid": issuer, "issuer": issuer},
        },
        "api": {"operation": operation, "service": {"name": service}},
        "src_endpoint": {"svc_name": issuer},
    }


def _request(event: _Event, service: str) -> dict[str, object] | None:
    status = event.number("status")
    if status is None:
        return None
    method = _text(event.left.get("method"))
    known = method in _HTTP_METHODS
    if known:
        del event.left["method"]
    path = event.text("path")
    # An impersonated session: the request was made by its actor, and the
    # user in whose place it was made stays in "unmapped".
    who = event.text("actor") or event.text("uid")
    return {
        **_of_class(
            _HTTP_ACTIVITY,
            _HTTP_METHODS.get(str(method), 99),
            str(method).capitalize() if known else method or "Other",
        ),
        **(_SUCCESS if status < 400 else _FAILURE),
        "status_code": str(status),
        "status_detail": event.text("error_type"),
        **(_UNAUTHORIZED if status in (401, 403) else {}),
        "actor": _actor(who, event.text("sid")),
        "app_name": service,
        "http_request": _without_nothing(
            {
                "uid": event.text("rid"),
                "http_method": method if known else None,
                "url": None if path is None else {"path": path},
                "user_agent": event.text("ua"),
            }
        ),
        "http_response": _without_nothing({"code": status, "latency": event.number("duration_ms")}),
        "src_endpoint": _endpoint(event),
    }


_OCSF_EVENTS = {
    **dict.fromkeys(
        (
            "session.established",
            "session.refused",
            "session.terminated",
            "session.ended",
            "session.connection_closed",
            "session.connection_refused",
            "session.binding_changed",
            "session.store_leaked",
            "session.authentication_recorded",
            "session.impersonation_started",
            "session.impersonation_ended",
            "session.impersonation_failed",
        ),
        _authentication,
    ),
    "session.provider_signal": _provider_signal,
    "request.completed": _request,
    "request.failed": _request,
}


def _severity(level: int) -> dict[str, object]:
    """OCSF's own words: "Low" is "the user decides if action is needed",
    "Medium" is "action is required but the situation is not serious at this
    time", and "High" is "action is required immediately"."""

    if level >= logging.CRITICAL:
        return {"severity_id": 4, "severity": "High"}
    if level >= logging.ERROR:
        return {"severity_id": 3, "severity": "Medium"}
    if level >= logging.WARNING:
        return {"severity_id": 2, "severity": "Low"}
    return {"severity_id": 1, "severity": "Informational"}


def _ocsf(
    body: Mapping[str, object],
    *,
    message: str,
    service: str,
    time: float,
    level: int,
    logger: str | None = None,
    original: str | None = None,
    metadata: Mapping[str, object] | None = None,
    unmapped: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """A whole OCSF event around the fields of its class."""

    profiles = []
    if "actor" in body and body["class_uid"] == _HTTP_ACTIVITY.uid and body["actor"]:
        profiles.append("host")
    if "action_id" in body:
        profiles.append("security_control")
    return _without_nothing(
        {
            "time": int(time * 1000),
            "message": message,
            **_severity(level),
            **body,
            "metadata": _without_nothing(
                {
                    "version": OCSF_VERSION,
                    "product": {"name": PRODUCT, "vendor_name": VENDOR, "version": __version__},
                    "profiles": profiles,
                    "source": service,
                    "log_name": logger,
                    "log_level": logging.getLevelName(level),
                    **(metadata or {}),
                }
            ),
            "raw_data": original,
            "unmapped": dict(unmapped or {}),
        }
    )


def _ocsf_event(
    event: Mapping[str, object],
    *,
    service: str,
    time: float,
    level: int,
    logger: str | None = None,
    line: str | None = None,
) -> dict[str, object]:
    native = _Event(event)
    translate = _OCSF_EVENTS.get(native.name or "")
    body = None if translate is None else translate(native, service)
    if body is None:
        # An event of the application's own, of a later version, or without
        # what its class requires.
        body = _of_class(_BASE_EVENT, 99, native.name or "Other")
    # session.provider_signal and the session.ended events it caused.
    ordered = native.name in ("session.provider_signal", "session.ended")
    truncated = native.left.get("truncated") is True
    if truncated:
        del native.left["truncated"]
    return _ocsf(
        body,
        message=native.message,
        service=service,
        time=time,
        level=level,
        logger=logger,
        original=_original(event, line) if native.sealed else None,
        metadata={
            "event_code": native.name,
            "correlation_uid": native.text("signal") if ordered else None,
            "sequence": native.sequence,
            "original_event_uid": _event_id(native),
            "is_truncated": truncated or None,
        },
        unmapped=native.left,
    )


# ----------------------------------------------------------------- ECS ----


def _ecs(
    fields: Mapping[str, object],
    *,
    message: str,
    service: str,
    time: float,
    level: int,
    logger: str | None = None,
) -> dict[str, object]:
    """A whole ECS event. The first three fields are the ones a person reads."""

    moment = datetime.fromtimestamp(time, tz=timezone.utc)
    return _without_nothing(
        {
            "@timestamp": moment.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "log": _without_nothing(
                {"level": logging.getLevelName(level).lower(), "logger": logger}
            ),
            "message": message,
            "ecs": {"version": ECS_VERSION},
            "service": {"name": service},
            **fields,
        }
    )


def _ecs_people(event: _Event) -> dict[str, object]:
    """Who acted, and whose account it was done with."""

    user, actor = event.text("uid"), event.text("actor")
    acting = user if actor is None else actor
    # The address is known by its keyed hash alone. ECS has no field for one,
    # and "related.hash" is where a search for any hash looks.
    address = _text(event.left.get("ip_hash"))
    return {
        "user": _without_nothing(
            {"id": acting, "effective": {"id": user} if user and actor is not None else None}
        ),
        "related": _without_nothing(
            {
                "user": sorted({name for name in (user, actor) if name is not None}),
                "hash": None if address is None else [address],
            }
        ),
    }


def _ecs_request(event: _Event) -> tuple[dict[str, object], dict[str, object]]:
    """What a request adds to ``event``, and the fields it has of its own."""

    status, duration = event.number("status"), event.number("duration_ms")
    path, agent, error = event.text("path"), event.text("ua"), event.text("error_type")
    more: dict[str, object] = {} if duration is None else {"duration": duration * 1_000_000}
    if status is not None:
        more["outcome"] = "success" if status < 400 else "failure"
    return more, {
        "http": _without_nothing(
            {
                "request": _without_nothing(
                    {"id": event.text("rid"), "method": event.text("method")}
                ),
                "response": None if status is None else {"status_code": status},
            }
        ),
        "url": None if path is None else {"path": path},
        "user_agent": None if agent is None else {"original": agent},
        "error": None if error is None else {"type": error},
    }


def _ecs_event(
    event: Mapping[str, object],
    *,
    service: str,
    time: float,
    level: int,
    logger: str | None = None,
    line: str | None = None,
) -> dict[str, object]:
    native = _Event(event)
    about: dict[str, object] = {}
    fields: dict[str, object] = {}
    # Any other event is the application's own, or of a later version. What
    # its fields mean is not known here, so they keep their names.
    if native.name in _ECS_EVENTS:
        categories, kind, outcome = _ECS_EVENTS[native.name]
        if native.name == "session.established" and native.left.get("first_use") is True:
            # A request bound the session. Nobody signed in with it.
            categories = ("session",)
        about = {"category": list(categories), "type": [kind], "outcome": outcome}
        fields = _ecs_people(native)
        if categories == ("web",):
            more, own = _ecs_request(native)
            about, fields = {**about, **more}, {**fields, **own}
        else:
            about["reason"] = native.text("reason") or native.text("why")
            request = native.text("rid")
            fields["http"] = None if request is None else {"request": {"id": request}}
    return _ecs(
        {
            "event": _without_nothing(
                {
                    "kind": "alert" if native.name in _ALERTS else "event",
                    "action": native.name,
                    **about,
                    "module": NAMESPACE,
                    "dataset": f"{NAMESPACE}.audit",
                    "severity": level,
                    "id": _event_id(native),
                    "sequence": native.sequence,
                    "original": _original(event, line) if native.sealed else None,
                }
            ),
            **fields,
            NAMESPACE: native.left,
        },
        message=native.message,
        service=service,
        time=time,
        level=level,
        logger=logger,
    )


# ---------------------------------------------------------------- both ----


def _event_id(event: _Event) -> str | None:
    """A sealed event's chain and number, which no other event has."""

    return f"{event.chain}:{event.sequence}" if event.sealed else None


def _original(event: Mapping[str, object], line: str | None) -> str:
    """The line of a sealed event, or one that verifies just as well."""

    return f"AUDIT {_compact(event, sort_keys=True)}" if line is None else line


def _compact(document: Mapping[str, object], *, sort_keys: bool = False) -> str:
    return json.dumps(
        document, allow_nan=False, ensure_ascii=True, separators=(",", ":"), sort_keys=sort_keys
    )


def _service_name(service: object) -> str:
    if not isinstance(service, str) or not service.strip():
        raise SessionConfigurationError("service must be the application's name, a string.")
    return service


def _checked(event: object, service: object, time: object, level: object) -> float:
    if not isinstance(event, Mapping):
        raise TypeError("event must be the mapping parse_audit_line() returns.")
    _service_name(service)
    if isinstance(level, bool) or not isinstance(level, int):
        raise TypeError("level must be a logging level such as logging.WARNING.")
    if isinstance(time, bool) or not isinstance(time, int | float) or not math.isfinite(time):
        raise TypeError("time must be a number of seconds since the epoch.")
    return float(time)


def to_ocsf(
    event: Mapping[str, object], *, service: str, time: float, level: int = logging.INFO
) -> dict[str, object]:
    """One audit event as an OCSF event.

    For a pipeline that reads stored lines; an application uses
    :class:`OCSFFormatter`. ``event`` is what
    :func:`session_armor.parse_audit_line` returns, ``service`` the
    application's name, ``time`` when the event was written, in seconds since
    the epoch, and ``level`` the logging level it was written at, which
    becomes the severity.
    """

    moment = _checked(event, service, time, level)
    return _ocsf_event(event, service=service, time=moment, level=level)


def to_ecs(
    event: Mapping[str, object], *, service: str, time: float, level: int = logging.INFO
) -> dict[str, object]:
    """One audit event as an ECS event. The arguments are those of :func:`to_ocsf`."""

    moment = _checked(event, service, time, level)
    return _ecs_event(event, service=service, time=moment, level=level)


class _EventFormatter(logging.Formatter):
    """What the two formatters share: a record in, one line of JSON out."""

    def __init__(self, *, service: str) -> None:
        super().__init__()
        self.service = _service_name(service)

    def format(self, record: logging.LogRecord) -> str:
        """The record as one line of JSON.

        A record is never lost to its translation. Whatever goes wrong, the
        result is an event that says so and holds the original text.
        """

        line = record.getMessage()
        try:
            return _compact(self.document(record))
        except Exception:
            return _compact(self._unreadable(record, line))

    def document(self, record: logging.LogRecord) -> dict[str, object]:
        """The event as a dictionary. Override it to add fields of your own."""

        line = record.getMessage()
        marker = _LINE.match(line)
        if marker is None:
            return self._plain(record, line)
        event = _object_at(line, marker.end())
        if event is None:
            raise ValueError("The audit line holds no JSON object that can be read.")
        return self._event(record, event, line)

    def _event(
        self, record: logging.LogRecord, event: Mapping[str, object], line: str
    ) -> dict[str, object]:
        raise NotImplementedError

    def _plain(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        raise NotImplementedError

    def _unreadable(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        raise NotImplementedError


class OCSFFormatter(_EventFormatter):
    """Write each record of the audit logger as an OCSF event.

    ``service`` is the name of the application, for a SIEM that receives the
    events of several. In ``dictConfig`` use the ``()`` key::

        "siem": {"()": "session_armor.siem.OCSFFormatter", "service": "shop"}

    A record that is not an audit event, such as the critical one that says an
    event could not be recorded, becomes an Application Error or a Base Event
    with its text and traceback. To add fields to every event, override
    :meth:`document`.
    """

    def _event(
        self, record: logging.LogRecord, event: Mapping[str, object], line: str
    ) -> dict[str, object]:
        return _ocsf_event(
            event,
            service=self.service,
            time=record.created,
            level=record.levelno,
            logger=record.name,
            line=line,
        )

    def _plain(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        text = super(_EventFormatter, self).format(record)
        failed = record.levelno >= logging.ERROR
        return _ocsf(
            {**_of_class(_APPLICATION_ERROR, 1, "General Error"), **_FAILURE}
            if failed
            else _of_class(_BASE_EVENT, 0, "Unknown"),
            message=line,
            service=self.service,
            time=record.created,
            level=record.levelno,
            logger=record.name,
            # With the traceback, if there is one.
            original=None if text == line else text,
        )

    def _unreadable(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        event = _ocsf(
            {**_of_class(_APPLICATION_ERROR, 2, "Translation Error"), **_FAILURE},
            message=_UNREADABLE,
            service=self.service,
            time=record.created,
            level=record.levelno,
            logger=record.name,
            original=line,
        )
        # Whatever the line was logged at, someone has to look at this.
        return {**event, **_severity(max(record.levelno, logging.ERROR))}


class ECSFormatter(_EventFormatter):
    """Write each record of the audit logger as an ECS event.

    ``service`` is the name of the application, for a SIEM that receives the
    events of several. In ``dictConfig`` use the ``()`` key::

        "siem": {"()": "session_armor.siem.ECSFormatter", "service": "shop"}

    A record that is not an audit event, such as the critical one that says an
    event could not be recorded, keeps its text and traceback. To add fields to
    every event, override :meth:`document`.
    """

    def _event(
        self, record: logging.LogRecord, event: Mapping[str, object], line: str
    ) -> dict[str, object]:
        return _ecs_event(
            event,
            service=self.service,
            time=record.created,
            level=record.levelno,
            logger=record.name,
            line=line,
        )

    def _plain(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        text = super(_EventFormatter, self).format(record)
        error: dict[str, object] = {}
        if record.exc_info and record.exc_info[0] is not None:
            error = {"type": record.exc_info[0].__name__, "message": str(record.exc_info[1])}
        if text != line:
            error["stack_trace"] = text
        return self._around(record, line, {"kind": "event"}, error)

    def _unreadable(self, record: logging.LogRecord, line: str) -> dict[str, object]:
        # ECS: "an error occurred during the ingestion of this event, and
        # event data may be missing, inconsistent, or incorrect".
        event = {"kind": "pipeline_error", "original": line}
        return self._around(record, _UNREADABLE, event, {"message": _UNREADABLE})

    def _around(
        self,
        record: logging.LogRecord,
        message: str,
        event: Mapping[str, object],
        error: Mapping[str, object],
    ) -> dict[str, object]:
        return _ecs(
            {
                "event": {
                    **event,
                    "module": NAMESPACE,
                    "dataset": f"{NAMESPACE}.audit",
                    "severity": record.levelno,
                },
                "error": dict(error),
            },
            message=message,
            service=self.service,
            time=record.created,
            level=record.levelno,
            logger=record.name,
        )
