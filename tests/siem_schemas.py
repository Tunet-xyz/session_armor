"""What OCSF 1.10.0 and ECS 9.5.0 say about the attributes the events use.

Only the attributes ``session_armor.siem`` writes are listed. Any other one is
reported, so whoever adds one looks it up first:

* https://schema.ocsf.io/1.10.0/ (its JSON Schemas are at
  https://schema.ocsf.io/schema/1.10.0/classes/authentication?profiles=host,security_control)
* https://www.elastic.co/docs/reference/ecs/ecs-field-reference
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from typing import Any

# A type is str, int, bool, the name of another object, or a list of one of
# these for an array. "!" marks an attribute the schema requires.
OBJECTS: dict[str, dict[str, Any]] = {
    "metadata": {
        "version!": str,
        "product!": "product",
        "profiles": [str],
        "source": str,
        "log_name": str,
        "log_level": str,
        "event_code": str,
        "correlation_uid": str,
        "sequence": int,
        "original_event_uid": str,
        "is_truncated": bool,
    },
    "product": {"name": str, "vendor_name": str, "version": str},
    "user": {"uid": str, "name": str, "type_id": int, "type": str},
    "actor": {"user": "user", "idp": "idp", "session": "session"},
    "idp": {"uid": str, "issuer": str},
    "session": {"uid": str, "expiration_time": int},
    "service": {"name": str},
    "network_endpoint": {"uid": str, "svc_name": str},
    "auth_factor": {"factor_type_id!": int, "factor_type": str},
    "api": {"operation!": str, "service": "service"},
    "http_request": {"uid": str, "http_method": str, "url": "url", "user_agent": str},
    "http_response": {"code!": int, "latency": int},
    "url": {"path": str},
}
#: Objects of which at least one of these attributes must be present.
NEEDS_ONE = {
    "product": {"name"},
    "user": {"uid", "name"},
    "actor": {"user", "session"},
    "idp": {"uid"},
    "service": {"name"},
    "network_endpoint": {"uid", "svc_name"},
    "url": {"path"},
}
SECURITY_CONTROL = {
    "action_id": int,
    "action": str,
    "disposition_id": int,
    "disposition": str,
    "is_alert": bool,
}
COMMON = {
    "time!": int,
    "message": str,
    "severity_id!": int,
    "severity": str,
    "category_uid!": int,
    "category_name": str,
    "class_uid!": int,
    "class_name": str,
    "activity_id!": int,
    "activity_name": str,
    "type_uid!": int,
    "type_name": str,
    "status_id": int,
    "status": str,
    "status_code": str,
    "status_detail": str,
    "metadata!": "metadata",
    "raw_data": str,
    "unmapped": dict,
    **SECURITY_CONTROL,
}
CLASSES: dict[int, dict[str, Any]] = {
    0: {**COMMON},
    3002: {
        **COMMON,
        "user!": "user",
        "actor": "actor",
        "session": "session",
        "service!": "service",
        "src_endpoint": "network_endpoint",
        "http_request": "http_request",
        "auth_factors": ["auth_factor"],
        "is_mfa": bool,
        "account_switch_type_id": int,
        "account_switch_type": str,
    },
    4002: {
        **COMMON,
        "actor": "actor",
        "app_name": str,
        "http_request!": "http_request",
        "http_response": "http_response",
        "src_endpoint": "network_endpoint",
    },
    6003: {
        **COMMON,
        "actor!": "actor",
        "api!": "api",
        "src_endpoint!": "network_endpoint",
    },
    6008: {**COMMON},
}
#: Category, class name and activities of each class. 99 has a name of its own.
NAMES: dict[int, tuple[int, str, str, dict[int, str]]] = {
    0: (0, "Uncategorized", "Base Event", {0: "Unknown"}),
    3002: (
        3,
        "Identity & Access Management",
        "Authentication",
        {1: "Logon", 2: "Logoff", 7: "Account Switch"},
    ),
    4002: (
        4,
        "Network Activity",
        "HTTP Activity",
        {
            1: "Connect",
            2: "Delete",
            3: "Get",
            4: "Head",
            5: "Options",
            6: "Post",
            7: "Put",
            8: "Trace",
            9: "Patch",
        },
    ),
    6003: (
        6,
        "Application Activity",
        "API Activity",
        {1: "Create", 2: "Read", 3: "Update", 4: "Delete", 5: "List"},
    ),
    6008: (
        6,
        "Application Activity",
        "Application Error",
        {1: "General Error", 2: "Translation Error"},
    ),
}
#: What a number is called: the attribute beside it holds the name.
CAPTIONS = {
    ("severity_id", "severity"): {1: "Informational", 2: "Low", 3: "Medium", 4: "High"},
    ("status_id", "status"): {1: "Success", 2: "Failure"},
    ("action_id", "action"): {1: "Allowed", 2: "Denied", 3: "Observed"},
    ("disposition_id", "disposition"): {
        1: "Allowed",
        2: "Blocked",
        15: "Detected",
        24: "Access Revoked",
        26: "Unauthorized",
    },
    ("account_switch_type_id", "account_switch_type"): {2: "Impersonate"},
    ("factor_type_id", "factor_type"): {
        1: "SMS",
        2: "Security Question",
        3: "Phone Call",
        4: "Biometric",
        5: "Push Notification",
        6: "Hardware Token",
        7: "OTP",
        8: "Email",
        9: "U2F",
        10: "WebAuthn",
        11: "Password",
    },
    ("type_id", "type"): {1: "User", 2: "Admin", 3: "System", 4: "Service"},
}
HTTP_METHODS = frozenset(
    {"CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"}
)


def _kind(value: object, expected: Any, where: str) -> Iterator[str]:
    if isinstance(expected, list):
        if not isinstance(value, list) or not value:
            yield f"{where}: not an array with something in it"
            return
        for item in value:
            yield from _kind(item, expected[0], where)
    elif isinstance(expected, str):
        yield from _object(value, OBJECTS[expected], where, NEEDS_ONE.get(expected))
    elif type(value) is not expected:
        yield f"{where}: {type(value).__name__} instead of {expected.__name__}"


def _object(
    value: object, attributes: Mapping[str, Any], where: str, needs_one: set[str] | None = None
) -> Iterator[str]:
    if not isinstance(value, dict):
        yield f"{where}: not an object"
        return
    types = {name.rstrip("!"): expected for name, expected in attributes.items()}
    for name in attributes:
        if name.endswith("!") and name[:-1] not in value:
            yield f"{where}.{name[:-1]}: required"
    if needs_one and not needs_one & value.keys():
        yield f"{where}: needs one of {sorted(needs_one)}"
    for name, item in value.items():
        if name not in types:
            yield f"{where}.{name}: not an attribute the tests know"
            continue
        yield from _kind(item, types[name], f"{where}.{name}")
    for (number, name), captions in CAPTIONS.items():
        found = value.get(number)
        if type(found) is int and number in types:
            if found != 99 and captions.get(found) != value.get(name):
                yield f"{where}.{number}: {found} is not called {value.get(name)!r}"
            if found == 99 and not value.get(name):
                yield f"{where}.{name}: 99 needs a name"


def ocsf_problems(event: dict[str, Any]) -> list[str]:
    """What is wrong with an event, by the rules of its OCSF class."""

    uid = event.get("class_uid")
    if type(uid) is not int or uid not in CLASSES:
        return [f"class_uid: {uid!r} is not a class the tests know"]
    problems = list(_object(event, CLASSES[uid], "event"))
    if problems:
        return problems
    category, category_name, class_name, activities = NAMES[uid]
    activity = event["activity_id"]
    if (event["category_uid"], event.get("category_name")) != (category, category_name):
        problems.append("category: not that of the class")
    if event.get("class_name") != class_name:
        problems.append("class_name: not that of the class")
    if event["type_uid"] != uid * 100 + activity:
        problems.append("type_uid: not class_uid * 100 + activity_id")
    if event.get("type_name") != f"{class_name}: {event.get('activity_name')}":
        problems.append("type_name: not the class and the activity")
    if activity != 99 and activities.get(activity) != event.get("activity_name"):
        problems.append(f"activity_id: {activity} is not called {event.get('activity_name')!r}")
    profiles = event["metadata"].get("profiles", [])
    if (event.keys() & SECURITY_CONTROL.keys() != set()) != ("security_control" in profiles):
        problems.append("profiles: security_control")
    if ("actor" in event and uid == 4002) != ("host" in profiles):
        problems.append("profiles: host")
    method = event.get("http_request", {}).get("http_method")
    if method is not None and method not in HTTP_METHODS:
        problems.append(f"http_method: {method!r} is not one OCSF knows")
    return problems


#: ECS: a list is an array. "date" is ISO 8601.
ECS_FIELDS: dict[str, Any] = {
    "@timestamp": "date",
    "ecs.version": str,
    "message": str,
    "log.level": str,
    "log.logger": str,
    "service.name": str,
    "event.kind": str,
    "event.category": [str],
    "event.type": [str],
    "event.outcome": str,
    "event.action": str,
    "event.reason": str,
    "event.module": str,
    "event.dataset": str,
    "event.severity": int,
    "event.duration": int,
    "event.id": str,
    "event.sequence": int,
    "event.original": str,
    "user.id": str,
    "user.effective.id": str,
    "related.user": [str],
    "related.hash": [str],
    "http.request.id": str,
    "http.request.method": str,
    "http.response.status_code": int,
    "url.path": str,
    "user_agent.original": str,
    "error.type": str,
    "error.message": str,
    "error.stack_trace": str,
}
#: The types ECS expects in each category.
ECS_TYPES = {
    "api": {
        "access",
        "admin",
        "allowed",
        "change",
        "creation",
        "deletion",
        "denied",
        "end",
        "info",
        "start",
        "user",
    },
    "authentication": {"start", "end", "info"},
    "intrusion_detection": {"allowed", "denied", "info"},
    "session": {"start", "end", "info"},
    "web": {"access", "error", "info"},
}
ECS_KINDS = {"alert", "event", "pipeline_error"}
ECS_OUTCOMES = {"failure", "success", "unknown"}
_DATE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")


def _leaves(document: dict[str, Any], prefix: str = "") -> Iterator[tuple[str, object]]:
    for name, value in document.items():
        if isinstance(value, dict) and value:
            yield from _leaves(value, f"{prefix}{name}.")
        else:
            yield prefix + name, value


def ecs_problems(document: dict[str, Any], namespace: str = "session_armor") -> list[str]:
    """What is wrong with a document, by the rules of ECS."""

    problems = []
    for name, value in _leaves({k: v for k, v in document.items() if k != namespace}):
        expected = ECS_FIELDS.get(name)
        if expected is None:
            problems.append(f"{name}: not a field the tests know")
        elif expected == "date":
            if not isinstance(value, str) or not _DATE.fullmatch(value):
                problems.append(f"{name}: not a date")
        elif isinstance(expected, list):
            if not isinstance(value, list) or not value:
                problems.append(f"{name}: not an array with something in it")
            elif any(type(item) is not expected[0] for item in value):
                problems.append(f"{name}: an item of another type")
        elif type(value) is not expected:
            problems.append(f"{name}: {type(value).__name__} instead of {expected.__name__}")
    if problems:
        return problems
    for required in ("@timestamp", "message", "ecs", "log", "service", "event"):
        if required not in document:
            problems.append(f"{required}: required")
    event = document.get("event", {})
    if event.get("kind") not in ECS_KINDS:
        problems.append("event.kind: not one ECS knows")
    if event.get("outcome", "unknown") not in ECS_OUTCOMES:
        problems.append("event.outcome: not one ECS knows")
    if ("category" in event) != ("type" in event):
        problems.append("event.category and event.type: one without the other")
    for category in event.get("category", []):
        for kind in event.get("type", []):
            if kind not in ECS_TYPES.get(category, set()):
                problems.append(f"event.type: {kind} is not expected in {category}")
    return problems
