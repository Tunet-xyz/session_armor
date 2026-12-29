# Audit events for a SIEM: OCSF and ECS

*New after 1.2.*

SessionArmor writes each audit event as `AUDIT` and a JSON object with names of
its own. A SIEM can store that line, but its rules, dashboards and searches are
written for a common schema. `session_armor.siem` writes the same events in one
of the two most used ones:

| Formatter | Schema |
| --- | --- |
| `OCSFFormatter` | The [Open Cybersecurity Schema Framework](https://schema.ocsf.io/1.10.0/), version 1.10.0, which Amazon Security Lake stores |
| `ECSFormatter` | The [Elastic Common Schema](https://www.elastic.co/docs/reference/ecs), version 9.5.0, which Elastic's own rules read |

They are formatters for Python's `logging` module. They need no other package
and send nothing: your log agent ships the lines as it does today.

## Set it up

Give the audit logger a handler of its own with one of the two. In Django's
settings:

```python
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
```

`service` is the name of your application as the SIEM should show it. With
Flask, FastAPI or Starlette, pass the same dictionary to
`logging.config.dictConfig()` when the application starts. If you gave
SessionArmor another `audit_logger_name`, use that name.

`INFO` records everything except successful requests. `DEBUG` adds a line for
each of those. The levels are described under
[customizing audit logging](../README.md#customizing-audit-logging).

AccessGate has the same two formatters for its decisions, as
`access_gate.siem.OCSFFormatter` and `access_gate.siem.ECSFormatter` on the
logger `access_gate.audit`.

## What an event looks like

A session cookie was used from another browser, and the session ended. As OCSF:

```json
{
  "time": 1798550000123,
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
  "session": {"uid": "5c18b8afe84d4777"},
  "service": {"name": "shop"},
  "src_endpoint": {"uid": "9f86d081884c7d659a2feaa0c55ad015"},
  "metadata": {
    "version": "1.10.0",
    "product": {"name": "SessionArmor", "vendor_name": "Tunet", "version": "1.2.0"},
    "profiles": ["security_control"],
    "source": "shop",
    "log_name": "security.audit",
    "log_level": "WARNING",
    "event_code": "session.terminated"
  },
  "unmapped": {"factors": ["user_agent"]}
}
```

And as ECS:

```json
{
  "@timestamp": "2026-12-29T13:13:20.123Z",
  "log": {"level": "warning", "logger": "security.audit"},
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
    "severity": 30
  },
  "user": {"id": "42"},
  "related": {"user": ["42"], "hash": ["9f86d081884c7d659a2feaa0c55ad015"]},
  "session_armor": {
    "ip_hash": "9f86d081884c7d659a2feaa0c55ad015",
    "sid": "5c18b8afe84d4777",
    "factors": ["user_agent"]
  }
}
```

Each is written on one line. No field with a value is left out: one that the
schema has no place for keeps its own name under `unmapped` or `session_armor`.
Nothing is added about the user or the request that the audit event does not
hold.

A record is never lost to its translation. An audit line that cannot be read
becomes an event that says so and holds the line, and any other record on the
logger keeps its text and its traceback.

## What each event becomes

| Event | OCSF | ECS category, type |
| --- | --- | --- |
| `session.established` | `Authentication: Logon` | `authentication` and `session`, `start` |
| `session.refused` | `Authentication: Logon` | `authentication` and `session`, `start` |
| `session.terminated` | `Authentication: Logoff` | `session`, `end` |
| `session.ended` | `Authentication: Logoff` | `session`, `end` |
| `session.connection_closed` | `Authentication: Connection Closed` | `session`, `info` |
| `session.connection_refused` | `Authentication: Connection Refused` | `session`, `info` |
| `session.binding_changed` | `Authentication: Binding Changed` | `session`, `info` |
| `session.store_leaked` | `Authentication: Logon` | `intrusion_detection`, `denied` |
| `session.authentication_recorded` | `Authentication: Authentication Recorded` | `authentication`, `info` |
| `session.impersonation_started` | `Authentication: Account Switch` | `session`, `start` |
| `session.impersonation_ended` | `Authentication: Logoff` | `session`, `end` |
| `session.impersonation_failed` | `Authentication: Account Switch` | `session`, `end` |
| `session.provider_signal` | `API Activity: Delete` | `session`, `info` |
| `request.completed` | `HTTP Activity`, by its method | `web`, `access` |
| `request.failed` | `HTTP Activity`, by its method | `web`, `error` |

`request.*` events come from Django's `AuditMiddleware`, `session.store_leaked`
from [its session engines](session-keys.md) and `session.connection_refused` from
[its middleware for WebSockets](connections.md#websockets-in-django); every
adapter writes the other `session.*` ones. A `session.established` with
`first_use` is in the category `session` alone: a request bound the session, and
nobody signed in with it.

An event that your own code writes to the logger becomes a `Base Event` with
its fields under `unmapped`, or an ECS event with its fields under
`session_armor`.

What SessionArmor did about it is in OCSF's `disposition`: `Access Revoked` for
a session it ended, or a connection it closed, for any reason but a timeout,
`Blocked` for a sign-in that got no session, for an impersonation that failed,
for a WebSocket it did not open for any reason but a timeout, and for a request
that came with a leaked name in place of a session key,
`Detected` for a binding change that is only observed, and `Unauthorized` for a
request answered with 401 or 403.

One event is marked as an alert, because no mistake of a user, a browser or a
network causes it: `session.store_leaked` has `is_alert` in OCSF, and its
`event.kind` is `alert` in ECS.

## Where the fields go

| Field | OCSF | ECS |
| --- | --- | --- |
| `event` | `metadata.event_code` | `event.action` |
| `uid` | `user.uid`, and `actor.user.uid` for a request | `user.id` |
| `reason` | `status_detail` | `event.reason` |
| `sid` | `session.uid`, and `actor.session.uid` for a request | `session_armor.sid` |
| `sids` | `unmapped.sids` | `session_armor.sids` |
| `ip_hash` | `src_endpoint.uid` | `related.hash` |
| `methods` | `auth_factors` | `session_armor.methods` |
| `issuer` | `actor.idp.issuer` | `session_armor.issuer` |
| `first_use` | `unmapped.first_use` | `session_armor.first_use` |
| `connection` | `unmapped.connection` | `session_armor.connection` |
| `origin` | `unmapped.origin` | `session_armor.origin` |
| `signal` | `metadata.correlation_uid` | `session_armor.signal` |
| `rid` | `http_request.uid` | `http.request.id` |
| `method` | `http_request.http_method` | `http.request.method` |
| `path` | `http_request.url.path` | `url.path` |
| `ua` | `http_request.user_agent` | `user_agent.original` |
| `status` | `http_response.code` | `http.response.status_code` |
| `duration_ms` | `http_response.latency` | `event.duration`, in nanoseconds |
| `error_type` | `status_detail` | `error.type` |
| `factors` | `unmapped.factors` | `session_armor.factors` |

In an [impersonated session](impersonation.md) the person who acted is
`actor.user.uid` (OCSF) and `user.id` (ECS), and the user in whose place they
acted is `user.uid`, or `unmapped.uid` for a request (OCSF), and
`user.effective.id` (ECS). So a search for what a person did also finds what
they did as someone else. Their own session, `actor_sid`, is `actor.session.uid`
(OCSF) and `session_armor.actor_sid` (ECS).

`sid` is the same in every event of a session, from its beginning to its end,
and in Django also in the events of its requests. Search for it to see what was
done in a session that turns out to be stolen.

The severity follows the level SessionArmor logs at: `INFO` is Informational,
`WARNING` is Low, `ERROR` is Medium and `CRITICAL` is High. In OCSF's own words
Low means that the user decides whether action is needed, and High that it is
needed at once.

## Rules to start with

Search for these, in the SIEM's own query language. The ECS column is written
as Kibana takes it.

| What it tells you | OCSF | ECS |
| --- | --- | --- |
| Someone has read your session store and tried to use what they found | `metadata.event_code = "session.store_leaked"` | `event.action : "session.store_leaked"` |
| A session cookie was used by another client, as a stolen one would be | `status_detail = "fingerprint_mismatch"` | `event.reason : "fingerprint_mismatch"` |
| Someone altered a session's state, or two of your servers have different keys | `status_detail = "state_integrity_failure"` | `event.reason : "state_integrity_failure"` |
| A sign-in got no session: the user has as many as they may have, or the identity provider had already ended the sign-in | `metadata.event_code = "session.refused"` | `event.action : "session.refused"` |
| A page of another site tried to open a WebSocket as one of your users | `status_detail = "foreign_origin"` | `event.reason : "foreign_origin"` |
| Someone began to use a user's account in their place | `metadata.event_code = "session.impersonation_started"` | `event.action : "session.impersonation_started"` |
| A signed-in user asked for something they may not have. Count it by user | `class_uid = 4002 and disposition_id = 26` | `event.category : "web" and http.response.status_code : (401 or 403)` |
| An audit event could not be recorded | `class_uid = 6008 and severity_id = 4` | `event.module : "session_armor" and event.kind : "event" and log.level : "critical"` |
| An audit line could not be read | `class_uid = 6008 and activity_id = 2` | `event.module : "session_armor" and event.kind : "pipeline_error"` |

One `fingerprint_mismatch` is about one session. Many within minutes are more
likely a browser update or a changed proxy: `factors` names what changed.

A `foreign_origin` for every user is more likely another site of yours, or a proxy
that Django does not know about. `origin` names the site.

`session.store_leaked` comes only from [the engines that store session keys as
hashes](session-keys.md#when-somebody-has-read-the-store), whose guide says what to
do about one.

## Sealed events

With [`SESSION_ARMOR_AUDIT_SIGNING_KEY`](../README.md#tamper-evident-audit-events)
each event also holds the sealed line as it was written, in `raw_data` (OCSF) or
`event.original` (ECS), its number in `metadata.sequence` or `event.sequence`,
and an identifier that no other event has in `metadata.original_event_uid` or
`event.id`. `verify_audit_log()` and `python -m session_armor.verify_audit` read
both forms, also when a log shipper has wrapped them in a record of its own:

```console
$ python -m session_armor.verify_audit /var/log/app/audit.log
1284 sealed event(s) verified, 0 other line(s) ignored, 0 finding(s).
```

A translated event that no longer holds its line is reported as unsigned, so
keep the field when your pipeline drops others to save space.

The seal covers that line and nothing else in the record. The other fields were
made from it, and someone who can edit stored events could change them and
leave the line. When an event matters as evidence, read the line itself:

```python
import json

from session_armor import parse_audit_line

stored = json.loads(record)
event = parse_audit_line(stored["raw_data"])  # stored["event"]["original"] in ECS
```

## Lines you already have

`to_ocsf()` and `to_ecs()` translate one event, for a pipeline that reads
stored lines. `time` is when the line was written, in seconds since the epoch,
and `level` the logging level it was written at:

```python
import logging

from session_armor import parse_audit_line
from session_armor.siem import to_ocsf

event = parse_audit_line(line)
if event is not None:
    translated = to_ocsf(event, service="shop", time=written_at, level=logging.WARNING)
```

## Fields of your own

Fields that your audit hooks add are kept, under `unmapped` or `session_armor`.
To put one where the schema has a place for it, or to add something to every
event, subclass a formatter and name your class in the logging configuration:

```python
from session_armor.siem import ECSFormatter


class ShopFormatter(ECSFormatter):
    def document(self, record):
        document = super().document(record)
        document["organization"] = {"id": "acme"}
        return document
```

If `document()` raises, the event is written as one that could not be
translated, with the original line.

## What to know before you rely on it

- **There is no client address.** An audit event holds a keyed hash of it, so a
  lookup by country or against a list of bad addresses finds nothing. To join
  an event with your proxy's log, use the request ID, which `AuditMiddleware`
  also sends in the `X-Request-ID` response header. In Django the events of
  sessions hold it too, once `AuditMiddleware` has given the request one.
- **A field called `actor` names who acted.** SessionArmor writes it for
  impersonated sessions only. If a hook of yours adds a field with that name to
  ordinary requests, rename it, or the translation takes it for the same thing.
- **Versions.** The OCSF events are also valid in OCSF 1.7, 1.8 and 1.9, not in
  older versions. The ECS events were compared with ECS 9.5.0 only.
- **Volume.** A translated event is three to four times as long as the plain
  line, and a sealed one holds that line as well.
