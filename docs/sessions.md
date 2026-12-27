# Session records, session limits and network binding

In SessionArmor 1.3 or later.

Two additions, both off by default:

- A **session registry** keeps one record for each established session. With
  it a user can see their sessions and end one, an administrator can end any
  session, and you can limit how many sessions a user has at once.
- **Network binding** ties a session to the client's network instead of its
  exact address, so an IPv6 device that changes its address inside its network
  is not signed out.

## What a session record holds

| Field | Value |
| --- | --- |
| `subject` | The user, as `get_subject_identifier()` (Django) or `SessionIdentity.subject` names them |
| `session_identifier` | A keyed digest of the session's nonce: the same value evidence carries as `session_assurance.session_identifier` |
| `established_at`, `last_seen_at` | Unix times |
| `ip_hash` | The keyed pseudonym of the client address that audit events carry, or `None` |
| `client_label` | A description of the client, by default its User-Agent, sanitised and cut to 200 characters |

A record holds no cookie, session key, nonce, token or raw address. Someone who
reads the store cannot use a record to present a session, and cannot work out
the session's nonce from its identifier without the state key.

A session with a registry is valid only while its record exists. Removing the
record ends the session: its next request is refused with `session_ended`,
whatever the session backend, signed-cookie sessions included.

A registry requires sessions to be bound at login (`SESSION_ARMOR_REQUIRE_ESTABLISH
= True`, or `require_establish=True` on `SessionArmorConfig`). Without that, the
cookie of an ended session would be bound again, as a new session, by the next
request that presented it. SessionArmor refuses the combination as a
configuration error.

## Django

```python
# settings.py
INSTALLED_APPS = [
    # ...
    "session_armor.adapters.django",
    "session_armor.adapters.django.registry",  # the session_armor_session table
]
SESSION_ARMOR_REGISTRY = "session_armor.adapters.django.registry.store.DatabaseSessionRegistry"
SESSION_ARMOR_REQUIRE_ESTABLISH = True  # a registry requires it
```

Run `manage.py migrate`. Then connect the two receivers, so that a record is
written at login and removed at logout:

```python
# apps.py
from django.apps import AppConfig
from django.contrib.auth.signals import user_logged_in, user_logged_out

from session_armor.adapters.django import SessionSecurityMiddleware


class AccountsConfig(AppConfig):
    name = "accounts"

    def ready(self):
        user_logged_in.connect(SessionSecurityMiddleware.establish_on_login)
        user_logged_out.connect(SessionSecurityMiddleware.forget_on_logout)
```

**Turning the registry on signs every user out once.** Sessions established
before it have no record, so each is refused with `session_ended` on its next
request, and the user signs in again.

Rotating the state key does not. A record is named with the key that was
current when it was written; while the old key is among the fallbacks
(`SESSION_ARMOR_STATE_KEY_FALLBACKS`, or `SECRET_KEY_FALLBACKS`), the session's
next request moves its record to the new key's identifier. The identifier
shown to the user changes at that request. Keep the old key as a fallback for
one absolute timeout, as for any rotation.

**Sign-out and cookie-held sessions.** With the signed-cookie session backend
nothing on the server can delete a session, so sign-out ends it only by
removing its record: connect `forget_on_logout`, or `check --deploy` keeps
warning (`session_armor.W014`). If the registry cannot be reached at sign-out,
the record stays, a copy of the cookie stays valid until it times out, and the
failure is logged at `ERROR` on the `session_armor.session` logger. The logout
itself is never failed.

Sign a user out before another signs in on the same browser. Django replaces
the session when a different user logs in without sending `user_logged_out`,
so the first user's record stays listed, and counts against their limit, until
it idles out.

### An "active sessions" page

`session_armor.adapters.django.sessions` takes the user from `request.user`,
never from the request's data, so a user reaches only their own sessions:

```python
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from session_armor.adapters.django import sessions


def my_sessions(request):
    return render(request, "sessions.html", {
        "sessions": sessions.session_records(request),  # most recently seen first
        "current": sessions.current_session_identifier(request),
    })


@require_POST
def end_one(request, identifier):
    sessions.end_session(request, identifier)  # False for an unknown identifier
    return redirect("my-sessions")


@require_POST
def end_others(request):
    sessions.end_other_sessions(request)  # keeps this request's session
    return redirect("my-sessions")
```

`sessions.end_all_sessions(user)` ends every session of a user: for an
administrator's action, or after a password change. Pass your subclass as
`middleware=` to each function if `MIDDLEWARE` lists one.

Protect these views like any other that changes an account: require a POST with
CSRF protection, and consider `require_trusted_session(max_age=...)` so that a
session left open on a shared computer cannot end the owner's other sessions.

Escape `client_label` when you show it, as Django templates do by default. It
comes from the User-Agent header, which the client chooses.

To show something friendlier than a User-Agent, override `get_client_label`:

```python
class MySessionSecurity(SessionSecurityMiddleware):
    def get_client_label(self, request) -> str:
        return describe_device(request.META.get("HTTP_USER_AGENT", ""))
```

### Administrators

With `django.contrib.admin` installed, session records appear in the admin.
They are read-only; deleting a record ends that session and writes a
`session.ended` audit event. Give the delete permission only to staff who may
sign users out. A row deleted in SQL ends the session too, without an event.

Ending a session takes effect when the database transaction that removed the
record commits. Inside a transaction that is rolled back (`ATOMIC_REQUESTS`
and a view that then fails), `end_session()` has returned `True` and written
its audit event, and the session lives on.

### Old records

A record is removed when its session is ended, signs out, or is terminated for
its absolute timeout, a binding mismatch, a claim change or a revocation. A
record whose session has idled out or was abandoned is removed the next time
its user's sessions are listed or counted, which every sign-in does. An idle
timeout does not remove the record at once, because with cookie-held sessions
an old copy of the cookie can idle out while the session itself is in use.
Delete the rest from a scheduled job:

```
python manage.py prune_session_records
```

It deletes only records of sessions that can no longer be used: established
longer ago than `SESSION_ARMOR_ABSOLUTE_TIMEOUT`, or idle for longer than
`SESSION_ARMOR_IDLE_TIMEOUT` plus `SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL`, each
with `SESSION_ARMOR_CLOCK_SKEW` added so that servers whose clocks differ agree.
The same rule decides which records are listed and counted. If you lower the
touch interval, records written under the longer one can look idle up to that
much early; lower it when few users are signed in, or accept those sign-outs.

## Limiting concurrent sessions

```python
SESSION_ARMOR_MAX_SESSIONS = 3
SESSION_ARMOR_SESSION_LIMIT_ACTION = "evict_oldest"  # the default
```

| Action | A sign-in over the limit |
| --- | --- |
| `"evict_oldest"` | Succeeds, and ends the user's least recently seen sessions until the limit holds. Each ended session is audited as `session.ended` with the reason `session_limit`. |
| `"refuse"` | Is refused: `establish()` raises `SessionLimitExceeded` and binds nothing. Catch it in the login view, sign the user out again, and tell them to end a session elsewhere. |

With `"refuse"` and the `establish_on_login` receiver, the receiver logs the
refusal and the login view continues; the session stays unbound, and its next
request is refused with `session_not_established`. To show the user a message,
call `establish()` in the login view yourself and catch the exception.

"Least recently seen" goes by `last_seen_at`, which trails real activity by up
to the touch interval: two sessions used within the same minute can be ranked
either way.

Without a limit, a user still never has more than 1,000 records. A sign-in
beyond that ends the least recently seen sessions, so that repeated sign-ins
cannot fill the store.

`"refuse"` lets anyone who holds a user's password keep that user out by
filling their sessions. Prefer `"evict_oldest"` unless a rule you must follow
requires the other.

The limit is checked when a session is established. Two sign-ins that arrive at
the same moment can both pass the check, leaving the user one over the limit
until the next sign-in. Do not rely on it as an exact licence counter.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `SESSION_ARMOR_REGISTRY` | `None` | The dotted path of a registry class that is created without arguments, or a registry object (not a class). One registry is created for each process. Requires `SESSION_ARMOR_REQUIRE_ESTABLISH = True`. |
| `SESSION_ARMOR_MAX_SESSIONS` | `None` | The most sessions a user may have at once, 1 to 1000. Needs a registry. |
| `SESSION_ARMOR_SESSION_LIMIT_ACTION` | `"evict_oldest"` | Or `"refuse"`. |
| `SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL` | `60` | Write `last_seen_at` at most this often, in seconds. `0` writes on every request. |
| `SESSION_ARMOR_BIND_IPV4_PREFIX` | `32` | Bind to an IPv4 network of this prefix length, 24 to 32. `32` is the exact address. |
| `SESSION_ARMOR_BIND_IPV6_PREFIX` | `128` | Bind to an IPv6 network of this prefix length, 48 to 128. `128` is the exact address. |

`manage.py check` reports an invalid value as `session_armor.E001`.
`check --deploy` warns (`session_armor.W018`) when the registry is the
in-memory one, which every worker process would hold separately, and reports
`session_armor.E006` when the database registry is named but its app is not
installed.

## The registry is part of the decision

Each request to a protected path reads the session's record, so the store is
on the request path:

- **Cost.** One read on each request, and one write at most every
  `SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL` seconds for each session. Put the
  store where that is cheap; `DatabaseSessionRegistry(using="alias")` in a
  subclass selects a database.
- **Outage.** If the store cannot be read, the request is refused and its
  session is terminated (`session_evaluation_error`), as for any other failure
  while a session is evaluated. SessionArmor does not carry on without the
  record, because that would let an ended session back in for as long as the
  store is down. A sign-in whose record cannot be written binds nothing.
- **Who can write to it.** Anyone who can delete records can sign users out,
  and anyone who can insert one can undo the ending of a session whose cookie
  they still hold. Give write access to the application only.

## Your own store

Implement the five methods of `session_armor.SessionRegistry` over a store that
every worker shares:

```python
from session_armor import SessionRecord


class RedisSessionRegistry:
    def add(self, record: SessionRecord) -> None: ...            # insert or replace
    def get(self, subject: str, session_identifier: str) -> SessionRecord | None: ...
    def touch(self, subject: str, session_identifier: str, seen_at: float) -> None: ...
    def remove(self, subject: str, session_identifier: str) -> bool: ...
    def records(self, subject: str) -> tuple[SessionRecord, ...]: ...
```

`touch` must never create a record: a record that was removed stays removed.
`get` and `remove` must match the subject as well as the identifier, exactly:
a store that compares text without regard to case must not return `Alice`'s
record for `alice`. `remove` returns whether this call removed a record.
`records` may return a subject's records a part at a time, the most recently
seen first; SessionArmor asks again when it must reach all of them. Read from
the store you write to: a replica that lags can show an ended session as live.
`InMemorySessionRegistry` is the reference implementation, for tests and
single-process applications.

## FastAPI, Starlette, Flask and other frameworks

Pass the registry to the engine. The limit is part of the configuration:

```python
guard = SessionGuard(
    SessionArmorConfig(state_key=KEY, max_sessions=3, require_establish=True),
    registry=RedisSessionRegistry(),
    client_label=lambda client: describe_device(client.user_agent),  # optional
)
```

| Call | Use |
| --- | --- |
| `guard.sessions(subject)` | The user's live sessions, most recently seen first |
| `guard.session_identifier(session, identity)` | This session's identifier, to mark it in the list |
| `guard.end_session(subject, session_identifier)` | End one session |
| `guard.end_other_sessions(subject, keep)` | End every session except `keep` |
| `guard.end_all_sessions(subject)` | End every session |
| `guard.sign_out(session, identity)` | At logout: remove the record and the state. `False` when the registry failed |

The adapters wrap the last one: `sign_out_session(request, identity)` in
`session_armor.adapters.starlette` and `FlaskSessionArmor.sign_out(identity)`.
Call it before clearing the session. These frameworks keep the session in a
signed cookie, so a `False` result means a copy of that cookie stays valid
until the record expires: log it, and retry or tell the user.

Take `subject` from the verified session, never from the request's data:

```python
@app.post("/sessions/{identifier}/end")
async def end_one(identifier: str, evidence=Depends(require_trusted_session())):
    return {"ended": guard.end_session(evidence.subject_identifier, identifier)}
```

The engine and the Django middleware accept each other's records when they
share a state key and a registry.

## Audit events

Ending a session writes a `session.ended` event to the audit logger, sealed
when an audit signing key is set:

| Field | Value |
| --- | --- |
| `reason` | `ended_on_request` (a user or administrator ended it) or `session_limit` |
| `uid` | The subject |
| `sid` | The first 16 characters of the session identifier, enough to match a record without naming the whole identifier |
| `count` | With `ended_on_request` for several sessions at once: how many |

The ended session's own next request is then recorded as `session.terminated`
with the reason `session_ended`. When ending several sessions fails part of the
way, the event counts the sessions that were ended before the failure.

Recording an authentication method writes `session.authentication_recorded`;
see [Step-up authentication](step-up.md#state-and-audit).

## Network binding

By default a session is bound to the client's exact address. That suits IPv4.
An IPv6 device usually has a whole /64 network and changes its address inside
it, as often as daily (privacy extensions), which reads as a
`fingerprint_mismatch` and signs the user out.

```python
SESSION_ARMOR_BIND_IPV6_PREFIX = 64   # bind to the client's /64
SESSION_ARMOR_BIND_IPV4_PREFIX = 32   # IPv4 stays exact
```

With the engine: `SessionArmorConfig(bind_ipv6_prefix=64)`.

What you give up: a copied cookie presented from another address **in the same
network** is no longer refused by the address. For a home /64 that is the same
household. For IPv4, a /24 can be a whole office, a campus or part of a mobile
carrier's range, so shorten the IPv4 prefix only for a population you know
moves between addresses, and keep the User-Agent binding and the timeouts.
Prefixes shorter than /24 and /48 are refused.

An IPv4 address written as IPv6 (`::ffff:203.0.113.7`) follows the IPv4 prefix.

Moving from exact addresses to a network does not sign anyone out. A session
bound to an exact address is accepted from that address and re-bound to the
network on that request; from then on any address in the network is accepted.
Every other change of prefix signs out the sessions bound under the old one:
going back from a network to exact addresses, and changing one network size
for another (a /64 to a /56).

The whole address is compared apart from the prefix: an IPv6 zone identifier
is ignored, and clients behind a NAT64 gateway (`64:ff9b::/96`) share one
network at any IPv6 prefix of 96 or shorter.

The address in audit events (`ip_hash`) stays the pseudonym of the exact
address, whatever the prefix.
