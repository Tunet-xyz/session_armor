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
| `established_at`, `last_seen_at` | Unix times: when the user signed in, and when the session was last [used](timeouts.md) |
| `ip_hash` | The keyed pseudonym of the client address that audit events carry, or `None` |
| `client_label` | A description of the client, by default its User-Agent, sanitised and cut to 200 characters |
| `provider` | *New after 1.2.* Which sign-in at an [identity provider](identity-provider.md) the session came from, or `None`: a digest of the issuer and the user there, one of the issuer and the provider's session, and the time the ID token was issued |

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

Rotating the state key does not. A session's identifier is derived with the
key that is current when the user signs in, and stays the same from then on: a
rotation writes nothing to the registry and changes nothing in a list of
sessions. The session is found through the key it was established under, so
keep a retired key among the fallbacks (`SESSION_ARMOR_STATE_KEY_FALLBACKS`,
or `SECRET_KEY_FALLBACKS`) for one absolute timeout. Removing it sooner ends
the sessions established before the rotation (`session_ended`), also those
whose state has been signed again with the new key. That is what you want for
a key that may have leaked.

**Sign-out.** The middleware notices when a request leaves without the session
it came with: after `logout()`, after `request.session.flush()`, and when
somebody else signs in on the same browser, where Django replaces the session
and sends no `user_logged_out`. It then removes the record and writes the
[audit event](#audit-events). It does not look at sessions on an exempt path.
`forget_on_logout` does the same for every `logout()`, wherever it is called,
so leave it connected.

With the signed-cookie session backend nothing on the server can delete a
session, and removing its record is all that ends a copy of the cookie. If the
registry cannot be reached at sign-out, the record stays, such a copy stays
valid until it times out, and the failure is logged at `ERROR` on the
`session_armor.session` logger. The logout itself is never failed.
`check --deploy` warns about cookie-held sessions (`session_armor.W014`) when
there is no registry, and when there are exempt paths and `forget_on_logout` is
not connected.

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

### When a password or a second factor changes

Whoever knew the old password, or signed in before the second factor existed,
should not stay signed in. Call `credential_changed()` in the view that made
the change, after it is saved:

```python
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm
from django.views.decorators.http import require_POST


@require_POST
def change_password(request):
    form = PasswordChangeForm(request.user, request.POST)
    if form.is_valid():
        form.save()
        update_session_auth_hash(request, form.user)
        sessions.credential_changed(request, credential="password")
    ...
```

Every other session of the user ends. This request's session is kept, with a
new key, when it is an established session of that user. From a signed-out
browser, as at the end of a password reset, or when an administrator changes
another user's password (`sessions.credential_changed(request, that_user)`),
there is no session to keep and all of them end. `keep_current=False` ends
this one too. The audit event is `session.ended` with the reason
`credential_changed` and the `credential` you named, a short lower-case name
of your choosing. Whoever is [impersonating](impersonation.md) the user is
signed out as well, unless you pass `end_impersonations=False`.

With django-allauth, `session_armor_allauth.connect()` does this by itself for
a password that was changed, set or reset, and for second factors when asked
([step-up guide](step-up.md)). Django's own password views send no signal, so
there the call is yours to make. Django already signs other browsers out
after a password change when the user model's session hash is in use; this
call also removes their records from the registry, covers credentials Django
does not know about, and leaves the audit event.

A sign-in that is under way at that moment can have checked the old credential
and finish just after the others were ended. Django's session hash catches it
for a password. For other credentials, and in other frameworks, add a value
that changes with the credential, such as the time it last changed, to the
critical claims (`get_critical_claims()`, or `SessionIdentity(claims=...)`).
Such a session carries the old value and ends with `claim_drift` at its next
request. The session that made the change has to be given the new value: call
`rebaseline_claims(request, updated_user)`, or `establish()` outside Django,
before `credential_changed()`.

`sessions.end_all_sessions(user)` ends every session of a user: for an
administrator's action. Pass your subclass as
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

### Transactions

Ending a session takes effect when the database transaction that removed the
record commits. If it is rolled back (`ATOMIC_REQUESTS` and a view that then
fails), `end_session()` has returned `True` and the session lives on. The same
holds for a session that a sign-in ended to keep the limit. So the audit
events of sessions that are ended this way are written once the transaction
has committed, and not at all if it is rolled back. Django stops at the first
`on_commit` callback that raises: if one of yours does, the later ones do not
run, and the event is missing although the session is over. Its `TestCase`
never commits, so a test that looks for these events has to
[ask for them](testing.md#audit-events-in-djangos-testcase).

A sign-out is not taken back. The browser has lost the session all the same,
so the middleware removes the record again once the view has failed.

Leave the isolation level at `READ COMMITTED`, which Django uses on
PostgreSQL, MySQL and MariaDB unless you change it. Under `REPEATABLE READ` a
transaction does not see what others have committed since it began: on MySQL
and MariaDB, ending all of a user's sessions in one can then miss a session
that began, or became an impersonated session or stopped being one, in the
meantime. `check --deploy` warns with `session_armor.W026`, and SessionArmor
logs a warning when it notices that the registry shows records it no longer
has.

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

The limit is checked when a session is established, and again once its record
is stored. Two sign-ins that arrive at the same moment can both pass the first
check; at the second, each can see the other's record. With `"evict_oldest"`
the stalest beyond the limit are then ended, which can be one of the two: its
next request is refused with `session_ended`. With `"refuse"` a sign-in that
sees the other's is refused, which can refuse both.

That needs a registry whose writes are visible to the next read from another
server. Inside a database transaction that is still open (`ATOMIC_REQUESTS`,
or a login view in `transaction.atomic()`), no sign-in sees another's record
until it commits, however many arrive together. The database registry
therefore applies the limit once more when the transaction commits, when the
records can all be seen. With `"evict_oldest"` the stalest beyond the limit
are ended. With `"refuse"` those sign-ins have already succeeded and can no
longer be refused, so the sessions established last are ended instead: the
user is signed in and their next request is refused with `session_ended`.
Either way each ended session is audited as `session.ended` with the reason
`session_limit`. Between the first commit and the last, the user can be over
the limit for that moment; do not use the limit as an exact licence counter.

A registry of your own that writes inside such a transaction needs
[one more method](#your-own-store) for this, `after_commit`. Without it,
simultaneous sign-ins leave the user over the limit, and with `"refuse"` they
stay over it until sessions end. `SessionLedger.settle(subject, now)` applies
the limit to what is stored, for a store that has to do this some other way.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `SESSION_ARMOR_REGISTRY` | `None` | The dotted path of a registry class that is created without arguments, or a registry object (not a class). One registry is created for each process. Requires `SESSION_ARMOR_REQUIRE_ESTABLISH = True`. |
| `SESSION_ARMOR_MAX_SESSIONS` | `None` | The most sessions a user may have at once, 1 to 1000. Needs a registry. |
| `SESSION_ARMOR_SESSION_LIMIT_ACTION` | `"evict_oldest"` | Or `"refuse"`. |
| `SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL` | `60` | Write `last_seen_at` at most this often, in seconds. `0` writes on every request that is [activity](timeouts.md). |
| `SESSION_ARMOR_BIND_IPV4_PREFIX` | `32` | Bind to an IPv4 network of this prefix length, 24 to 32. `32` is the exact address. |
| `SESSION_ARMOR_BIND_IPV6_PREFIX` | `128` | Bind to an IPv6 network of this prefix length, 48 to 128. `128` is the exact address. |
| `SESSION_ARMOR_CLIENT_IP_HEADER` | `None` | A header in which your CDN writes the one client address. Read only from `SESSION_ARMOR_TRUSTED_PROXY_CIDRS`, with the proxy depth at `0`. See [Behind a CDN](#behind-a-cdn). |
| `SESSION_ARMOR_PROXY_SECRET_HEADER` | `None` | A header in which your CDN or proxy sends a secret to the origin. A request from `SESSION_ARMOR_TRUSTED_PROXY_CIDRS` without one of the secrets has no client address. With the client-address header or a proxy depth. See [A secret from your CDN](#a-secret-from-your-cdn). |
| `SESSION_ARMOR_PROXY_SECRETS` | `()` | The accepted values: one to eight strings of 32 to 512 visible ASCII characters, without a comma. Read them from a secret manager. |
| `SESSION_ARMOR_NIST_AAL` | `None` | `1`, `2` or `3`: `manage.py check --deploy` then reports where the timeouts and the session cookie are outside NIST SP 800-63B-4 for that level. Changes nothing at run time. See [NIST SP 800-63B-4](nist-800-63b.md). |
| `SESSION_ARMOR_USER_AGENT_BINDING` | `"exact"` | `"stable"` binds to the User-Agent without its version numbers, so a browser update does not end the session. See [User-Agent binding](#user-agent-binding). |
| `SESSION_ARMOR_BINDING_ENFORCEMENT` | `"enforce"` | `"observe"` audits a binding change and keeps the session. See [Observing before you enforce](#observing-before-you-enforce). |
| `SESSION_ARMOR_CLEAR_SITE_DATA` | `()` | *New after 1.2.* What the browser is asked to drop when a session ends, such as `("cache", "storage")`. See [Clearing the browser when a session ends](#clearing-the-browser-when-a-session-ends). |
| `SESSION_ARMOR_PASSIVE_PATHS` | `()` | *New after 1.2.* Path prefixes of requests that a page sends by itself, such as `["/unread/"]`. They are verified and do not keep the session alive. See [Timeouts and activity](timeouts.md#requests-that-a-page-sends-by-itself). |
| `SESSION_ARMOR_STATUS_PATH` | `None` | *New after 1.2.* Where a page can ask how long its session lasts, such as `"/session"`. See [Timeouts and activity](timeouts.md#ask-how-long-it-lasts). |
| `SESSION_ARMOR_RECHECK_INTERVAL` | `None` | *New after 1.2.* Look at the session of an open event stream or WebSocket again after this many seconds, 1 to 86400, and close it when the session is over. See [Connections that stay open](connections.md). |
| `SESSION_ARMOR_LIVE_MEDIA_TYPES` | `("text/event-stream", "multipart/x-mixed-replace")` | *New after 1.2.* The media types of the streamed responses that this applies to: those that have no end of their own. |

`manage.py check` reports an invalid value as `session_armor.E001`.
`check --deploy` warns (`session_armor.W018`) when the registry is the
in-memory one, which every worker process would hold separately, and reports
`session_armor.E006` when the database registry is named but its app is not
installed.

## The registry is part of the decision

Each request to a protected path reads the session's record, so the store is
on the request path:

- **Cost.** One read on each request (two for an impersonated session), and
  one write at most every `SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL` seconds for
  each session. While a retired state key is among the fallbacks, a session
  established under it takes one more read for each key tried before it. Put
  the store where that is cheap; `DatabaseSessionRegistry(using="alias")` in a
  subclass selects a database. Without an alias it reads from the database
  your router writes to, never from a replica: a replica that lags would show
  an ended session as live.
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
record for `alice`. `remove` returns whether this call removed a record: of two
calls for one record, one is told `True`. SessionArmor relies on it when a
session gets a new record, so that ending a user's sessions at that moment
ends that one too. `records` may return a subject's records a part at a time,
the most recently seen first; SessionArmor asks again when it must reach all
of them. Read from
the store you write to: a replica that lags can show an ended session as live.
`InMemorySessionRegistry` is the reference implementation, for tests and
single-process applications. It deletes its old records itself.

**Keep what you were told, whatever becomes of the request.** Best is a store
that commits each write by itself, in a connection of its own if need be. One
that writes in the application's transaction forgets, when that is rolled
back, that a user has just signed out: the record is there again, and with it
every copy of a session cookie. The Django middleware then removes it again.
Nothing does that in Flask, Starlette or your own adapter. If the store has to
share the transaction, add a method that says when it has committed:

```python
    def after_commit(self, callback: Callable[[], None]) -> bool:
        """With a transaction open, arrange for callback() to run when it has
        committed, and return True. Otherwise return False."""
```

SessionArmor applies the session limit again at that moment, when the records
of simultaneous sign-ins can be seen, and only then writes the audit events of
the sessions that were ended through the registry.

**Drop old records, but never early.** A record that is dropped while it still
counts signs a user out, or lets back in what was ended: some records stand for
a sign-out, and are dated ahead for that reason. So go by the record's own
times, not by when it was written:

- A store whose entries expire by themselves, such as Redis, takes the moment
  from `config.record_expires_at(record)`, or with Django from
  `sessions.record_expires_at(record)`, in seconds since 1970. Set it when a
  record is added, and again when `touch` moves its `last_seen_at`.
- A store that keeps everything, such as a database table, gets one more
  method, and a scheduled job that calls `guard.prune_sessions()`:

```python
    def prune(self, *, established_before: float, last_seen_before: float) -> int:
        """Delete the records established before the one time or last seen before
        the other. Return how many went."""
```

`manage.py prune_session_records` calls the same method of the registry that
`SESSION_ARMOR_REGISTRY` names. Guards that share a registry need the same
timeouts, because each drops what is old by its own.

To act on [sign-outs an identity provider orders](identity-provider.md), store
`record.provider` with the record and add a sixth method:

```python
    def provider_records(self, key: str) -> tuple[SessionRecord, ...]: ...
```

It returns the records of every subject whose `provider.subject` or
`provider.session` is `key`. Both are digests of 64 characters: index them.
`provider` is a `session_armor.ProviderKeys(subject, issued_at, session=None)`,
or `None` for a session that came from no provider.
Without the method nothing else changes, and a receiver for such sign-outs is
refused as a configuration error when it is created.

SessionArmor keeps a few records of its own under subjects that begin with
`session-armor:`, for impersonated sessions and for the signals of identity
providers. Store them like any other. No user may have such a subject.

## FastAPI, Starlette, Flask and other frameworks

Pass the registry to the engine. The limit is part of the configuration:

```python
from session_armor import SessionArmorConfig, SessionGuard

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
| `guard.credential_changed(subject, keep=None, credential="password")` | After a password or second factor changed: end every session except `keep`, audited as `credential_changed` |
| `guard.end_provider_sessions(issuer, subject=..., session_id=...)` | After an identity provider ended a user or a session of its own: see [Sign-outs an identity provider orders](identity-provider.md) |
| `guard.sign_out(session, identity, client)` | At logout: remove the record and the state. `False` when the registry failed |
| `guard.prune_sessions()` | In a scheduled job: delete the records of sessions that can no longer be used, from a registry that has a `prune` method |

The adapters wrap `guard.sign_out()`: `sign_out_session(request, identity)` in
`session_armor.adapters.starlette` and `FlaskSessionArmor.sign_out(identity)`.
Call it before clearing the session. These frameworks keep the session in a
signed cookie, so a `False` result means a copy of that cookie stays valid
until the record expires: log it, and retry or tell the user.

Both adapters also notice when a request drops its session without that call,
by clearing it or by storing another user's in its place, and end it. In
Starlette and FastAPI that is when the answer begins, which is when the cookie
is written. A view that raises an exception stores nothing there, and the
browser keeps its session.

Take `subject` from the verified session, never from the request's data:

```python
from fastapi import Depends

from session_armor.adapters.starlette import require_trusted_session


@app.post("/sessions/{identifier}/end")
async def end_one(identifier: str, evidence=Depends(require_trusted_session())):
    return {"ended": guard.end_session(evidence.subject_identifier, identifier)}
```

The engine and the Django middleware accept each other's records when they
share a state key and a registry.

### Requests that outlast their session

A request has the session as it was when the request began, and what is stored at its end may
be that. If the user signed out in the meantime, the session is back: a cookie is set in the
browser again, or the store of an extension has the session again. Flask-Session, for example,
stores the session at the end of every request, also when nothing was changed in it.

With a registry this does no harm. The record is gone, and a session without one is refused,
wherever it is stored. So **use a registry with sessions on the server too**: without one, the
session that has come back can be used until it times out. In Flask,
`SESSION_REFRESH_EACH_REQUEST = False` makes it rarer, because then only a session that was
changed is stored.

Django notices that a stored session was deleted during a request, and does not store it again.

## Clearing the browser when a session ends

*New after 1.2.*

After a sign-out the browser still holds what the session left there: pages
in its cache and its back-forward cache, and whatever your scripts stored
(`localStorage`, IndexedDB, service worker caches). On a shared computer the
next person can reach some of it. The `Clear-Site-Data` response header asks
the browser to drop it:

```python
SESSION_ARMOR_CLEAR_SITE_DATA = ("cache", "storage")
```

SessionArmor then adds `Clear-Site-Data: "cache", "storage"` to two kinds of
response, and to no other:

- the response of a request that arrived with a verified session and leaves
  signed out: your logout view, whatever it does;
- the response that ends a session SessionArmor terminated (a timeout, a
  changed client, a revocation), including one your `on_violation` hook
  returned.

A response that already carries the header keeps its own.

The names are those of the header: `cache`, `storage`, `cookies`,
`executionContexts`, `clientHints`, `prefetchCache`, `prerenderCache`, or
`*` alone for all of them. The setting is a list or tuple of names; a string
is refused, and so is a name the header does not have
(`session_armor.E001`).

What to know before turning it on:

- `cookies` removes every cookie of the site, including those of its other
  subdomains: language choices, consent, another application's session. Name
  it only when the whole registrable domain is yours to sign out.
- `cache` and `storage` are also for the whole origin. If two applications
  share an origin, one's sign-out clears the other's stored data.
- Browsers honour the header only on HTTPS, and not all of them honour every
  name. Clearing a large cache can delay the response's page load.
- It is a request to the browser that receives it. It does nothing about a
  copy of the session held elsewhere: ending the session on the server does
  that, and `SESSION_ARMOR_NO_STORE` keeps signed-in pages out of shared
  caches in the first place.
- A session that only times out is cleared when its next request arrives,
  not when the time passes. Nothing is sent to a browser that never returns.

With the engine's adapters the option is `clear_site_data=("cache",
"storage")` on `SessionArmorMiddleware` and `FlaskSessionArmor`. They send it
with a violation response, and when a request that arrived with a verified
session ends without SessionArmor's state in the session: after
`sign_out_session()` or `sign_out()`, or after the session was cleared.

## Audit events

The audit log has the beginning and the end of every session, in Django, Flask,
FastAPI and Starlette, with or without a registry:

| Event | When |
| --- | --- |
| `session.established` | A session began |
| `session.refused` (a warning, `AUDIT_DENIED`) | A sign-in got no session |
| `session.ended` | A session ended because somebody wanted it to: its user, another sign-in, an administrator, a changed credential, the limit, the identity provider |
| `session.terminated` | SessionArmor refused a session and ended it: its reasons are in the [README](../README.md#customizing-audit-logging) |
| `session.connection_closed` | A WebSocket or an event stream was closed because its session is over, if you [turned that on](connections.md) |
| `session.connection_refused` | A WebSocket to a Django site was [not opened](connections.md#websockets-in-django) although a user was signed in: their session cannot be used, or a page of another site asked |

They are sealed when an audit signing key is set, and a session goes by the
same `sid` in all of them, so the log answers when a stolen session began, what
ended it, and which others there were:

| Field | Value |
| --- | --- |
| `uid` | The subject |
| `sid` | The first 16 characters of the session identifier, enough to match a record without naming the whole identifier. Not in `session.refused`, where there is no session, and not in a `session.terminated` whose state did not verify, because nothing then says which session it was |
| `ip_hash` | The keyed pseudonym of the client's address, in the events that the session's own request caused |
| `rid` | In Django, the identifier of the request that did it, as `AuditMiddleware` writes it for the request itself. Not for what happened before that middleware ran |

`session.established` also has:

| Field | Value |
| --- | --- |
| `methods` | How the user signed in, if the sign-in [said so](step-up.md) |
| `issuer` | The [identity provider](identity-provider.md) that the sign-in came from, if it was recorded |
| `first_use` | `true` for a session that no sign-in established: a request bound it, which `SESSION_ARMOR_REQUIRE_ESTABLISH = False` allows |

Before you set `SESSION_ARMOR_REQUIRE_ESTABLISH = True`, look for events with
`first_use`. Once the sessions from before SessionArmor are gone, each one comes
from a way to sign in that does not call `establish()`. Its users would then be
sent back to the login page.

`session.refused` has a `reason`: `session_limit`, with
`SESSION_ARMOR_SESSION_LIMIT_ACTION = "refuse"`, or `identity_provider` when the
provider had ended the sign-in before it was complete.

`session.ended` has:

| Field | Value |
| --- | --- |
| `reason` | `signed_out`: the browser has no session any more. `replaced`: it has another one, because somebody signed in. `ended_on_request`: a user or an administrator ended it from elsewhere. `session_limit`, `credential_changed`, or `identity_provider` |
| `count` | How many sessions ended |
| `sids` | In place of `sid`, when there were several: the first hundred of them |
| `credential` | With `credential_changed`: what changed, as the application named it (`password`, `password_reset`, `mfa_removed`) |
| `signal` | With `identity_provider`: the identifier (`jti`) of the message that ended it, as in the `session.provider_signal` event ([its fields](identity-provider.md#audit-events)) |
| `impersonations` | Present when impersonated sessions of the subject were ended as well: how many were still running. They are not in `count` |
| `actor` | Present when an impersonated session asked: who was using it |

A session that was ended from elsewhere is refused at its next request, which
is recorded as `session.terminated` with the reason `session_ended`. When ending
several sessions fails part of the way, the event has the sessions that were
ended before the failure.

`session.connection_closed` comes with or after the event that ended the session, and
`session.connection_refused` in place of a connection. They have:

| Field | Value |
| --- | --- |
| `reason` | Why the session cannot be used, as `session.terminated` has it. When a connection was closed also `unauthenticated`: the application says that nobody is signed in any more. When one was refused also `foreign_origin`: a page of another site asked for it |
| `connection` | `websocket` or `stream` |
| `origin` | With `foreign_origin`: the site of the page, as the browser named it |
| `factors` | When one was refused with `fingerprint_mismatch`: [what is different](#which-factor-changed) |
| `actor` | Present for an impersonated session: who was using it |

The `ip_hash` is that of the address the connection was opened from, or asked for. A closed
connection is a warning only with `session_evaluation_error`: the session could not be
checked. A refused one is a warning (`AUDIT_DENIED`) unless the session had only timed out.
It is written once in ten minutes for the same session, address and reason, because a page
that is refused may ask every second. Nothing ends with it: if the session is over, the next
request writes `session.terminated`.

What to know when you read them:

- **A session that nobody uses again has no end in the log.** It is over after
  the idle timeout, and `session.terminated` with `idle_timeout` is written only
  if its cookie comes back.
- **In Django a request's own sign-in is written once the view has answered.**
  A login that establishes its session twice is one event. One whose view fails
  is none, because Django stores no session for an answer of 500 or above.
- **On an exempt path the middleware does not look.** There a sign-out is
  recorded by `forget_on_logout`, and a session that a view drops in any other
  way is not recorded.
- **Without a registry nobody knows whether a session was ended before.** A copy
  of a cookie-held session goes on, and signing out of the copy as well is a
  second `session.ended` with the same `sid`.
- **An event that cannot be written changes nothing.** The session began or ended
  all the same, and a `CRITICAL` record on the audit logger takes its place.

Recording an authentication method writes `session.authentication_recorded`;
see [Step-up authentication](step-up.md#state-and-audit). A session used in a
user's place lives on the record of the person using it and writes
`session.impersonation_started` and `session.impersonation_ended`; see
[Impersonation](impersonation.md#audit-events). With an engine that stores
[session keys only as hashes](session-keys.md#when-somebody-has-read-the-store),
Django also writes `session.store_leaked` when somebody tries to use what they
read in the session store.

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

## Behind a CDN

A CDN or a proxy that writes the client's address in a header of its own
(`CF-Connecting-IP` or `True-Client-IP`, for example) does not need a hop
count. Your provider's documentation names the header, and says whether a
client can influence what it holds: use one only if it cannot. Name the header
and the networks the CDN connects from:

```python
SESSION_ARMOR_CLIENT_IP_HEADER = "CF-Connecting-IP"
SESSION_ARMOR_TRUSTED_PROXY_CIDRS = ["198.51.100.0/24", "2001:db8:cd::/48"]  # your CDN's
SESSION_ARMOR_TRUSTED_PROXY_DEPTH = 0   # the header replaces the chain
```

With the engine, the options are `client_ip_header` and `trusted_proxy_cidrs`.

| The request comes from | The header | The client address |
| --- | --- | --- |
| A listed network | Exactly one address | That address |
| A listed network | Missing, a list, sent twice, with a port, or not an address | None |
| Any other address | Present | None |
| Any other address | Absent | The connecting address, as for a direct connection |

Without a client address a signed-in session is ended with
`session_evaluation_error`, and no session is established, as for a forwarded
chain that cannot be trusted. Its audit event has no `ip_hash`: the address
that connected is in your server's access log, not in the event. A request
from the CDN without a usable header is never bound to the CDN's own address:
that address is the same for every user. Requests without a signed-in user are
not checked, and neither is the address when `SESSION_ARMOR_BIND_IP` is off.

The header is as trustworthy as the path to your application, and no more:

- **Only your CDN may reach the application.** A CDN's published ranges are
  shared by all of its customers. On some CDNs another customer can point a
  configuration of their own at your origin and choose what the header says.
  Close the origin to everything but your own CDN configuration with what the
  provider offers for it (mutual TLS to the origin, a private connection, or a
  secret header that your proxy checks), and keep the list of ranges current:
  a range that is missing refuses every request from it. If a load balancer of
  your own sits between the CDN and the application, list its network instead:
  the application then trusts whatever reaches that balancer, so the balancer
  must accept only the CDN.
- **The CDN must replace the header, not pass it on.** Confirm in the
  provider's documentation that a value sent by the client never reaches you.
- **The server must drop header names with underscores.** WSGI (Django and
  Flask under gunicorn, uWSGI or mod_wsgi) turns `CF-Connecting-IP` and
  `CF_Connecting_IP` into the same name, so a client could send the second
  through the CDN. Django's development server and its ASGI handler drop such
  headers in current releases, and so does Werkzeug's development server;
  Python's plain `wsgiref` server does not. Do not assume it of your
  production server or of an older release: send a request with
  `CF_Connecting_IP: 192.0.2.1` through the whole path and confirm that the
  session is not bound to that address. Starlette and FastAPI read the exact
  name.
- **Do not let the server rewrite the connecting address** (uvicorn's
  `--proxy-headers`, Werkzeug's `ProxyFix`, or the like).
  The check that the request came from the CDN reads that address. Once a
  server has replaced it with an `X-Forwarded-For` entry, a client that
  reaches the application directly writes one of the CDN's addresses there
  and the header is believed. The Flask adapter reads the address `ProxyFix`
  replaced; nothing can do that for a server that has already rewritten it.

### A secret from your CDN

The first point above is the one the application cannot see for itself: an
address in the CDN's ranges shows which CDN connected, not whose
configuration of it the request came through. Most CDNs can add a header of
your choosing to every request they send to the origin. Give that header a
secret value and SessionArmor checks it:

```python
import os

SESSION_ARMOR_PROXY_SECRET_HEADER = "X-Origin-Secret"
SESSION_ARMOR_PROXY_SECRETS = [os.environ["ORIGIN_SECRET"]]
```

With the engine, the options are `proxy_secret_header` and `proxy_secrets`.

A request from a listed network that does not carry one of the secrets then
has no client address, whatever its client-address header says: a signed-in
session is ended with `session_evaluation_error` and none is established. A
request from any other address is not asked for the secret. The comparison
takes the same time whichever value was sent, and a header sent twice is
refused. The same check applies to a forwarded chain read with
`SESSION_ARMOR_TRUSTED_PROXY_DEPTH`.

- **It is a password.** Generate at least 32 random characters, keep it in a
  secret manager and out of the repository, and send it over TLS between the
  CDN and the origin only. It is in neither the configuration's nor the
  request context's `repr`, and SessionArmor never logs it; your server may,
  if it logs request headers.
- **Replace it without a gap.** List the new value beside the old one, change
  the CDN, then remove the old one. Up to eight values are accepted.
- **It covers signed-in sessions, not the whole application.** Anonymous
  requests are not checked by SessionArmor. Where the origin must refuse
  everything that did not come through your CDN, do that at the server or
  the firewall as well.
- **It does not replace the other three points.** The CDN must still replace
  the client-address header, and the server must still leave the connecting
  address alone.

- **Give the header a name that error reports hide.** Django's debug page and
  the error emails it sends to `ADMINS` list the request's headers, and
  replace the value only of those whose names hold `API`, `TOKEN`, `KEY`,
  `SECRET`, `PASS` or `SIGNATURE`, and from Django 5.2 on `AUTH`.
  `X-Origin-Secret` is hidden; `X-Origin-Verify` would be shown in clear, and
  so would `X-Origin-Auth` before Django 5.2. `manage.py check --deploy` warns
  with `session_armor.W025` for a name that is not hidden. Your error tracker
  and your access logs have rules of their own: check them too.
- **Leaving the secrets unset is not a mistake by itself.**
  `SESSION_ARMOR_PROXY_SECRETS` of `None` or `""`, which is what an unset
  environment variable usually becomes, counts as not set. With the header
  named and no secret, the configuration is refused.

Without a secret, `manage.py check --deploy` warns with `session_armor.W020`
when a listed network is public and a client address is believed from it,
whether from the header or from `X-Forwarded-For` with a proxy depth. Silence
it (`SILENCED_SYSTEM_CHECKS`) if the addresses are yours alone, or your server
verifies the proxy another way, such as mutual TLS.

`X-Forwarded-For` and `Forwarded` are refused as the header's name: they hold
a chain that the client can extend, and are read by counting hops
(`SESSION_ARMOR_TRUSTED_PROXY_DEPTH`). Standard request headers such as `Host`
and `Cookie`, which the client writes, are refused too. The two settings are
alternatives and `manage.py check` reports both together as
`session_armor.E001`. Changing from one to the other signs out only the users
whose address reads differently afterwards.

## User-Agent binding

By default a session is bound to the exact `User-Agent` header. A browser
update changes that header, and Chrome and Edge raise their major version
about every four weeks, so with the default every user of those browsers is
signed out about once a month, on the first request after the update.

```python
SESSION_ARMOR_USER_AGENT_BINDING = "stable"
```

With the engine: `SessionArmorConfig(user_agent_binding="stable")`.

`"stable"` binds the session to the header with every number replaced by `0`
(a version such as `124.0.0.0` or `10_15_7` becomes one `0`). What is left
names the browser, its engine and the platform:

```text
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36
Mozilla/0 (Windows NT 0; Win0; x0) AppleWebKit/0 (KHTML, like Gecko) Chrome/0 Safari/0
```

A session then survives an update of the browser or of the operating system,
and still ends when the cookie is presented by another browser, another
platform or another kind of device.

What you give up: the numbers. A copied cookie replayed from the same browser
family on the same platform at a different version is no longer refused by this
factor, and neither is one from a device whose name differs only in a number
(`Pixel 7` and `Pixel 8`, `Windows NT 6.1` and `Windows NT 10.0`). A header
that is mostly numbers keeps little: an application's own client that sends
`MyApp/3.2 build 8841 device 550e8400` is bound to `MyApp/0 build 0 device 0`
plus whatever letters the identifier holds, so give such a client a factor of
its own (`client_factors`) and do not rely on this one. The header was never a strong signal: anyone who holds the cookie can
send any header, and often saw the victim's. Its use is to notice a cookie that
turned up somewhere else by accident or by careless reuse, and the stable form
keeps that. Keep the address binding and the timeouts.

Moving from `"exact"` to `"stable"` does not sign anyone out. A session bound
to the exact header is accepted from that exact header and re-bound in the
stable form on that request. Going back from `"stable"` to `"exact"` signs out
the sessions that were bound in the stable form.

Change the setting on every instance at once, as for the network prefix.
While some instances still run with `"exact"`, a session that a `"stable"`
instance has re-bound is refused by them with `fingerprint_mismatch`.

The setting applies to the factor named `user_agent`, including one that your
own `get_fingerprint_factors()` or `client_factors` returns under that name.

The default is `"exact"` so that upgrading the package never loosens a binding
by itself. For a browser application, `"stable"` is the recommended value.

## Which factor changed

A `session.terminated` event with the reason `fingerprint_mismatch` carries a
`factors` field that names the factors that differed, and never their values:

```json
{"event":"session.terminated","factors":["user_agent"],"ip_hash":"…","reason":"fingerprint_mismatch","uid":"42"}
```

Count these by factor before you tune a binding: many `["ip"]` from IPv6
clients points at [network binding](#network-binding), many `["user_agent"]`
at the stable form above.

The names come from keyed digests that are stored with the session
(`_sa_factors`): for each factor, 64 bits of its value under 64 bits of its
name, both keyed with the state key and the session's nonce. They are a
diagnosis and decide nothing: whether a session is accepted depends only on
the binding MAC, so changing or removing the digests can at most change which
names the audit event gives, or leave it without any.

- A session bound by an earlier release has no digests, and its event has no
  `factors` field until the session is re-bound.
- A factor the session was bound with that the request does not supply is
  reported as `(missing)`: the session holds no factor names, so it cannot be
  named.
- A factor that matches in the form it was bound in, before a setting was
  relaxed, is not reported.
- Where the session is a signed cookie that the client can read (Starlette's
  and Flask's default sessions, Django's `signed_cookies` backend), the cookie
  shows how many factors are bound. It shows neither their names nor their
  values, and the digests of two sessions cannot be compared.

## Observing before you enforce

Turning binding on for an existing population is a guess about how often
addresses and headers change for real users. `"observe"` measures it first:

```python
SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"
```

With the engine: `SessionArmorConfig(binding_enforcement="observe")`.

While observing, a request from a client the session was not bound to:

- is served: the session is **not** ended;
- writes one audit event, at `WARNING` with the `AUDIT` prefix, sealed when an
  audit signing key is set:

  ```json
  {"event":"session.binding_changed","factors":["ip"],"ip_hash":"…","sid":"5c18b8afe84d4777","uid":"42"}
  ```

- re-binds the session to the new client, so that one change is normally one
  event, and a session that alternates between two clients (a sign of a shared
  cookie) shows as a run of events with the same `sid`. The event repeats
  where the re-binding is not stored: on each WebSocket handshake (a handshake
  cannot store session changes), for requests that arrive in parallel with the
  old state, and in Django for a response the session middleware does not save
  (a 500). Count sessions (`sid`), not events;
- calls a hook: `on_binding_change(request, factors)` on the Django
  middleware, `on_binding_change=` on the Starlette middleware
  (`(connection, factors)`, may be `async`) and on `FlaskSessionArmor`
  (`(factors)`). With the engine, `SessionVerdict.binding_changed` and
  `.changed_factors` say the same. A hook that raises is logged and the request
  continues. Use it to notify the user of a new device, or to set a flag that
  your views read to ask for a step-up; what the hook returns is ignored.

Observing is a measurement, not a protection:

- A copied cookie is not stopped by the binding. Timeouts, claim binding,
  revocation and the session registry work as before.
- Evidence names **no** binding factors (`binding_factors == ()`), because none
  is enforced. `require_trusted_session(binding_factors=...)` therefore
  refuses, and so does AccessGate's `SessionAssurancePolicy` with its default
  `require_binding=True`; set `require_binding=False` there for as long as you
  observe, and put it back when you enforce.
- `manage.py check --deploy` warns with `session_armor.W019`.

Set it back to `"enforce"` when the counts are acceptable. Nobody is signed out
at either change of this setting.

Before you enforce again, look at the sessions that produced
`session.binding_changed` events. Each of them is now bound to whoever used
it last. If that was someone who copied the cookie, enforcing keeps the copy
and signs out the owner. End those sessions (`end_session()`, or
`get_sessions_valid_after()` for the user) unless you know the change was the
user's own. With a session registry, a record keeps the address pseudonym and
client label from when the session was established, not from the client it
was last re-bound to.
