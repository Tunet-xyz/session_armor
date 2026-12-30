# SessionArmor

[![PyPI](https://img.shields.io/pypi/v/SessionArmor)](https://pypi.org/project/SessionArmor/)
[![Python 3.10–3.14](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)](https://pypi.org/project/SessionArmor/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/Tunet-xyz/session_armor/blob/main/LICENSE)

**Framework-neutral session-assurance contracts with an optional Django adapter for session integrity, privacy-aware audit logging, and configurable request gates.**

Part of the [Tunet](https://www.tunet.xyz/engineering/) open-source libraries, alongside [AccessGate](https://github.com/Tunet-xyz/access_gate), [GeoCanon](https://github.com/Tunet-xyz/geo_canon), and [SwapLayer](https://github.com/Tunet-xyz/swap_layer). See the [SessionArmor product page](https://www.tunet.xyz/engineering/session-armor/) for the public capability overview.

The dependency-free core provides immutable assurance evidence and typed gate
decisions. The optional Django adapter provides drop-in middleware classes and a
gate base class that you subclass, which together harden an application's session
layer.

## Features

| Middleware | Purpose |
|-----------|---------|
| `SessionSecurityMiddleware` | Keyed continuity binding, validated absolute/idle timeouts, claim drift detection, typed assurance evidence, and audit events for the beginning and the end of each session |
| `AuditMiddleware` | Structured, privacy-aware security audit events for authenticated request outcomes |
| `GateMiddleware` | Typed, identity-bound workflow gates with bounded, revocation-aware caching |
| `SessionSecurityWebSocketMiddleware` (*new after 1.2*) | The same verification for the WebSockets of a Django site with Channels, which no middleware in `MIDDLEWARE` sees, and an origin check for their handshakes |

All of them are **hookable** — override methods to customize behavior without touching internals.

The same session checks run outside Django. `SessionGuard` is the
framework-neutral engine, with adapters for FastAPI, Starlette and Flask; see
[FastAPI, Starlette, Flask and other frameworks](https://github.com/Tunet-xyz/session_armor/blob/main/docs/frameworks.md).
`session_armor.testing` builds real evidence for your tests; see
[Testing](https://github.com/Tunet-xyz/session_armor/blob/main/docs/testing.md).

In 1.3 or later, a session registry lets users see and end their sessions,
lets an administrator end any session, and limits how many a user has at once;
and a session can be bound to the client's network instead of its exact
address, for IPv6 devices that change address. Both are off by default; see
[Session records, session limits and network binding](https://github.com/Tunet-xyz/session_armor/blob/main/docs/sessions.md).

Also new after 1.2: support staff can use a session in a user's place without
becoming indistinguishable from them. An impersonated session names the actor
in its signed state and in evidence, ends after fifteen minutes by default,
carries nothing the actor proved, and stays out of whatever a recent sign-in
or a one-time code guards; see
[Impersonation](https://github.com/Tunet-xyz/session_armor/blob/main/docs/impersonation.md).

And an identity provider can end sessions here. When a user signs out there,
leaves the company or has their account taken over, SessionArmor receives the
provider's message (OpenID Connect back-channel logout, CAEP and RISC security
events, or Global Token Revocation, which Okta calls Universal Logout), checks
it, and ends the sessions it names; see
[Sign-outs an identity provider orders](https://github.com/Tunet-xyz/session_armor/blob/main/docs/identity-provider.md).

The audit log now has the whole life of a session: when it began and how the
user signed in, which requests were made in it, and when and why it ended,
under one identifier. A stolen session's story is one search away, also in a
SIEM; see [Audit events](https://github.com/Tunet-xyz/session_armor/blob/main/docs/sessions.md#audit-events).

A leaked database does not have to give the sessions away. Django stores each
session under the very key that its cookie holds, so whoever reads the table, a
backup or a query log has the cookie of everybody who is signed in.
SessionArmor's session engines store a hash instead, need no migration, and raise
an alarm when somebody tries such a hash as a cookie; see
[Session keys that the server does not store](https://github.com/Tunet-xyz/session_armor/blob/main/docs/session-keys.md).

A sign-out can reach what is already open. A WebSocket or an event stream is
verified when it is opened and can then stay open for hours, whatever becomes of
the session. With `recheck_interval`, SessionArmor closes it when its session is
over: at once if that happens in the same process, and otherwise within the
interval you choose. That works in FastAPI, Starlette and Django, and in Flask
for event streams; there a WebSocket is a loop of yours, which asks with one line.
And a page of another site cannot open one with the cookies of your users, which
browsers let it try.
See [Connections that stay open](https://github.com/Tunet-xyz/session_armor/blob/main/docs/connections.md).

A page that asks for news every minute does not have to keep its session from
the idle timeout. You name the requests that are no activity, a page can ask how
long its session lasts, and a script from the guide warns users before they are
signed out, as WCAG 2.2 requires; see
[Timeouts and activity](https://github.com/Tunet-xyz/session_armor/blob/main/docs/timeouts.md).

New here? The [notes example](https://github.com/Tunet-xyz/session_armor/tree/main/examples/notes)
is a small Django project that uses SessionArmor and AccessGate together, with a
ten-minute walkthrough.

## Version 1.2

The documented assurance contracts, typed gate decisions, explicit Django adapter,
extension hooks, and `sessionarmor-mcp` entry point form the stable 1.x API.
The dependency-free core supports Python 3.10–3.14, the free-threaded build of
3.14 included; the Django extra supports Django 4.2–6.x (`<7`). Use a Django
version still receiving upstream security updates. The `session-armor.assurance/v1` schema remains unchanged. Version 1.1
added Django 6 support and the `python -m session_armor.mcp` entry point.

Version 1.2 adds server-side session revocation, required establishment at
login, Django system checks, tamper-evident audit events with a log verifier,
step-up views that require a recent login, and MCP tools that review settings.
It also closes four ways a request could skip a check, so read these before
upgrading from 1.1:

- A user object that is falsy while authenticated (a claims mapping with
  `__len__`, for example) is now checked like any other; before, its requests
  passed every middleware unchecked.
- A path with a `.` or `..` segment is never exempt. If you relied on such a
  path matching `exempt_paths`, exempt the normalized path instead.
- A gate with `requires_trusted_session = True` accepts only SessionArmor's own
  `SessionAssurance`. A test double with a truthy `trusted` attribute no longer
  satisfies it; build real evidence instead.
- Altered session state with old timestamps is reported as
  `state_integrity_failure` at `WARNING`, not as a routine timeout, so alerts
  keyed on termination reasons may fire where they were silent.

The default audit `uid` is now the subject identifier as a string, and a user
with an empty `sub` is named by its primary key. New settings default to the
1.1 behaviour: nothing is sealed, revoked, or required at login until you turn
it on.

Upgrading from 0.5 keeps the explicit imports below (0.6.0 was never published
to PyPI; its changes ship in 1.0.0). Older integrations
must move middleware imports to `session_armor.adapters.django`, return
`GateDecision` from gate hooks, and use the `SESSION_ARMOR_*` settings documented
here. See the [changelog](https://github.com/Tunet-xyz/session_armor/blob/main/CHANGELOG.md) and [release procedure](https://github.com/Tunet-xyz/session_armor/blob/main/docs/RELEASE.md).

## Installation

```bash
pip install SessionArmor
```

The core install has no framework dependency. Install the Django adapter when
middleware integration is required:

```bash
pip install "SessionArmor[django]"
```

For FastAPI, Starlette or Flask, install that framework's extra instead:

```bash
pip install "SessionArmor[fastapi]"      # or [starlette], or [flask]
```

## Quick start

```python
# settings.py
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    # ... your auth middleware ...
    'session_armor.adapters.django.SessionSecurityMiddleware',
    'session_armor.adapters.django.AuditMiddleware',
    # ... rest of your middleware ...
]

# Optional settings (shown with defaults)
SESSION_ARMOR_ABSOLUTE_TIMEOUT = 28800
SESSION_ARMOR_IDLE_TIMEOUT = 1800
SESSION_ARMOR_BIND_IP = True
SESSION_ARMOR_BIND_USER_AGENT = True
SESSION_ARMOR_DETECT_CLAIM_DRIFT = True
SESSION_ARMOR_REQUIRE_BINDING = True
SESSION_ARMOR_REQUIRE_ESTABLISH = False  # True: only establish() binds a session
SESSION_ARMOR_CLOCK_SKEW = 60
SESSION_ARMOR_LAST_ACTIVE_RESOLUTION = 0
SESSION_ARMOR_IMPERSONATION_LIFETIME = 900  # the longest sessions.impersonate() lasts
SESSION_ARMOR_NO_STORE = True
# New after 1.2. What the browser is asked to drop when a session ends, e.g.
# ("cache", "storage"); () sends no Clear-Site-Data header (docs/sessions.md).
SESSION_ARMOR_CLEAR_SITE_DATA = ()
SESSION_ARMOR_STATE_KEY = SECRET_KEY
SESSION_ARMOR_STATE_KEY_FALLBACKS = None  # None: follow SECRET_KEY_FALLBACKS
SESSION_ARMOR_AUDIT_PEPPER = SECRET_KEY

# Forwarded headers are ignored at depth 0; a non-zero depth also needs CIDRs.
SESSION_ARMOR_TRUSTED_PROXY_DEPTH = 0
SESSION_ARMOR_TRUSTED_PROXY_CIDRS = ()
# New after 1.2. Instead of a depth, for a CDN that writes one client address
# in a header of its own; read only from the CIDRs above (docs/sessions.md).
SESSION_ARMOR_CLIENT_IP_HEADER = None  # e.g. "CF-Connecting-IP"
# New after 1.2. A secret your CDN adds to origin requests, so that a request
# from its shared addresses is shown to come through your configuration.
SESSION_ARMOR_PROXY_SECRET_HEADER = None  # e.g. "X-Origin-Secret"
SESSION_ARMOR_PROXY_SECRETS = ()          # from a secret manager
# New after 1.2. 1, 2 or 3: check --deploy then reports where the timeouts and
# the session cookie are outside NIST SP 800-63B-4 for that assurance level.
# It changes nothing at run time (docs/nist-800-63b.md).
SESSION_ARMOR_NIST_AAL = None

# 1.3 or later (docs/sessions.md)
SESSION_ARMOR_BIND_IPV4_PREFIX = 32   # 24 to 32; 32 binds the exact address
SESSION_ARMOR_BIND_IPV6_PREFIX = 128  # 48 to 128; 64 binds the client's /64
SESSION_ARMOR_USER_AGENT_BINDING = "exact"   # "stable": survives browser updates
SESSION_ARMOR_BINDING_ENFORCEMENT = "enforce"  # "observe": audit a change, keep the session
SESSION_ARMOR_REGISTRY = None         # a session registry: list and end sessions
SESSION_ARMOR_MAX_SESSIONS = None     # sessions a user may have at once
SESSION_ARMOR_SESSION_LIMIT_ACTION = "evict_oldest"  # or "refuse"
SESSION_ARMOR_REGISTRY_TOUCH_INTERVAL = 60

# 1.3 or later. Close open WebSockets and event streams when their session is
# over, looking every so many seconds, e.g. 20 (docs/connections.md).
SESSION_ARMOR_RECHECK_INTERVAL = None  # None: a connection outlives its session
# The responses that count as such streams.
SESSION_ARMOR_LIVE_MEDIA_TYPES = ("text/event-stream", "multipart/x-mixed-replace")

# 1.3 or later. Requests that a page sends by itself keep no session alive, and
# a path at which it can ask how long its session lasts (docs/timeouts.md).
SESSION_ARMOR_PASSIVE_PATHS = ()   # e.g. ("/api/news/",)
SESSION_ARMOR_STATUS_PATH = None   # e.g. "/session/status/"

# 1.3 or later (docs/session-keys.md). As Django's engine of the same name, with
# a hash of the session key in the table; there are .cached_db and .cache too.
SESSION_ENGINE = "session_armor.adapters.django.backends.db"  # not the default
# True while you change to it: sessions stored under their key are accepted.
SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS = False
```

> **Note on audit IP hashing.** Audit logs pseudonymize the client IP with a
> keyed HMAC-SHA256 so the value can't be reversed from the (low-entropy) IPv4
> space. Set a dedicated `SESSION_ARMOR_AUDIT_PEPPER` to rotate it independently
> of `SECRET_KEY`, or to share it across services for cross-log correlation.
> If unset, it falls back to `SECRET_KEY`.

> **Note on key rotation.** `SESSION_ARMOR_STATE_KEY_FALLBACKS` lists retired
> state keys. They only verify existing session state, which is then re-signed
> with the current key; they never sign. Left at `None`, a state key that
> follows `SECRET_KEY` uses Django's `SECRET_KEY_FALLBACKS`, so Django's
> documented rotation keeps sessions alive. Do not keep a key that may have
> leaked. Session identifiers (the gate cache scope) change once, so gates
> re-check once. With a [session registry](https://github.com/Tunet-xyz/session_armor/blob/main/docs/sessions.md)
> they stay as they are, and a session needs the key it was established under
> for as long as it lives: keep a retired key for one absolute timeout.

> **Note on proxy trust.** The secure default (`DEPTH = 0`) ignores
> `X-Forwarded-For`. To use it, configure both the exact number of proxy hops
> and their CIDR ranges. Each trusted hop is checked from the socket peer back
> toward the client; a malformed client entry or hop and catch-all trusted
> networks (new after 1.2: any broader than /8 or, for IPv6, /16) are rejected. Entries left of the client are never read, and
> forwarded entries may carry a port. Behind a CDN that writes the client
> address in one header of its own, name that header with
> `SESSION_ARMOR_CLIENT_IP_HEADER` instead (new after 1.2): it is read only
> from the CDN's networks and must hold exactly one address. See
> [Behind a CDN](https://github.com/Tunet-xyz/session_armor/blob/main/docs/sessions.md#behind-a-cdn) for what the origin must
> guarantee first, and for the secret header
> (`SESSION_ARMOR_PROXY_SECRET_HEADER`) that lets SessionArmor check that a
> request came through your own configuration of the CDN.

## Checking your setup

Add the adapter to `INSTALLED_APPS` to have Django review the setup. The app has
no models, migrations, URLs or templates. It registers system checks and, new
after 1.2, has the command `hash_session_keys`.

```python
INSTALLED_APPS = [
    # ...
    "session_armor.adapters.django",
]
```

```bash
python manage.py check            # broken settings and middleware order
python manage.py check --deploy   # plus production advice
```

`check` fails on anything that would break or silently bypass SessionArmor.
Without it, an invalid setting is only raised when the first signed-in request
arrives.

| ID | Meaning |
| --- | --- |
| `session_armor.E001` | A SessionArmor setting has an invalid value |
| `session_armor.E002` | `SessionSecurityMiddleware` is not after Django's `SessionMiddleware` |
| `session_armor.E003` | `SessionSecurityMiddleware` runs before `AuthenticationMiddleware` and protects nothing |
| `session_armor.E004` | A gate runs before `AuthenticationMiddleware` and lets every request through |
| `session_armor.E005` | A trusted-session gate runs before `SessionSecurityMiddleware` and rejects everything |
| `session_armor.W001` | `SessionSecurityMiddleware` is not in `MIDDLEWARE` |

`check --deploy` adds advice, each with a hint that names the fix:

| ID | Meaning |
| --- | --- |
| `session_armor.W010` | `SESSION_COOKIE_SECURE` is not `True` |
| `session_armor.W011` | `SESSION_COOKIE_HTTPONLY` is not `True` |
| `session_armor.W012` | `SESSION_COOKIE_SAMESITE` is not `'Lax'` or `'Strict'` |
| `session_armor.W013` | The state key or audit pepper is shorter than 32 bytes |
| `session_armor.W014` | Signed-cookie sessions cannot be ended at sign-out: no `get_sessions_valid_after()` and no session registry; or there is a registry, but also exempt paths, and `forget_on_logout` is not connected |
| `session_armor.W015` | `SESSION_ARMOR_REQUIRE_ESTABLISH` is `False` (first use binds the session) |
| `session_armor.W016` | Django is behind a proxy but `SESSION_ARMOR_TRUSTED_PROXY_DEPTH` is `0` and no `SESSION_ARMOR_CLIENT_IP_HEADER` is set |
| `session_armor.W017` | `SESSION_ARMOR_REQUIRE_BINDING` is `False` |
| `session_armor.W018` | `SESSION_ARMOR_REGISTRY` is the in-memory registry, which worker processes do not share |
| `session_armor.W019` | `SESSION_ARMOR_BINDING_ENFORCEMENT` is `"observe"`: a binding change is audited and the session is not ended |
| `session_armor.W020` | `SESSION_ARMOR_CLIENT_IP_HEADER`, or `X-Forwarded-For` with a proxy depth, is believed from public networks and no `SESSION_ARMOR_PROXY_SECRET_HEADER` is set |
| `session_armor.W025` | `SESSION_ARMOR_PROXY_SECRET_HEADER` has a name that Django's error reports do not hide |
| `session_armor.W026` | The database registry's MySQL or MariaDB uses `REPEATABLE READ`, under which ending all sessions inside a transaction can miss one |
| `session_armor.W027` | `SESSION_ENGINE` stores each session under its key, so whoever reads the store has the cookie of every session ([Session keys](https://github.com/Tunet-xyz/session_armor/blob/main/docs/session-keys.md)) |
| `session_armor.W028` | `SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS` is `True`: the change to an engine that stores no keys is not finished |
| `session_armor.W029` | The engine stores no keys, but `allauth.usersessions` does |
| `session_armor.W030` | `SESSION_SAVE_EVERY_REQUEST` is `True` with `SESSION_ARMOR_PASSIVE_PATHS`: long polling undoes what the user did meanwhile ([Timeouts and activity](https://github.com/Tunet-xyz/session_armor/blob/main/docs/timeouts.md)) |
| `session_armor.W031` | Channels gives consumers a session that nobody has looked at, because their router is not behind `SessionSecurityWebSocketMiddleware` ([WebSockets in Django](https://github.com/Tunet-xyz/session_armor/blob/main/docs/connections.md#websockets-in-django)) |
| `session_armor.E006` | `SESSION_ARMOR_REGISTRY` is the database registry, but its app is not in `INSTALLED_APPS` |
| `session_armor.E007` | `SESSION_ARMOR_NIST_AAL` is not `1`, `2`, `3` or `None` |
| `session_armor.W021`, `session_armor.W022`, `session_armor.W023`, `session_armor.W024` | Only with `SESSION_ARMOR_NIST_AAL` set: a timeout over the level's limit, a session cookie without the `__Host-` prefix, a cookie that outlives the session, session data held in the cookie ([NIST SP 800-63B-4](https://github.com/Tunet-xyz/session_armor/blob/main/docs/nist-800-63b.md)) |

Silence one you have decided to accept with Django's `SILENCED_SYSTEM_CHECKS`.
Order checks need the middleware to be importable and compare against Django's
own `SessionMiddleware` and `AuthenticationMiddleware`; a custom authentication
middleware is not recognised, so check its position yourself.

## Building a gate

```python
from session_armor import GateDecision
from session_armor.adapters.django import GateMiddleware
from django.shortcuts import redirect

class ComplianceGate(GateMiddleware):
    gate_id = 'compliance'
    cache_ttl_setting = 'COMPLIANCE_CACHE_TTL'
    default_cache_ttl = 3600
    requires_trusted_session = True
    exempt_paths = ('/accept-terms/',)  # the page on_reject() redirects to

    def check(self, request) -> GateDecision:
        if user_accepted_current_terms(request):
            return GateDecision.allow('current_terms_accepted')
        return GateDecision.reject('terms_acceptance_required')

    def on_reject(self, request, decision):
        return redirect('/accept-terms/')
```

Exempt the page that `on_reject()` redirects to, or a rejected user is sent
back to it in a loop. The view that records acceptance should call
`ComplianceGate.invalidate(request)`; otherwise the cached rejection holds for
the full TTL.

A gate with `requires_trusted_session = True` passes only requests carrying
SessionArmor's own trusted `request.session_assurance`, so it rejects every path
that `SessionSecurityMiddleware` exempts, unless its own `exempt_paths` repeat them.
Set `follow_session_exemptions = True` to let those requests through instead.

If `check()` raises, `on_error()` turns the failure into a rejection, and that
rejection is cached for the full TTL like any other result. Set
`error_cache_ttl` (seconds) to re-check sooner once a dependency recovers.

The page a rejection leads to can read the last result with
`ComplianceGate.get_cached_decision(request)` or `get_context(request)`; the
`_gate_*` session keys behind them are private.

### "Check once" gates

For gates that should only kick in once (onboarding, compliance), set
`recheck_after_pass = False`: a passing result is then reused with no TTL
re-checks, for up to `sticky_pass_max_age` seconds and while
`get_state_version()` returns the version it was cached under. A sticky pass
needs at least one of the two: with no `sticky_pass_max_age` and a `None`
version, a pass is never reused and `check()` runs on every request.
Rejections still re-check on the TTL. To push new requirements to
already-passed sessions (a new document version, a new onboarding step),
implement `get_state_version()` against a shared cache key and bump that key
on publish — every active session re-checks exactly once, with no per-request
database hits. It must return a non-empty string of at most 256 characters or
`None`; anything else, an empty string included, fails closed:

```python
from django.core.cache import cache

class ComplianceGate(GateMiddleware):
    gate_id = 'compliance'
    recheck_after_pass = False  # Pass once, stay passed
    sticky_pass_max_age = 3600  # Re-check a pass at least hourly, version or not

    def get_state_version(self, request) -> str | None:
        # Bumped by admin tooling when a new document version is published;
        # None until the key is first set.
        return cache.get(f'compliance_version:{request.user.platform}')

    def check(self, request) -> GateDecision:
        return (
            GateDecision.allow('current_terms_accepted')
            if user_accepted_current_terms(request)
            else GateDecision.reject('terms_acceptance_required')
        )
```

> **Sticky passes and revocation.** With `recheck_after_pass = False` and a
> state version but no `sticky_pass_max_age`, a pass is cached until the
> session ends, `invalidate()` is called, or the state version changes — so it
> is **not** appropriate for authorization/entitlement gates where access may
> be revoked. For those, use a normal TTL gate, drive
> `get_state_version()`, or set `sticky_pass_max_age` (seconds) to cap how long
> a sticky pass may be reused before a forced re-check.

## Customizing session security

```python
from session_armor.adapters.django import SessionSecurityMiddleware

class MySessionSecurity(SessionSecurityMiddleware):
    exempt_paths = ('/health/', '/static/')
    last_active_resolution = 60  # only rewrite last-active timestamp every 60s

    def get_critical_claims(self, user):
        # Auth0 / OIDC claims that must not change mid-session; values must be
        # strings, so convert UUIDs and other types explicitly.
        return [str(user.sub), str(user.organization_uuid), str(user.platform)]

    def get_login_url(self, request):
        platform = getattr(request.user, 'platform', '')
        return f'/{platform}/login/' if platform else '/login/'

# After a reviewed server-side claim update, use the public API rather than
# writing SessionArmor's private session keys. Pass the updated user when
# request.user still holds the old claims; refresh_assurance=True also
# re-verifies and re-issues this request's evidence, so code never builds
# SessionAssurance itself.
MySessionSecurity(lambda request: request).rebaseline_claims(
    request, updated_user, refresh_assurance=True
)

# At an authentication boundary (a new sign-in on an existing session), forget
# the previous state; has_state(session) says whether rebaseline_claims() can run.
MySessionSecurity.discard_state(request.session)

# In the login view, once the session holds the new identity, bind it to the
# client that logged in. Otherwise the first later request presenting the new
# cookie sets the binding (with signed cookies, at any time until it expires).
MySessionSecurity(lambda request: request).establish(request, user)
```

To bind every `django.contrib.auth.login()` without touching the login views,
connect the receiver once, for example in `AppConfig.ready()`:

```python
from django.contrib.auth.signals import user_logged_in

user_logged_in.connect(MySessionSecurity.establish_on_login)
```

With every login bound, set `SESSION_ARMOR_REQUIRE_ESTABLISH = True`. (The audit
log shows whether every login is: a `session.established` event with
`"first_use":true` is a session that a request bound, and no login. *New after
1.2.*) An authenticated session that was never established is then terminated
(`session_not_established`) instead of being bound to whichever client presents
its cookie first. Roll it out after the receiver or the `establish()` call is
live, since sessions without SessionArmor state are signed out once. A login
the receiver cannot bind (no client address, as with the test client's
`force_login()`) is logged and left unestablished, so tests that use it keep
the setting off or call `establish()` themselves.

To sign a user out everywhere, override `get_sessions_valid_after(user)` to
return a timestamp you store when the password changes, the account is
recovered, or a device is reported lost:

```python
class MySessionSecurity(SessionSecurityMiddleware):
    def get_sessions_valid_after(self, user):
        revoked_at = user.sessions_revoked_at  # a DateTimeField, or None
        return revoked_at.timestamp() if revoked_at else None
```

Every session established before that time is terminated with
`session_revoked` on its next request, whatever the session backend. Call
`establish()` after storing the timestamp to keep the session that made the
change.

The subject is named by `get_subject_identifier(user)`: the first of `sub`,
`pk`, and `id` that is neither `None` nor empty. Gates and audit events use the
same identifier.

`exempt_paths` are matched against `request.path_info`, the path Django routes
on, so leave any deployment mount prefix out of them. Matching respects path
segments: `/health` exempts `/health` and `/health/live` but not
`/health-internal`, and `/` exempts only the root URL. A path with a `.` or
`..` segment, such as `/static/../admin/`, is never exempt.

To diagnose a `fingerprint_mismatch`, `binding_digests(request)` returns keyed
digests of each binding factor (`hash_ip(value, length=12)` with the audit
pepper), so logs can show which factor changed without holding a raw IP or
User-Agent.

New after 1.2: the `session.terminated` event for a `fingerprint_mismatch`
names the factors that changed (`"factors": ["user_agent"]`), so you do not
need to log digests yourself. Two settings make binding fit real users:

```python
# A browser update no longer signs the user out (Chrome changes its
# User-Agent about every four weeks). Another browser or platform still does.
SESSION_ARMOR_USER_AGENT_BINDING = "stable"

# Measure before you enforce: a binding change is audited as
# session.binding_changed and the session is kept. Not a protection.
SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"
```

See [User-Agent binding](https://github.com/Tunet-xyz/session_armor/blob/main/docs/sessions.md#user-agent-binding) and
[Observing before you enforce](https://github.com/Tunet-xyz/session_armor/blob/main/docs/sessions.md#observing-before-you-enforce).

## Requiring a recent login for sensitive views

Being signed in is not enough for some actions: changing an email address,
exporting data, creating an API key. `require_trusted_session` runs a view only
for a session SessionArmor verified on this request, and `max_age` adds "sudo
mode", a login within the last N seconds:

```python
from session_armor.adapters.django import require_trusted_session


@require_trusted_session(max_age=600)  # logged in within the last 10 minutes
def export_billing(request):
    ...
```

A request that does not qualify never reaches the view. A GET or HEAD is
redirected to `LOGIN_URL` with `next` set to the request's own path, so the
user logs in and returns; any other method gets `403`, because its body cannot
be replayed after a login. The session itself is not terminated.

| Option | Requires |
| --- | --- |
| none | Trusted SessionArmor evidence on this request |
| `max_age=600` | The session was established (the user logged in) at most 600 seconds ago |
| `binding_factors={"ip"}` | The session is bound to each named factor |
| `claims_bound=True` | The session is bound to the user's critical claims |
| `authentication_methods={"otp"}` | The session has proven every named authentication method (new after 1.2, see below) |
| `max_authentication_age=300` | Each named method was proven at most 300 seconds ago; with no methods named, the most recent proof of any method |
| `on_fail=handler` | `handler(request, decision)` builds the response; `decision.reason` is one of `session_armor.step_up.STEP_UP_REASONS`: `trusted_session_required`, `recent_login_required`, `binding_factor_required`, `claims_binding_required`, `authentication_method_required`, `recent_authentication_required` or, for an [impersonated session](https://github.com/Tunet-xyz/session_armor/blob/main/docs/impersonation.md), `impersonation_not_allowed` |
| `login_url`, `redirect_field_name` | Where a GET is sent, and the name of the return parameter (`None` omits it) |
| `step_up_url="/verify/"` | Where a GET that fails only the two authentication requirements is sent instead of the login page |

`max_age` counts from when the session was established, so connect
`SessionSecurityMiddleware.establish_on_login` to `user_logged_in` (see
[the quick start](#quick-start)); without it, logging in again as the same user
does not restart the clock and the view stays closed. Use
`method_decorator(require_trusted_session(...), name="dispatch")` on class-based
views; async views are supported. The check itself is framework-neutral:
`session_armor.StepUpRequirement(max_age=600).check(assurance)` returns a
`GateDecision`.

### Requiring an authentication method

New after 1.2 (unreleased). A recent login says nothing about how the user
logged in. To require a one-time code or a passkey for an action, tell
SessionArmor what your code verified, and require it:

```python
from session_armor.adapters.django import require_trusted_session, sessions


def verify_code(request):  # your step-up page
    ...  # check the code yourself; SessionArmor does not verify any method
    sessions.record_authentication(request, ["otp"])


@require_trusted_session(
    authentication_methods={"otp"}, max_authentication_age=300, step_up_url="/verify/"
)
def approve_payout(request):
    ...
```

The record of methods and times is bound to the session and the user with the
state key, so it cannot be altered or moved to another session, and it reaches
AccessGate in the session's evidence. Method names are yours (`pwd`, `otp`,
`hwk`, ...). See [Step-up authentication](https://github.com/Tunet-xyz/session_armor/blob/main/docs/step-up.md) for recording the
sign-in method, FastAPI and Flask, the state and audit event, and the limits.
With django-allauth, `session_armor.adapters.django.allauth` (new after 1.2,
`SessionArmor[allauth]`) records the steps allauth verified, at sign-in and at
re-authentication, with no code of yours.

## AccessGate integration

SessionArmor and AccessGate are complementary boundaries. SessionArmor decides
whether the authenticated session is still trustworthy and attaches an immutable
`request.session_assurance` record. AccessGate's Django adapter carries that
record into authorization context, where `SessionAssurancePolicy` denies stale,
missing, malformed, or subject-mismatched evidence before business policies may
grant an action:

```python
from access_gate import AuthorizationEngine, RolePolicy, SessionAssurancePolicy

engine = AuthorizationEngine([
    SessionAssurancePolicy(actions={'records.read'}),
    RolePolicy({'records_reader'}, actions={'records.read'}),
])
```

The assurance policy is deny-only: a trusted session never grants a permission
by itself. In code of your own, test `request.session_assurance.trusted`: the
record is there for every request the middleware saw, also for a visitor's, so
`if request.session_assurance:` lets everybody in.

When slow work sits between SessionArmor and the authorization decision, call
`refresh_assurance(request)` just before deciding: it re-verifies the session
and re-issues the evidence, and can withdraw trust but never grant it. See the [AccessGate integration guide](https://github.com/Tunet-xyz/session_armor/blob/main/docs/access-gate-integration.md).

## Customizing audit logging

```python
from session_armor.adapters.django import AuditMiddleware

class MyAudit(AuditMiddleware):
    exempt_paths = ('/health/', '/static/', '/favicon.ico')

    def get_user_identity(self, request):
        return {
            'uid': str(request.user.sub),
            'platform': str(request.user.platform),
            'org': str(request.user.organization_uuid),
        }
```

Audit values must be strings, finite numbers, booleans, `None`, or lists and
mappings of those; convert UUIDs and other objects with `str()`, or the event
fails with `AuditEmissionError`.

`path` is reserved evidence that `before_log()` cannot change. When URL paths
carry secrets (invitation tokens, one-time codes), override
`get_audit_path(request)` to return a redacted path instead.

A request made through an [impersonated session](https://github.com/Tunet-xyz/session_armor/blob/main/docs/impersonation.md)
carries `actor`, the subject of the person using it, next to the user's
`uid`. It is reserved evidence on those events: a hook cannot set or change
it. On every other request `actor` is not written and stays a field name of
your own.

*New after 1.2.* `sid` names the session a request was made in, as the events
below do, so one search finds what was done in a session. It is there when
`SessionSecurityMiddleware` is. A `sid` that your own `get_user_identity()` or
`get_extra_fields()` returns is written in its place.

Events go to the `security.audit` logger: 5xx at `ERROR`, 401/403 at
`WARNING`, other 4xx at `INFO`, and everything else at `DEBUG`. Configure that
logger in `LOGGING` (or override `get_log_level()`); under Django's default
logging, successful requests produce no visible audit line.

`SessionSecurityMiddleware` records on the same logger, whatever the middleware
order, how each session begins and ends:

| Event | When |
| --- | --- |
| `session.established` (*new after 1.2*) | A user signed in, with the methods they used if the sign-in names them |
| `session.refused` (*new after 1.2*) | A sign-in got no session: the session limit, or the identity provider had ended it |
| `session.ended` (*new after 1.2*) | A sign-out, or another way in which somebody ended the session |
| `session.terminated` | SessionArmor refused the session and ended it |
| `session.connection_closed` (*new after 1.2*) | A WebSocket or an event stream was closed because its session is over |
| `session.connection_refused` (*new after 1.2*) | A WebSocket was not opened, although a user was signed in: their session cannot be used, or a page of another site asked |

With one of the engines that store no session keys there is also
`session.store_leaked` (*new after 1.2*), at `CRITICAL`: somebody has read the
session store and tried to use what they found. What happens in between has
events of its own, all new after 1.2: `session.authentication_recorded` for a
step-up, `session.binding_changed` when a change is only observed,
`session.impersonation_started`, `session.impersonation_ended` and
`session.impersonation_failed`, and `session.provider_signal` for a message of the
identity provider.

Each has the `uid` from `get_subject_identifier()`, the `sid`, and the keyed
`ip_hash` that request events carry, never a path, User-Agent, or raw address.
[The guide](https://github.com/Tunet-xyz/session_armor/blob/main/docs/sessions.md#audit-events)
has their other fields and what to know when you read them. FastAPI, Starlette
and Flask write the same events.

A `session.terminated` event names the `reason`. Timeouts (`idle_timeout`,
`absolute_timeout`) are logged at `INFO`. Every other reason is logged at
`WARNING` with the `AUDIT_DENIED` prefix:
`fingerprint_mismatch`, `claim_drift`, `state_integrity_failure`,
`session_evaluation_error`, `session_not_established` (only with
`SESSION_ARMOR_REQUIRE_ESTABLISH`), `session_revoked` (only with
`get_sessions_valid_after()`), `session_ended` (only with
`SESSION_ARMOR_REGISTRY`), and the four reasons for incomplete,
unsupported, malformed, or future-dated session state (`partial_security_state`,
`unsupported_security_state`, `invalid_security_state`, and
`future_security_state`). State is verified before its timestamps are read, so
altered state is a `state_integrity_failure`, never a timeout.

`AuditMiddleware`'s hooks do not apply to these events. If your
`AuditMiddleware` subclass changes `logger_name`, set the same name as
`audit_logger_name` on your `SessionSecurityMiddleware` subclass. If an event
cannot be built, a `CRITICAL` record on the audit logger takes its place, and
the session still begins or ends.

### Audit events for a SIEM: OCSF and ECS

*New after 1.2.* A formatter writes the same events in the schema your SIEM's
rules are written for: the Open Cybersecurity Schema Framework or the Elastic
Common Schema.

```python
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "siem": {"()": "session_armor.siem.OCSFFormatter", "service": "shop"},
    },
    "handlers": {"siem": {"class": "logging.StreamHandler", "formatter": "siem"}},
    "loggers": {
        "security.audit": {"handlers": ["siem"], "level": "INFO", "propagate": False},
    },
}
```

Use `session_armor.siem.ECSFormatter` for ECS. Sealed events still verify in
either form. The [guide](https://github.com/Tunet-xyz/session_armor/blob/main/docs/siem.md) says what each event and field
becomes and which rules to start with.

### Tamper-evident audit events

Set a signing key and every audit line, about requests and sessions alike, is
sealed:

```python
import os

SESSION_ARMOR_AUDIT_SIGNING_KEY = os.environ["AUDIT_SIGNING_KEY"]  # at least 32 bytes
```

```text
AUDIT {"chain":"983a…","event":"request.completed",…,"mac":"50b7…","seq":17,…}
```

`chain` identifies the process that wrote the event, `seq` is that process's
event number, and `mac` is an HMAC-SHA256 over every other field. Where the
logs are collected, with the same key and no Django needed:

```python
from session_armor import verify_audit_log

with open("audit.log", encoding="utf-8") as lines:
    report = verify_audit_log(lines, key)

report.ok        # False if any of the four below is non-empty
report.verified  # how many sealed events are intact: 0 means that nothing was checked
report.invalid   # line numbers of altered or forged events, and of events that cannot be read
report.unsigned  # audit lines with no seal
report.gaps      # (line, chain, expected seq, found seq): events missing before a line
report.replayed  # copied or reordered events
```

Someone who can write to the log but does not hold the key cannot change an
event, add one, or remove one from the middle of a chain without the report
showing it. An audit line whose event is cut short, is not JSON, names a
field twice, or shares its line with a different event is reported as altered:
a parser keeps one of two values, and not every parser the same one.

The log may be plain text or JSON records (*new after 1.2*): an event is also
found in the text of a record, however a JSON formatter, a container's log or
an export of a logging service names the field, and on a line of its own as
bare JSON. Checked with python-json-logger, ecs-logging, structlog and
google-cloud-logging's structured handler.

Five limits to plan for:

- The seal covers the event, not the rest of the line. The `AUDIT` or
  `AUDIT_DENIED` prefix, the level and the timestamp your log formatter writes
  can be changed without the report showing it. Alert on the event's own
  fields (`event`, `reason`, `status`), not on the prefix. A sealed event is
  judged whatever stands before it, so a changed prefix hides nothing.
- The verifier knows an audit line by its text, not by its logger: by
  `AUDIT {"`, or by a JSON object that names `chain`, `seq` and `mac`. A line
  of another logger that merely mentions `AUDIT {` is ignored, but one that
  ends with a whole JSON object after `AUDIT ` is reported as unsigned, and one
  with `AUDIT {"` and no readable event as altered: neither can be told from
  a forged or damaged event. A request path can put such text into
  `django.request`'s lines, so give the audit logger a file of its own.
- The end of a chain cannot be proven. Events removed after the last one
  present, and a whole chain removed, leave no trace; ship logs off the host
  promptly so that window stays short.
- Keep the key away from whoever can edit the logs. An attacker who controls
  the application process holds the key and can write valid events.
- A line the logger drops for its level uses no number, so a level filter does
  not read as a gap. A handler that fails after the logger accepted the line
  does: a gap means "missing", whatever the cause.

The same check runs from the command line, for a cron job or a log pipeline.
The key is read from the `SESSION_ARMOR_AUDIT_SIGNING_KEY` environment variable
(or `--key-env NAME`, or `--key-file PATH`), never from the command line:

```console
$ python -m session_armor.verify_audit /var/log/app/audit.log.1 /var/log/app/audit.log
1284 sealed event(s) verified, 37 other line(s) ignored, 2 finding(s).
/var/log/app/audit.log:212: altered or forged (the seal does not verify, or the event cannot be read)
/var/log/app/audit.log:340: 3 event(s) missing before this line (chain 983af676, expected 118, found 121)
```

It exits `0` when every audit line verifies, `1` when it finds an altered,
forged, unsigned, replayed, or missing event, and `2` when the logs could not
be checked (no key, an unreadable file, or no sealed event at all). Give rotated
files oldest first; `--from-start` requires every chain to begin at event 1, and
`--json` prints the findings for a pipeline.

With a signing key set, hooks cannot supply `chain`, `seq`, or `mac` (rename
any custom field with one of those names before turning sealing on); a custom
`format_entry()` receives
the sealed event and must write those fields unchanged for the line to verify.
HMAC-SHA256 is a symmetric construction, so the seal is not weakened by a
quantum computer in the way public-key signatures are.

## MCP server

SessionArmor includes a local stdio MCP server:

```bash
sessionarmor-mcp
```

`python -m session_armor.mcp` starts the same server. From a source checkout,
run `python mcp/server.py`. `review_settings` runs the system checks over
settings an agent is given, with placeholders in place of keys, and
`get_reference` returns every setting, termination reason, and system check
with its fix, plus complete recipes that the test suite runs. The other tools
return guidance for middleware ordering, security settings, audit
customization, gate design, and rollout planning; the calling agent writes any
configuration, for a person to review. It runs locally
under the caller's control, makes no network connections, and needs no
credentials or account. See [mcp/README.md](https://github.com/Tunet-xyz/session_armor/blob/main/mcp/README.md) for its
methods, tools, and limits.

## Scope and limitations

SessionArmor adds controls around an existing authentication and session setup; it does not replace HTTPS, secure cookie settings, CSRF protection, authorization, MFA, or incident response. Fingerprint binding is a replay signal rather than proof of device identity and can require tuning for mobile or privacy-network traffic. See the [security model](https://github.com/Tunet-xyz/session_armor/blob/main/docs/security-model.md) for deployment assumptions, limitations, and a release checklist.

Independent design review and targeted penetration testing remain appropriate
before high-impact deployment; the
[security assurance case](https://github.com/Tunet-xyz/session_armor/blob/main/docs/SECURITY_ASSURANCE.md) lists the evidence the
repository provides. The controls map to these references:

- [NIST SP 800-53 AC-12](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final) (Session Termination)
- [NIST SP 800-53 SC-23](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final) (Session Authenticity)
- [NIST SP 800-53 AU-3/AU-12](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final) (Audit Content/Generation)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

## Documentation

- [Documentation index](https://github.com/Tunet-xyz/session_armor/blob/main/docs/README.md): guides, security
  documents, and the release procedure.
- Guides: [security model](https://github.com/Tunet-xyz/session_armor/blob/main/docs/security-model.md),
  [FastAPI, Starlette and Flask](https://github.com/Tunet-xyz/session_armor/blob/main/docs/frameworks.md),
  [session records, limits and network binding](https://github.com/Tunet-xyz/session_armor/blob/main/docs/sessions.md),
  [timeouts and activity](https://github.com/Tunet-xyz/session_armor/blob/main/docs/timeouts.md),
  [connections that stay open](https://github.com/Tunet-xyz/session_armor/blob/main/docs/connections.md),
  [session keys](https://github.com/Tunet-xyz/session_armor/blob/main/docs/session-keys.md),
  [step-up authentication](https://github.com/Tunet-xyz/session_armor/blob/main/docs/step-up.md),
  [sign-outs an identity provider orders](https://github.com/Tunet-xyz/session_armor/blob/main/docs/identity-provider.md),
  [impersonation](https://github.com/Tunet-xyz/session_armor/blob/main/docs/impersonation.md),
  [audit events for a SIEM](https://github.com/Tunet-xyz/session_armor/blob/main/docs/siem.md),
  [testing](https://github.com/Tunet-xyz/session_armor/blob/main/docs/testing.md),
  [AccessGate integration](https://github.com/Tunet-xyz/session_armor/blob/main/docs/access-gate-integration.md), and the
  [MCP server](https://github.com/Tunet-xyz/session_armor/blob/main/mcp/README.md).
- Security: [security policy](https://github.com/Tunet-xyz/session_armor/blob/main/SECURITY.md),
  [threat model](https://github.com/Tunet-xyz/session_armor/blob/main/docs/THREAT_MODEL.md),
  [security assurance](https://github.com/Tunet-xyz/session_armor/blob/main/docs/SECURITY_ASSURANCE.md),
  [OWASP ASVS 5.0](https://github.com/Tunet-xyz/session_armor/blob/main/docs/asvs-session-management.md) and
  [NIST SP 800-63B-4](https://github.com/Tunet-xyz/session_armor/blob/main/docs/nist-800-63b.md) requirement by requirement,
  [audit scope](https://github.com/Tunet-xyz/session_armor/blob/main/docs/AUDIT_SCOPE.md), and
  [secure development](https://github.com/Tunet-xyz/session_armor/blob/main/docs/SECURE_DEVELOPMENT.md).
- [Changelog](https://github.com/Tunet-xyz/session_armor/blob/main/CHANGELOG.md), including which versions reached PyPI.

## Development

```bash
git clone https://github.com/Tunet-xyz/session_armor.git
cd session_armor
python -m pip install -e ".[dev]"
python -m ruff check src tests tools
python -m mypy src/session_armor --ignore-missing-imports
python -m bandit -r src/session_armor tools
python -m pytest --cov=session_armor --cov-branch --cov-report=term-missing
```

These are the checks the manual CI workflows run. The
[security assurance case](https://github.com/Tunet-xyz/session_armor/blob/main/docs/SECURITY_ASSURANCE.md) lists the full
evidence commands, including the dependency audit.

## Contributing and releases

See [CONTRIBUTING.md](https://github.com/Tunet-xyz/session_armor/blob/main/CONTRIBUTING.md) for the owner-reviewed contribution
process and [VERSIONING.md](https://github.com/Tunet-xyz/session_armor/blob/main/VERSIONING.md) for the shared SemVer and
release policy. Report vulnerabilities privately as described in
[SECURITY.md](https://github.com/Tunet-xyz/session_armor/blob/main/SECURITY.md). CI workflows run only when the owner
starts them, so include your local test results in pull requests. Everyone
taking part follows the [code of conduct](https://github.com/Tunet-xyz/session_armor/blob/main/CODE_OF_CONDUCT.md).

## License

MIT. Copyright (c) 2026 Tunet Ltd. See [LICENSE](https://github.com/Tunet-xyz/session_armor/blob/main/LICENSE).
