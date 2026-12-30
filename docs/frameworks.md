# FastAPI, Starlette, Flask and other frameworks

*New after 1.2:* everything on this page. Version 1.2 has the Django adapter only.

SessionArmor's session checks are not tied to Django. `SessionGuard` is the
engine: it binds a session to the client and the user's critical claims, and on
every later request verifies that binding, the idle and absolute timeouts, and
server-side revocation. It reads nothing from a framework. The adapters below
connect it to FastAPI, Starlette and Flask; the last section shows how to use
it with anything else.

The Django adapter is described in the [README](../README.md). It keeps its own
middleware and settings, and uses the same state layout, keys and termination
reasons as the engine.

## The engine

```python
import os

from session_armor import SessionArmorConfig, SessionGuard

guard = SessionGuard(
    SessionArmorConfig(
        state_key=os.environ["SESSION_ARMOR_STATE_KEY"],  # at least 32 random bytes
        require_establish=True,
    )
)
```

`SessionArmorConfig` is validated when it is created, so a mistake stops the
application at start-up, not on the first request.

| Option | Default | Meaning |
| --- | --- | --- |
| `state_key` | required | Signs the session state. At least 16 bytes; use 32 or more random bytes. |
| `state_key_fallbacks` | `()` | Retired keys, accepted to verify existing state and never used to sign. State verified with one is re-signed with `state_key`. |
| `absolute_timeout` | `28800` | Seconds a session may live after it was established. |
| `idle_timeout` | `1800` | Seconds a session may go without activity. Requests count, unless [a page sends them by itself](timeouts.md). |
| `clock_skew` | `60` | Seconds a stored time may lead this server's clock. |
| `last_active_resolution` | `0` | Write the last-activity time at most this often, to save session writes. |
| `require_establish` | `False` | Refuse a session that `establish()` did not bind. Without it, the first request that presents a session binds it. Set it to `True` once the login view calls `establish()`. |
| `bind_ip`, `bind_user_agent` | `True` | Bind the session to the client address and User-Agent. |
| `require_binding` | `True` | Refuse to run with no binding factor at all. |
| `detect_claim_drift` | `True` | Terminate the session when the identity's claims change. |
| `trusted_proxy_depth`, `trusted_proxy_cidrs` | `0`, `()` | How many reverse proxies are in front of the app, and their networks. With `0`, `X-Forwarded-For` is ignored. |
| `client_ip_header` | `None` | A header in which your CDN writes the one client address, instead of a depth. Read only from `trusted_proxy_cidrs`. See [behind a CDN](sessions.md#behind-a-cdn). |
| `proxy_secret_header`, `proxy_secrets` | `None`, `()` | A header in which your CDN or proxy sends a secret, and the accepted values. A request from `trusted_proxy_cidrs` without one has no client address. See [a secret from your CDN](sessions.md#a-secret-from-your-cdn). |
| `bind_ipv4_prefix`, `bind_ipv6_prefix` | `32`, `128` | Bind to the client's network of this prefix length instead of its exact address. See [network binding](sessions.md#network-binding). |
| `user_agent_binding` | `"exact"` | `"stable"` binds to the User-Agent without its version numbers, so a browser update does not end the session. See [User-Agent binding](sessions.md#user-agent-binding). |
| `binding_enforcement` | `"enforce"` | `"observe"` audits a binding change, keeps the session and calls the adapter's `on_binding_change` hook; evidence then names no binding factors, and the guard logs a warning when it is created. See [observing before you enforce](sessions.md#observing-before-you-enforce). |
| `max_sessions`, `session_limit_action`, `registry_touch_interval` | `None`, `"evict_oldest"`, `60` | The session limit, for a guard that has a registry. See [session records](sessions.md). |
| `audit_pepper` | `state_key` | Keys the pseudonym of the client address in audit events. |
| `audit_signing_key` | `None` | Seals each audit event (see "Tamper-evident audit events" in the README). At least 32 bytes. |
| `audit_logger_name` | `"security.audit"` | The logger that receives the [audit events](sessions.md#audit-events). |

`SessionGuard(config, sessions_valid_after=lookup)` adds revocation:
`lookup(identity)` returns a timestamp, and every session established before it
is terminated with `session_revoked`. Store that timestamp when a password
changes or a device is reported lost.

`SessionGuard(config, registry=store)` keeps a record of each session, so a
user can list their sessions and end one, and the cookie of an ended session
is refused. It needs `require_establish=True`. See
[session records](sessions.md).

Three more objects carry the inputs:

- `SessionIdentity(subject, claims)`: who is signed in, and the identity values
  that must not change during the session (an email address, a tenant).
- `ClientContext(remote_addr, forwarded_for, user_agent, factors)`: where the
  request came from. The adapters build it for you.
- `SessionVerdict`: the result. `verdict.assurance` is the evidence;
  `verdict.violation` is `None` or the termination reason.

## FastAPI and Starlette

```bash
pip install "SessionArmor[fastapi]"     # or "SessionArmor[starlette]"
```

```python
from fastapi import Depends, FastAPI, Request
from starlette.middleware.sessions import SessionMiddleware

from session_armor import SessionAssurance, SessionIdentity
from session_armor.adapters.starlette import (
    SessionArmorMiddleware,
    establish_session,
    require_trusted_session,
)


def identity(connection) -> SessionIdentity | None:
    user_id = connection.session.get("user_id")
    if user_id is None:
        return None  # anonymous: passed through with unverified evidence
    return SessionIdentity(str(user_id), (connection.session.get("email", ""),))


app = FastAPI()
# add_middleware wraps outwards. SessionArmor is added first, so the session
# middleware ends up outside it and the session exists when SessionArmor runs.
app.add_middleware(SessionArmorMiddleware, guard=guard, identity_resolver=identity)
app.add_middleware(SessionMiddleware, secret_key=COOKIE_KEY, https_only=True)


@app.post("/login")
async def login(request: Request):
    ...  # verify the credentials
    request.session["user_id"] = user.id
    request.session["email"] = user.email
    establish_session(request, SessionIdentity(str(user.id), (user.email,)))
    return {"ok": True}


@app.get("/me")
async def me(request: Request):
    return {"session": request.state.session_assurance.status.value}


@app.post("/api-keys")
async def create_api_key(
    assurance: SessionAssurance = Depends(require_trusted_session(max_age=600)),
):
    ...
```

What the middleware does on each HTTP request:

1. Publishes `request.state.session_assurance`. It is `unverified` until the
   session has been verified, so test its `trusted`: the record is there either
   way.
2. Skips paths under `exempt_paths` and anonymous requests.
3. Verifies the session. A violation clears the session, writes one audit
   event, and answers without calling the application: a `303` redirect to
   `login_url` when you set one, otherwise `401` with
   `{"detail": "Session terminated."}`. The response never names the reason;
   the audit event does. `on_violation(connection, reason)` may return a
   different response.
4. Adds `Cache-Control: private, no-store` to the response of a verified
   request unless the application set its own (`no_store=False` turns it off).
5. With `clear_site_data=("cache", "storage")`, adds a
   `Clear-Site-Data` header to a violation response and to the response of a
   request that signed the user out
   ([what it clears](sessions.md#clearing-the-browser-when-a-session-ends)).
6. Ends the session if the application dropped it, by clearing
   it or by storing another user in its place, and did not call
   `sign_out_session()`: its registry record is removed, and the
   [audit log](sessions.md#audit-events) says that the user signed out.

`require_trusted_session(max_age=..., binding_factors=..., claims_bound=...)`
is a dependency for sensitive routes. A request with no trusted session gets
`401`; one that does not meet the extra requirements gets `403`. The `detail`
is the requirement that failed (`recent_login_required`, for example), so a
client can ask the user to sign in again.

To require a method, such as a one-time code, pass
`authentication_methods=[...]` to `establish_session()` at login, call
`record_authentication(request, identity, ["otp"])` after your code verified a
method later, and use
`require_trusted_session(authentication_methods=["otp"], max_authentication_age=300)`.
Flask has the same three under `armor`. See
[Step-up authentication](step-up.md).

Other options:

- `client_factors(connection)` returns extra binding factors such as a device
  identifier.
- `evaluate_in_thread=True` runs the check in the thread pool, which you want
  when `sessions_valid_after` queries a database.
- `passive_paths=("/unread",)` names requests that a page sends by itself. They
  are verified and do not keep a session alive. See
  [Timeouts and activity](timeouts.md#requests-that-a-page-sends-by-itself).
- `status_path="/session"`: there the middleware tells a page how long its
  session lasts, so that it can
  [warn the user](timeouts.md#warn-before-the-session-ends) in time.
- `recheck_interval=20` closes WebSockets and event streams when their session is
  over. See [Connections that stay open](connections.md).
- `websocket_origins=["https://app.example.com"]` names the sites, other than this
  one, whose pages may open a WebSocket.

**WebSockets.** A handshake has no response that could carry a session cookie,
so it is accepted only for a session an HTTP request or `establish_session()`
already bound. Visitors get through, as with requests: refuse them in the route,
for which `Depends(require_trusted_session())` works as well. A page of another
site [gets no WebSocket](connections.md#whose-pages-may-open-a-websocket), visitor
or not. Whoever is refused gets a 403, and the session is left as it is. It is
checked at the handshake, and without `recheck_interval` the connection goes on
when the session has ended. A handshake is no [activity](timeouts.md) of the user,
because a page repeats it by itself.

**Behind a proxy.** Either let the server rewrite the client address (uvicorn's
`--proxy-headers` with `--forwarded-allow-ips`) and leave
`trusted_proxy_depth=0`, or leave the server alone and set
`trusted_proxy_depth` and `trusted_proxy_cidrs`. Do not do both: the chain
would be trusted twice. Behind a CDN that writes the client address in a
header of its own, set `client_ip_header` and `trusted_proxy_cidrs` and leave
the server alone ([behind a CDN](sessions.md#behind-a-cdn)).

## Flask

```bash
pip install "SessionArmor[flask]"
```

```python
from flask import Flask, g, session

from session_armor import SessionIdentity
from session_armor.adapters.flask import FlaskSessionArmor

app = Flask(__name__)


def identity() -> SessionIdentity | None:
    user_id = session.get("user_id")
    if user_id is None:
        return None
    return SessionIdentity(str(user_id), (session.get("email", ""),))


armor = FlaskSessionArmor(guard, identity_resolver=identity, login_url="/login")
armor.init_app(app)


@app.post("/login")
def login():
    ...  # verify the credentials
    session["user_id"] = user.id
    session["email"] = user.email
    armor.establish(SessionIdentity(str(user.id), (user.email,)))
    return {"ok": True}


@app.post("/api-keys")
@armor.require_trusted_session(max_age=600)
def create_api_key():
    subject = g.session_assurance.subject_identifier
    ...
```

`init_app` places the check ahead of every other `before_request` function,
including ones registered earlier, so no hook or view sees a session that has
not been verified. The evidence is `flask.g.session_assurance`. Violations,
dropped sessions, `exempt_paths`, `on_violation(reason)`, `client_factors()`,
`no_store`, `clear_site_data`, `passive_paths`, `status_path` and
`websocket_origins` work as in the Starlette adapter. `recheck_interval` ends
event streams with their session, and `armor.recheck()` tells the loop of a
WebSocket or a handler of Flask-SocketIO whether it goes on: see
[Connections that stay open](connections.md#flask).

Behind Werkzeug's `ProxyFix`, leave `trusted_proxy_depth=0`. With
`client_ip_header`, do not use `ProxyFix` for the client address
([behind a CDN](sessions.md#behind-a-cdn)).

Flask runs `before_request` functions for static files too. If the application
serves its own static files, add `exempt_paths=("/static",)` so they stay
cacheable and do not write the session.

## Cookie sessions cannot be recalled

Starlette's `SessionMiddleware` and Flask's default session keep the session in
a signed cookie in the browser. When SessionArmor terminates such a session it
clears the cookie, which makes that browser forget it. It cannot reach a copy
someone else holds. Four things limit what a copy is worth:

- The binding: a copy presented from another address or User-Agent is refused.
- The timeouts: the copy's own timestamps are signed, so it expires on time.
- Revocation: pass `sessions_valid_after` to `SessionGuard`, and every session
  established before the stored time is refused, wherever its cookie is.
- A session registry: pass `registry` to `SessionGuard`, and a session is
  refused once its record is removed, wherever its cookie is. This ends one
  session, where revocation ends all of a user's. See
  [session records](sessions.md).

For sessions that can be deleted on the server, use a server-side session
store. SessionArmor works with any store that gives it a mutable mapping. Keep
the registry even then: a request that is still running when the user signs out
[can bring the session back](sessions.md#requests-that-outlast-their-session).

With a server-side store, also issue a new session identifier at login, as the
store's documentation describes. The engine sees only the session's contents:
it gives every binding a new random nonce, but it cannot change the identifier
in the cookie. (The Django adapter does this itself with `cycle_key()`.)

## Any other framework

Two calls are the whole integration:

```python
from session_armor import ClientContext, SessionIdentity

client = ClientContext(remote_addr=peer_address, user_agent=user_agent_header)
identity = SessionIdentity(user_id, (email,))

# At login, after the credentials are verified:
guard.establish(session, identity, client)

# On every request of a signed-in user, before the handler runs:
verdict = guard.evaluate(session, identity, client)
if not verdict.ok:
    ...  # the session mapping is already cleared: answer 401 or redirect
request_evidence = verdict.assurance
```

`session` is any mutable mapping your session store saves with the response.
`evaluate()` fails closed: an error inside the check is the violation
`session_evaluation_error`, not an accepted request. Only a
`SessionConfigurationError` propagates. `if verdict:`, without the `.ok`,
raises `TypeError`.

For a request that a page sends by itself pass `passive=True` to `evaluate()`:
it is verified and [does not keep the session alive](timeouts.md). To tell a page
how long its session lasts, `guard.time_left(verdict.assurance)` returns the
seconds that are left.

A connection that stays open is verified once by this. `guard.recheck()` looks
at its session again ([how](connections.md#in-another-framework)).

## Sign-outs an identity provider orders

`signal_endpoint(receiver)` (Starlette and FastAPI) and `signal_view(receiver)`
(Flask) serve the messages in which an identity provider says that a session
is over: OpenID Connect back-channel logout, CAEP and RISC events, and Global
Token Revocation. `establish_session()`, `FlaskSessionArmor.establish()` and
`guard.establish()` take `provider=`, which says where the session came from.
See [Sign-outs an identity provider orders](identity-provider.md).

## Impersonation

`impersonate_session()` and `end_impersonation()` (Starlette and FastAPI),
`FlaskSessionArmor.impersonate()` and `.end_impersonation()`, and
`SessionGuard.impersonate()` let support staff use a session in a user's
place, marked and limited in time. `require_trusted_session` takes
`allow_impersonation` in both adapters. See [Impersonation](impersonation.md).

## With AccessGate

AccessGate's FastAPI and Flask adapters read the evidence from the same place
these adapters publish it (`request.state.session_assurance` and
`flask.g.session_assurance`) and pass it to policies as the
`session_assurance` context. A `SessionAssurancePolicy` then denies any request
whose session SessionArmor did not verify. See
[AccessGate integration](access-gate-integration.md).
