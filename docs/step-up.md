# Step-up authentication: requiring a method, not only a session

New after 1.2 (unreleased).

Some actions need more than a signed-in user: a payout needs the one-time code
entered a few minutes ago, an admin page needs a passkey. SessionArmor records
which authentication methods a session has proven and when, and lets a view or
an authorization policy require them.

SessionArmor does not verify any method. Your code checks the password, the
code or the passkey, and then tells SessionArmor. What SessionArmor adds:

- The record is bound to the session and the user with the state key. It cannot
  be altered, extended, or moved to another session or another user without
  that key; a record that does not verify ends the session.
- Every method carries the time it was last proven, so "a code in the last five
  minutes" is a requirement you can state.
- The record reaches views (`require_trusted_session`), any code that reads
  the evidence, and AccessGate policies, in the same evidence object as the
  rest of the session's assurance.

It is not an assurance level. SessionArmor does not rank methods or compute an
AAL or ACR value: you name the methods an action needs.

## Method names

The names are yours. A name is 1 to 64 characters: lower-case letters, digits
and `_ . : + -`, starting with a letter or digit. A session records at most 16.
The values of [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176) are a good
vocabulary: `pwd` (password), `otp` (one-time code), `hwk` (hardware key or
passkey), `swk` (software key), `sms`, `fpt` (fingerprint), `mfa`.

Record a method only where your code verified exactly that method. Recording
`otp` grants whatever requires `otp`.

## Django

### At sign-in

Tell SessionArmor how the user signed in. With
`SessionSecurityMiddleware.establish_on_login` connected to `user_logged_in`
(the [quick start](../README.md#quick-start) does this), override one hook in
your middleware subclass:

```python
# accounts/middleware.py
from session_armor.adapters.django import SessionSecurityMiddleware


class AccountSessionMiddleware(SessionSecurityMiddleware):
    def get_authentication_methods(self, request, user):
        # What the login verified. user.backend is the backend that accepted it;
        # it is missing on a user that login() was given without authenticate().
        if getattr(user, "backend", "").endswith("PasskeyBackend"):
            return ["hwk"]
        return ["pwd"]
```

List `accounts.middleware.AccountSessionMiddleware` in `MIDDLEWARE` in place of
the built-in class, and connect its `establish_on_login`. If you call
`establish()` yourself, you can pass the methods directly:

```python
middleware.establish(request, user, authentication_methods=["pwd", "otp"])
```

A session that was never established at sign-in (it was bound on its first
request instead) records no methods, because nothing told SessionArmor how the
user signed in. Set `SESSION_ARMOR_REQUIRE_ESTABLISH = True` so that every
session starts at a sign-in.

### Later in the session

When the user proves a method later, record it in the view that verified it:

```python
# accounts/views.py
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from session_armor.adapters.django import require_trusted_session, sessions

from .middleware import AccountSessionMiddleware


@require_trusted_session()
def verify(request):
    if request.method == "POST":
        if not code_is_valid(request.user, request.POST.get("code", "")):  # your check
            return render(request, "verify.html", {"error": True}, status=400)
        sessions.record_authentication(
            request, ["otp"], middleware=AccountSessionMiddleware
        )
        target = request.GET.get("next", "/")
        if not url_has_allowed_host_and_scheme(target, {request.get_host()}):
            target = "/"
        return redirect(target)
    return render(request, "verify.html")
```

`record_authentication()`:

- requires that the middleware verified this request's session, and verifies
  the session again before and after it writes; otherwise it raises
  `PermissionError` and the record is left as it was;
- gives each named method the current time, renewing one recorded earlier;
- cycles the session key, as Django does at sign-in, because the session has
  gained privileges;
- re-issues `request.session_assurance`, so a check later in the same request
  already sees the method;
- writes a `session.authentication_recorded` audit event.

It does not restart the session: `established_at`, the timeouts and the
session's record in a registry are unchanged.

Rate-limit the view that checks the code, and count failures per user.
SessionArmor does not see failed attempts.

### Requiring a method

```python
from session_armor.adapters.django import require_trusted_session


@require_trusted_session(
    authentication_methods={"otp"},   # every method named must have been proven
    max_authentication_age=300,       # each of them in the last five minutes
    step_up_url="/verify/",           # where a signed-in user goes to prove it
)
def approve_payout(request):
    ...
```

| Option | Requires |
| --- | --- |
| `authentication_methods={"otp"}` | The session has proven every named method |
| `max_authentication_age=300` | Each named method was proven at most 300 seconds ago. With no methods named: the most recent proof of any method |
| `step_up_url="/verify/"` | Nothing; it is where a GET or HEAD that fails only these two requirements is redirected, with `next` set to the request's path |

A request that does not qualify never reaches the view. Without `step_up_url`
a GET or HEAD goes to the login page, as for the other requirements. Any other
method gets `403`, because its body cannot be replayed. With
`on_fail=handler`, `decision.reason` is `authentication_method_required` or
`recent_authentication_required`; both are in
`session_armor.step_up.STEP_UP_BY_AUTHENTICATION`, the reasons a signed-in user
can clear without signing out.

A session that recorded no methods meets neither requirement.
`max_age` (a recent sign-in) and `max_authentication_age` (a recent proof) are
separate: a code entered a minute ago in a session that is a week old meets the
second and not the first.

### With django-allauth

New after 1.2. With [django-allauth](https://allauth.org/) there is nothing
to write: allauth keeps a record of each authentication step in the session,
and `session_armor.adapters.django.allauth` passes those steps on. Install
`SessionArmor[allauth]`.

```python
# settings.py: in place of SessionSecurityMiddleware
MIDDLEWARE = [
    # ...
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "session_armor.adapters.django.allauth.AllauthSessionSecurityMiddleware",
    # ...
    "allauth.account.middleware.AccountMiddleware",
]

# apps.py
from django.apps import AppConfig


class AccountsConfig(AppConfig):
    name = "accounts"

    def ready(self):
        from session_armor.adapters.django import allauth as session_armor_allauth

        session_armor_allauth.connect()
```

`connect()` establishes every login with the methods allauth saw (it connects
`establish_on_login`, so do not connect that yourself as well), and records a
re-authentication through allauth's views when it happens. With a middleware
subclass of your own, add the `AllauthAuthenticationMethods` mixin to it and
pass the class: `connect(AccountSessionMiddleware)`.

The methods of a sign-in are read only from a django-allauth release that ties
its authentication records to a user: 65.21 or later, which needs Python 3.11.
With an older one, whose records could be those of a login that was cancelled,
the bridge reads none and logs a warning. Sign-in works, and records no
method; a requirement is then met only once the user re-authenticates.

With a [session registry](sessions.md), `connect()` also ends the user's other
sessions when allauth announces a password that was changed, set or reset
(*new after 1.2*). The session that made the change is kept; after a reset
from a signed-out browser every session ends. Second factors are opt-in and
need `allauth.mfa`:

```python
session_armor_allauth.connect(
    end_other_sessions_on=[
        *session_armor_allauth.PASSWORD_CHANGES,
        "mfa_added",
        "mfa_removed",
        "mfa_reset",  # recovery codes regenerated
    ]
)
```

`end_other_sessions_on=()` ends none. A failure to end them is logged as an
error and never fails the change that allauth has already saved.

With a registry, `connect()` also records which sign-in at an identity
provider a social login came from (*new after 1.2*), so that the
[provider can end it](identity-provider.md). It needs a login whose ID token
allauth kept.

| allauth's step | Recorded as |
| --- | --- |
| `password` | `pwd` |
| `mfa` with a TOTP authenticator | `otp` |
| `mfa` with WebAuthn (a passkey or security key) | `webauthn` |
| `mfa` with a recovery code | `recovery_code` |
| `code` (a login or re-authentication code sent by e-mail or SMS) | `code` |
| `socialaccount` | `social` |
| `password_reset`, and anything not listed | Not recorded |

- A code sent to a mailbox or a phone is `code`, never `otp`. A rule that
  requires `otp` means a second factor, and a mailed code is the only factor
  of a login by code.
- A recovery code is its own method. Decide whether an action that requires
  `otp` should accept one: as shipped it does not.
- Set `allauth_method_names` on the middleware to record other names, or map
  a step to `None` to leave it out.
- SessionArmor takes allauth's word for each step and verifies nothing itself.

The steps of a login are recorded with the time the session is established,
not the time of each step. A step counts as part of the login when it is at
most `allauth_login_window` seconds old, by default allauth's
`ACCOUNT_LOGIN_TIMEOUT` (15 minutes), so a password typed 14 minutes before
the second factor reads as proven at sign-in. Lower either one where
`max_authentication_age` is short.

Checked against django-allauth 65.23: sign-in with a password and
re-authentication with a password run through allauth's own views in the
tests; the other steps are tested from the records allauth writes, not through
its two-factor or social views. Releases before 65.10 lack the signal the
re-authentication receiver needs: `connect()` logs a warning there, and logins
are still recorded.

## FastAPI, Starlette and Flask

The same three steps, with the engine's names:

```python
# FastAPI / Starlette
from fastapi import Depends, Request

from session_armor import SessionAssurance
from session_armor.adapters.starlette import (
    establish_session, record_authentication, require_trusted_session,
)

@app.post("/login")
async def login(request: Request):
    ...  # verify the password
    establish_session(request, identity, authentication_methods=["pwd"])

@app.post("/verify-code")
async def verify_code(request: Request, code: str):
    ...  # verify the code
    record_authentication(request, identity_of(request), ["otp"])

@app.post("/payouts/{payout_id}/approve")
async def approve(
    assurance: SessionAssurance = Depends(
        require_trusted_session(authentication_methods=["otp"], max_authentication_age=300)
    ),
): ...
```

```python
# Flask
armor.establish(identity, authentication_methods=["pwd"])
armor.record_authentication(identity, ["otp"])

@app.post("/payouts/<payout_id>/approve")
@armor.require_trusted_session(authentication_methods=["otp"], max_authentication_age=300)
def approve(payout_id): ...
```

A refused request gets `403` whose detail (FastAPI) or description (Flask) is
the reason. In these adapters a recorded method is in the evidence from the
next request; `record_authentication` raises `PermissionError` unless this
request's session was verified for the same user. Without an adapter, call
`SessionGuard.record_authentication(session, identity, client, methods)`, which
verifies the session as `evaluate()` does before it records and raises
`PermissionError` otherwise, and `StepUpRequirement(...).check(assurance).passed`.

With cookie-held sessions (Starlette's `SessionMiddleware`, Flask's default),
recording a method writes a new cookie, but the browser's previous cookie, from
before the method was recorded, stays valid until it expires. That older cookie
holds fewer methods, never more, so it cannot be used to skip a step-up.

## Reading the record

```python
assurance = request.session_assurance
assurance.authentication          # (("otp", 1767225600.0), ("pwd", 1767222000.0))
assurance.authentication_methods  # ("otp", "pwd")
assurance.authenticated_at        # when a method was last proven, or None
assurance.authenticated_with("otp")  # that method's time, or None
```

`to_authorization_context()` carries it as `"authentication": {method: time}`.
The schema stays `session-armor.assurance/v1`: the key is an addition, and a
consumer that predates it ignores it.

## With AccessGate

AccessGate (the release after 1.2) can require methods in a policy, and turns
the denial into something the user can act on:

```python
from access_gate import SessionAssurancePolicy, session_challenge

SessionAssurancePolicy(
    actions={"payout.approve"},
    required_authentication_methods={"otp"},
    max_authentication_age=300,
    name="payout_step_up",
)

decision = engine.authorize(subject, "payout.approve", context=context)
challenge = session_challenge(decision)
# SessionChallenge(action="step_up", reason="authentication_method_required",
#                  methods=("otp",), max_age=300)
```

See [AccessGate integration](access-gate-integration.md#requiring-an-authentication-method).

## Testing

```python
from session_armor import StepUpRequirement
from session_armor.testing import trusted_assurance

# Seconds ago for each method; the session is an hour old.
with_code = trusted_assurance(age=3_600, authentication={"pwd": 3_600, "otp": 20})

payout = StepUpRequirement(authentication_methods=frozenset({"otp"}), max_authentication_age=300)
assert payout.check(with_code).passed
```

`session_armor.testing.established_session(guard, authentication_methods=["pwd"])`
builds session state with a record, and
`session_armor.adapters.django.testing.force_login(client, user, authentication_methods=["pwd", "otp"])`
signs in on Django's test client with one.

## State and audit

A session that recorded a method holds two more keys, `_sa_auth` (the methods
and times) and `_sa_auth_mac` (HMAC-SHA256 over the session's nonce, the user
and every method and time, with a key derived from the state key for this
purpose alone). A session with no record holds neither, so sessions written by
an earlier release stay valid, and an earlier release reading a session with a
record ignores the two keys (deploy the new release everywhere before you
require a method).

| Condition | Result |
| --- | --- |
| The record or its MAC was changed, or the record belongs to another session or user | `state_integrity_failure`: the session ends |
| One key without the other | `partial_security_state` |
| A malformed record | `invalid_security_state` |
| A method dated before the session began, or in the future beyond the clock skew | `invalid_security_state`, `future_security_state` |
| The record verifies with a retired key (`SESSION_ARMOR_STATE_KEY_FALLBACKS`, `state_key_fallbacks`) | Accepted and re-signed with the current key |

The record is verified with the rest of the state, before any timeout is acted
on. Signing in again (`establish()`) starts a new record. In Django,
`rebaseline_claims()` keeps the record unless it changed the user's subject
identifier; the record names its subject, so it is then dropped and the user
proves the methods again.

`session.authentication_recorded` is written to the audit logger at INFO with
`uid`, `sid` (the first 16 characters of the session identifier) and `methods`.
It is sealed like the other events when an audit signing key is set.

## Impersonated sessions

A session that support staff use in a user's place
([Impersonation](impersonation.md)) records no methods, and by default meets
none of `max_age`, `authentication_methods` and `max_authentication_age`: the
user did not sign in or prove anything in it. The reason is
`impersonation_not_allowed`, and Django answers `403` instead of sending the
impersonator to a login page. `allow_impersonation=False` closes a view to
impersonators whatever else it asks; `allow_impersonation=True` judges their
session like any other.

## What this does not do

- It does not verify a password, a code, a passkey or a device. A bug in your
  verification, or a call to `record_authentication()` on a path that did not
  verify, defeats the requirement.
- It does not stop someone who holds a live, bound session from using what
  that session already proved. Keep `max_authentication_age` short for actions
  that matter, and require the method again for each of them where that is
  warranted.
- It does not rate-limit or lock out. Do that where the code is checked.
- It does not tell an identity provider to re-authenticate the user. With
  single sign-on, your step-up page starts that flow (for example an OpenID
  Connect request with `max_age` or `acr_values`) and records the method when
  the provider's response proves it.
