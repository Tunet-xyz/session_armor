# Testing code that uses SessionArmor

*New after 1.2.*

Since 1.2, the Django adapter and AccessGate accept only a real
`SessionAssurance` as a trusted session. An object that merely has a
`status` attribute is refused, in tests as in production. `session_armor.testing`
builds real evidence in one line, so tests run the same checks production does.

`session_armor.testing` is for tests. Application code must not import it:
`trusted_assurance()` states that a session was verified without verifying one.

## Evidence for a unit test

```python
from session_armor import StepUpRequirement
from session_armor.testing import trusted_assurance, unverified_assurance

fresh = trusted_assurance("user-42", age=30)       # signed in 30 seconds ago
stale = trusted_assurance("user-42", age=3_600)    # signed in an hour ago
anonymous = unverified_assurance()

sudo = StepUpRequirement(max_age=600)
assert sudo.check(fresh).passed
assert sudo.check(stale).reason == "recent_login_required"
assert sudo.check(anonymous).reason == "trusted_session_required"
```

Write `.passed`. `assert sudo.check(stale)` passes too, because any object is
true to Python. A `GateDecision`, a `SessionAssurance` or an `AuditLogReport`
that is used as a boolean causes a `FutureWarning` (*new after 1.2*). With
`filterwarnings = ["error::FutureWarning"]` in the settings of pytest, a test
fails for it.

`trusted_assurance(subject, *, age=0, idle=0, binding_factors=("ip", "user_agent"), claims_bound=True, now=None)`
returns the evidence the middleware would publish. `impersonator="staff-7"`
makes it the evidence of an [impersonated session](impersonation.md), to test
that a view or policy stays closed to support staff. `age` is the time since
sign-in, which is what `require_trusted_session(max_age=...)` and AccessGate's
`SessionAssurancePolicy(max_session_age=...)` measure.

For a view or policy that requires an authentication method, give each method
the number of seconds since it was proven:

```python
with_code = trusted_assurance("user-42", age=3_600, authentication={"pwd": 3_600, "otp": 20})
payout = StepUpRequirement(authentication_methods=frozenset({"otp"}), max_authentication_age=300)
assert payout.check(with_code).passed
assert payout.check(stale).reason == "authentication_method_required"
```

## A Django view without the middleware

```python
from session_armor.testing import attach_assurance, trusted_assurance


def test_export_requires_a_recent_login(rf, user):
    request = rf.get("/billing/export/")
    request.user = user
    attach_assurance(request, trusted_assurance(str(user.pk), age=3_600))
    assert export_billing(request).status_code == 302   # sent to log in again

    request = rf.get("/billing/export/")
    request.user = user
    attach_assurance(request)                           # fresh evidence for request.user
    assert export_billing(request).status_code == 200
```

`attach_assurance(request)` sets `request.session_assurance`, as
`SessionSecurityMiddleware` does.

## Django's test client

To test through the middleware, send requests with Django's test client. Sign
in through your login view, or use SessionArmor's `force_login`:

```python
from django.test import Client
from session_armor.adapters.django.testing import force_login

client = Client()
force_login(client, user)
assert client.get("/billing/").status_code == 200
```

Django's own `client.force_login()` and `client.login()` sign in with a request
that has no client address, so the session cannot be bound to the client. With
`SESSION_ARMOR_REQUIRE_ESTABLISH = True` the next request is then refused with
`session_not_established`, and a warning is logged at sign-in. SessionArmor's
`force_login` signs in from `127.0.0.1` with no User-Agent, which is what the
test client sends. If your client sends a User-Agent, pass the same one:
`force_login(client, user, user_agent="...")`. Pass `middleware=YourSubclass`
if `MIDDLEWARE` lists a subclass.

## Audit events in Django's `TestCase`

The events of sessions that were ended [through the
registry](sessions.md#transactions), such as `sessions.end_all_sessions(user)`
or the session limit, are written when the transaction has committed. Django's
`TestCase` and pytest-django's `db` fixture run each test in a transaction that
never commits, so ask for the callbacks:

```python
from django.contrib.auth import get_user_model
from django.test import TestCase

from session_armor.adapters.django.testing import force_login


class SignOutEverywhere(TestCase):
    def test_is_audited(self):
        force_login(self.client, get_user_model().objects.create_user("ada"))
        with self.assertLogs("security.audit", "INFO") as log:
            with self.captureOnCommitCallbacks(execute=True):
                self.client.post("/sessions/end-all/")
        self.assertIn('"reason":"ended_on_request"', "".join(log.output))
```

With pytest-django, use its `django_capture_on_commit_callbacks` fixture the
same way. Signing in and signing out write their events at once.

## An AccessGate policy

```python
from access_gate import AuthorizationRequest, Subject
from session_armor import ASSURANCE_CONTEXT_KEY
from session_armor.testing import trusted_assurance

request = AuthorizationRequest(
    subject=Subject("user-42", authenticated=True),
    action="payout.approve",
    context={ASSURANCE_CONTEXT_KEY: trusted_assurance("user-42", age=30).to_authorization_context()},
)
```

## FastAPI and Flask

Sign in through your login route with the test client, then make requests:
the real middleware runs. Two details matter.

- Starlette's `TestClient` reports the client address as `testclient`, which is
  not an address, and SessionArmor refuses to bind a session to it. Give the
  client one: `TestClient(app, client=("127.0.0.1", 50000))`. That argument
  exists from Starlette 0.44; with an older one, wrap the app in a function
  that sets `scope["client"]` before it calls the app.
- To start from a signed-in session without calling the login route, build the
  session data with the guard and put it in the session store:

```python
from session_armor.testing import established_session, make_test_guard

guard = make_test_guard(require_establish=True)   # signed with a public test key
session_data = established_session(guard, "user-42", claims=("user@example.com",))
session_data["user_id"] = "user-42"
```

  Requests must then come from the same address and User-Agent
  (`127.0.0.1` and `test-client` by default).

`make_test_guard()` signs with `TEST_STATE_KEY`, a fixed key published in this
package. Never configure a deployment with it.

## Moving time in a test with AccessGate

`SessionAssurancePolicy` keeps the clock it was created with (`time.time` by
default). A test that patches `time.time` to make a session older therefore
moves SessionArmor's clock but not the policy's, and the policy denies with
`future_verification`. Give the policy a clock that is looked up on each call:

```python
import time

from access_gate import SessionAssurancePolicy

policy = SessionAssurancePolicy(max_session_age=300, clock=lambda: time.time())
```

`tests/test_access_gate_frameworks.py` in this repository does this to test a
step-up under FastAPI and Flask.
