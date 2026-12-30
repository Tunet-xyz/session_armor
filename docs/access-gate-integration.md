# AccessGate integration

SessionArmor establishes session trust; AccessGate decides permissions. Neither
product silently assumes the other's job.

Install the optional adapters and import each framework integration explicitly:

```bash
pip install "SessionArmor[django]" "AccessGate[django]"
```

```python
from session_armor.adapters.django import SessionSecurityMiddleware
from access_gate.adapters.django import DjangoAuthorizer
```

1. Django session and authentication middleware establish `request.session` and
   `request.user`.
2. `SessionSecurityMiddleware` validates continuity, time bounds, claim binding,
   and state integrity, then attaches immutable `request.session_assurance`.
3. AccessGate's `default_context_resolver()` serializes that evidence under the
   `session_assurance` context key.
4. `SessionAssurancePolicy` denies missing, malformed, stale, future-dated,
   unbound, or subject-mismatched evidence. On success it abstains.
5. Application AccessGate policies must still produce an allow.

`SessionAssurancePolicy` also requires AccessGate's `Subject.identifier` to equal
the evidence's `subject_identifier`, or it denies with `subject_mismatch`.
SessionArmor's `get_subject_identifier()` uses the first of `user.sub`, `pk`,
and `id` that is neither `None` nor empty; AccessGate's
`default_subject_resolver()` uses `pk`, then `id`. For a user model
with a `sub` claim, give `DjangoAuthorizer` a subject resolver that uses the
same value, or override `get_subject_identifier()` to return the primary key:

```python
from access_gate import Subject


def resolve_subject(request):
    user = request.user
    if user.is_authenticated is not True:
        return Subject("", authenticated=False)
    return Subject(str(user.sub), roles=frozenset(user.groups.values_list("name", flat=True)))


authorizer = DjangoAuthorizer(engine, subject_resolver=resolve_subject)
```

```python
from access_gate import (
    AuthorizationEngine,
    RolePolicy,
    SessionAssurancePolicy,
    TenantBoundaryPolicy,
)

engine = AuthorizationEngine([
    SessionAssurancePolicy(actions={"case.read"}),
    TenantBoundaryPolicy(actions={"case.read"}),
    RolePolicy({"case_reader"}, actions={"case.read"}),
])
```

The default maximum verification age is 30 seconds and the middleware emits
evidence on every evaluated request. Do not reconstruct assurance from `_sa_*`
session keys, accept an evidence mapping from the client, or copy it between
requests. Tests should include missing evidence, wrong subject, stale evidence,
disabled claim binding, no continuity factors, malformed serializers, and a
valid session that still lacks application permission.

By default `SessionAssurancePolicy` also requires continuity binding and claim
binding (`require_binding=True`, `require_claim_binding=True`). Evidence from a
deployment with no continuity factors, or with
`SESSION_ARMOR_DETECT_CLAIM_DRIFT = False` (evidence `claims_bound` is then
false), is denied with `binding_required` or `claim_binding_required` on every
request. Relax those arguments only as a reviewed, deliberate choice.

## Sensitive actions

Two optional `SessionAssurancePolicy` arguments use evidence the middleware
already publishes, for actions that need more than a live session. They need
AccessGate 1.2 or later:

```python
engine = AuthorizationEngine([
    SessionAssurancePolicy(actions={"case.read"}),
    # A recent sign-in, on a session bound to the client address.
    SessionAssurancePolicy(
        actions={"case.export"},
        max_session_age=900,
        required_binding_factors={"ip"},
        name="session_assurance.export",
    ),
    RolePolicy({"case_reader"}, actions={"case.read", "case.export"}),
])
```

`max_session_age` (seconds) denies with `session_too_old` when the session was
established longer ago, however recently it was verified. `established_at` is
set when the session is bound, so call `establish()` at login (see
`SESSION_ARMOR_REQUIRE_ESTABLISH`); a sign-in on a session that keeps its state
does not make it younger. `required_binding_factors` denies with
`binding_factor_required` unless the evidence names every listed factor: the
built-in `ip` and `user_agent`, or any name your `get_fingerprint_factors()`
returns, such as `mtls`.

A session that support staff use in a user's place
([Impersonation](impersonation.md)) names them in the evidence. With AccessGate
1.3 or later it does not meet `max_session_age` or a method requirement,
`SessionAssurancePolicy(actions={...}, allow_impersonation=False)` closes an
action to it outright, `access_gate.impersonator(request)` returns who is
acting, and `LoggingAuditSink` adds them to each decision line. An earlier
AccessGate ignores the key and treats the session as the user's own: upgrade
AccessGate before you start impersonating.

Evidence timestamps are ordered, `established_at <= last_activity_at <=
verified_at`, and name at most 32 factors: `SessionAssurance` refuses to issue
trusted evidence outside the limits `SessionAssurancePolicy` checks.
Evidence timestamps never exceed `verified_at`. State written by an instance
whose clock runs ahead (within `SESSION_ARMOR_CLOCK_SKEW`) is reported at the
verifying instance's time, so `SessionAssurancePolicy(clock_skew=...)` does not
have to match `SESSION_ARMOR_CLOCK_SKEW`.

## Requiring an authentication method

New after 1.2 in both packages (unreleased). When the application records the
methods a session has proven (see [Step-up authentication](step-up.md)), the
evidence lists them with their times, and a policy can require them:

```python
from access_gate import SessionAssurancePolicy, session_challenge

engine = AuthorizationEngine([
    SessionAssurancePolicy(),
    # A one-time code entered in the last five minutes.
    SessionAssurancePolicy(
        actions={"payout.approve"},
        required_authentication_methods={"otp"},
        max_authentication_age=300,
        name="session_assurance.payout",
    ),
    RolePolicy({"treasurer"}, actions={"payout.approve"}),
])
```

| `assurance_failure` | Meaning |
| --- | --- |
| `authentication_method_required` | The evidence does not list a required method |
| `recent_authentication_required` | A required method, or with none named the latest one, is older than `max_authentication_age` |
| `invalid_authentication_evidence` | The list is malformed, or a time lies outside the session |

For the first two the denial carries a challenge, which tells the application
what to ask the user for:

```python
from urllib.parse import quote

from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect

from access_gate.adapters.django import DjangoAuthorizer

authorizer = DjangoAuthorizer(engine)


def approve_payout(request):
    decision = authorizer.check(request, "payout.approve")
    if not decision.allowed:
        challenge = session_challenge(decision)
        if challenge is not None and challenge.action == "step_up":
            return redirect(f"/verify/?next={quote(request.get_full_path())}")
        if challenge is not None:  # "sign_in"
            return redirect_to_login(request.get_full_path())
        raise PermissionDenied
    ...
```

`challenge.methods` names what to prove (here `("otp",)`) and
`challenge.max_age` how recent the proof must be. After your view verified the
code and called `record_authentication()`, the Django middleware re-issues the
evidence, so the policy passes in the same request and in later ones until the
proof ages out. A session that recorded no methods never meets a method
requirement, and neither does evidence from SessionArmor 1.2 or earlier, which
does not list methods: deploy the new SessionArmor before you add the
requirement to a policy.

## While binding is only observed

With `SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"` (new after 1.2), evidence
names no binding factors, because none is enforced. AccessGate's
`SessionAssurancePolicy` requires a bound session by default, so it then denies
every request. For as long as you observe, say so in the policy, and put it
back when you enforce:

```python
SessionAssurancePolicy(require_binding=False)  # only while observing
```

A policy with `required_binding_factors` denies while you observe; there is no
honest way to satisfy it. See
[Observing before you enforce](sessions.md#observing-before-you-enforce).

## Long requests

Evidence is verified when `SessionSecurityMiddleware` runs. When slow
middleware or view work can push an authorization decision past
`max_verification_age`, re-verify right before deciding rather than widening the
window:

```python
def context(request):
    MySessionSecurity(lambda request: None).refresh_assurance(request)
    return default_context_resolver(request)

authorizer = DjangoAuthorizer(engine=engine, context_resolver=context)
```

`refresh_assurance()` re-runs the timeout, integrity, continuity and claim
checks with the current clock and re-issues the evidence. It only refreshes
evidence the middleware already trusts, and it never writes or flushes the
session: a violation leaves `UNVERIFIED` evidence (AccessGate denies) and the
next request terminates the session.

## Schema compatibility

`session-armor.assurance/v1` (`ASSURANCE_SCHEMA`) is a compatibility contract:
AccessGate matches it literally and denies any other value. AccessGate names the
same contract as `SESSION_ASSURANCE_SCHEMA` and `SESSION_ASSURANCE_CONTEXT_KEY`
(SessionArmor's `ASSURANCE_CONTEXT_KEY`), and SessionArmor's test suite checks
that the two libraries agree. It changes only in
a minor release whose notes name the AccessGate release that accepts the new
schema, so pin both packages below their next minor version.

## Testing with a fake clock

`SessionAssurancePolicy` binds `time.time` when AccessGate is imported. A test
that patches SessionArmor's clock
(`session_armor.adapters.django.session.time.time`) must pass the same fake
clock as `SessionAssurancePolicy(clock=...)`, or the two libraries disagree
about the current time and fresh evidence is denied as stale or future-dated.
