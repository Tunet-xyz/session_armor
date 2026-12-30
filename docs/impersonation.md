# Impersonation: using a session in a user's place

*New after 1.2.*

Support staff sometimes need to see what a user sees. The usual way is to sign
the staff member in as the user, and the usual problem is that nothing
afterwards can tell the two apart: the audit log says the user did it, a
"recent sign-in" check passes because the session is brand new, and the
session lasts as long as any other.

An impersonated session in SessionArmor is a session of the user that says who
is really using it. The actor, the reason they gave and the time the session
ends are in the signed session state, evidence carries the actor to your
authorization code, and the session returns to the actor's own when they are
done.

SessionArmor does not decide who may impersonate whom. That is an
authorization decision of your application, made before you call it.

Impersonation needs `SESSION_ARMOR_REQUIRE_ESTABLISH = True`
(`require_establish=True` with the engine), and refuses to start without it.
With trust on first use, a session that lost its state would be bound again on
its next request as an ordinary session of the user.

## Django

Use `impersonate()` around the code that makes the session the user's, the
same code your login view runs:

```python
from django.contrib.auth import get_user_model, login
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect
from django.views.decorators.http import require_POST

from session_armor.adapters.django import sessions

BACKEND = "django.contrib.auth.backends.ModelBackend"


@require_POST
def login_as(request, user_id):
    customer = get_object_or_404(get_user_model(), pk=user_id)
    # Your decision, for example AccessGate:
    #     authorizer.check(request, "user.impersonate", resource=...)
    if not request.user.has_perm("support.impersonate"):
        raise PermissionDenied
    with sessions.impersonate(request, customer, reason=request.POST["ticket"]):
        login(request, customer, backend=BACKEND)
    return redirect("/")


@require_POST
def back_to_myself(request):
    acting = sessions.impersonator(request)   # the actor's subject identifier
    if acting is None:
        raise PermissionDenied
    actor = get_object_or_404(get_user_model(), pk=acting)
    with sessions.end_impersonation(request, actor):
        login(request, actor, backend=BACKEND)
    return redirect("/support/")
```

`sessions.impersonator(request)` is what `get_subject_identifier()` returns
for the actor: the primary key by default, the `sub` attribute where your
users have one. Look the actor up by that.

Both are context managers and do nothing unless used with `with`.

What the block does is up to you: Django's `login()`, or whatever your own
authentication stores in the session. When it ends, `request.user` must be the
user you named. Three things follow from doing it inside the block:

- The request must hold the actor's own session, verified by the middleware on
  this request. Otherwise `PermissionError` is raised before the block runs,
  and nothing has changed.
- A login inside the block establishes nothing itself. With
  `establish_on_login` connected, Django's `login()` would otherwise register
  an ordinary session for the user and, with a session limit of one, end the
  user's real session.
- If the block raises, or leaves anyone else signed in, or anything fails
  between the block and the new state being written, the session is ended:
  it is flushed, the request is signed out (`request.user` is anonymous), the
  record is removed, and `session.impersonation_failed` is audited with the
  actor and the user. A half-switched session belongs to nobody.
- Whatever can be worked out beforehand (the user's claims, the reason, the
  lifetime) is worked out before the block, where a failure changes nothing.

`login()` updates the user's `last_login`. If that matters to you, store the
user in the session the way your login does without sending `user_logged_in`.

`sessions.impersonator(request)` returns the actor's subject identifier, or
`None`. Use it to show a banner ("You are viewing Alice's account") on every
page.

## What an impersonated session is

For the middleware it is a session of the user: `request.user` is the user and
your pages render as they do for them. It differs in four ways.

**Evidence names the actor.** `request.session_assurance.impersonator` is the
actor's subject identifier, and `impersonated` is true. For a user's own
session they are `None` and false.

**It carries no authentication methods.** Whatever the actor proved in their
own session (a password, a one-time code) is not the user's, so
`authentication_methods` is empty and `record_authentication()` is refused.

**It ends.** After `SESSION_ARMOR_IMPERSONATION_LIFETIME` seconds (900 by
default, and never set above 86400, a day), or the shorter `lifetime=` given
for one impersonation, and never later than the actor's own session would
have ended. The request after that is
refused and the session terminated with `impersonation_expired`; the actor
signs in again. To come back to their own session instead, they end the
impersonation before that.

**It cannot impersonate.** An impersonated session cannot start another, and
nobody impersonates themselves.

**It cannot be established.** `establish()` on a request that arrived with
an impersonated session raises `PermissionError`, because it would produce an
ordinary session with no actor and no deadline. The `establish_on_login`
receiver logs a warning and binds nothing. What that leaves depends on what
Django's `login()` did before it:

- The same user, the same password: the session is kept as it is, still
  impersonated.
- A password that changed in this request, or another user: `login()` flushed
  the session, markers included. The new session is bound to nobody, so its
  next request is refused (`session_not_established`) and the person signs in
  again. The actor's record is removed and `session.impersonation_ended` is
  audited.

Django decides this from what the request arrived with, not from the session,
which the flush has emptied by then. The only way back to the actor's session
is `end_impersonation()`; to sign in as anyone else, sign out first.

**It ends with its actor.** On every request the actor is looked up
(`get_impersonator(actor)`, by primary key unless you override it). The
session is terminated with `session_revoked` when that user no longer exists,
is not active, or `get_sessions_valid_after()` revokes the session the actor
started from. If `get_subject_identifier()` names users by anything other
than the primary key, override `get_impersonator()` as well: an actor who
cannot be found ends the session.

## What an impersonator cannot reach

`require_trusted_session` and `StepUpRequirement` judge an impersonated
session like this:

| Requirement | An impersonated session |
| --- | --- |
| None (`require_trusted_session()`), `binding_factors`, `claims_bound` | Meets it: it is a verified, bound session |
| `max_age`, `authentication_methods`, `max_authentication_age` | Does not meet it. The user did not sign in or prove anything in it, however new it is |
| any, with `allow_impersonation=False` | Does not meet it |
| any, with `allow_impersonation=True` | Judged like any session: a new one meets `max_age`, none meets a method requirement |

So a view you already protect with a recent sign-in or a one-time code stays
closed to an impersonator, with no change to it. For a view that is the user's
alone and has no such requirement, say so:

```python
from session_armor.adapters.django import require_trusted_session


@require_trusted_session(allow_impersonation=False)
def delete_account(request): ...
```

The reason is `impersonation_not_allowed`. Django answers `403` for every
method, because there is nothing the impersonator could do at a login page;
Flask and FastAPI answer `403` with the reason.

With AccessGate 1.3 or later, `SessionAssurancePolicy` reads the same evidence
with the same rule: `max_session_age` and the method requirements are not met,
and `SessionAssurancePolicy(actions={...}, allow_impersonation=False)` closes
an action outright. Its `LoggingAuditSink` adds the impersonator to each
decision line. See the
[AccessGate integration guide](access-gate-integration.md).

## Returning to the actor's own session

`end_impersonation()` gives the actor their session back as it was: the time
it started, the claims it was bound to and the methods it had proven.
Impersonating therefore neither extends the actor's session nor adds to its
evidence. That session is then verified as on any request. If it is over in
the meantime (the actor's sessions were revoked, a claim such as their role
changed), the session is ended and `PermissionError` is raised: the actor
signs in again.

Signing the actor in with a plain `login(request, actor)` instead is not a
return. Django starts a new session for a different user, so the actor gets a
session that begins now, as after any sign-in. Use `end_impersonation()` so
that impersonating cannot renew a session.

## With a session registry

An impersonated session lives on the actor's record, not on a record of the
user:

- It takes no place among the user's sessions. It does not count against the
  user's session limit, and it does not appear in their list.
- Ending the actor's sessions (`sessions.end_all_sessions(actor)`, the admin,
  a changed password of the actor) ends the impersonation on its next request.
- The identifier in evidence and the `sid` in audit events are those of that
  record. To end one impersonation, end that session of the actor:
  `SessionSecurityMiddleware.end_session(actor, identifier)` or
  `guard.end_session(actor_subject, identifier)`.
- **Ending the user's sessions ends it too.** `end_all_sessions(user)`,
  `credential_changed()`, `end_other_sessions()` and an
  [identity provider's signal](identity-provider.md) for one of your users
  sign out whoever is impersonating that user: a user who changes their password, or signs out
  everywhere, is then alone in their account. The impersonated session's next
  request is refused with `session_ended`. The number these calls return is
  of the user's own sessions; the `session.ended` audit event carries the
  number of impersonations as `impersonations`. Pass
  `end_impersonations=False` to leave them, for example when support is
  walking the user through the change. Only impersonations that are still
  running are counted, and no event is written when nothing ended. One case
  is counted that should not be: an impersonated session that is already over
  for another reason (its own record was ended with `end_session(actor, ...)`
  or the actor's password change, or it was idle for too long) and that made
  no request since is still counted until its time is up, because its link is
  removed by its next request.
- `end_other_sessions()` and `credential_changed()` called from an impersonated
  request act on the user: they end all of the user's own sessions and every
  other impersonation of the user, and keep the impersonated session that
  made the call. Close such views to impersonators with
  `allow_impersonation=False` unless that is what support should be able to do.
  The `session.ended` event then names who asked as `actor`. Django takes it
  from the request, also on an exempt path. The engine's calls, and Django's
  `end_all_sessions()`, take `actor=` and write what they are given: pass
  `assurance.impersonator`.
- For this the session keeps a second record, a link, under a subject derived
  with the state key from the user's, with an identifier of its own. It is no
  session of the user: it is not listed and not counted. A custom registry
  stores it like any other record. In the Django admin of the database
  registry it is a row whose subject is `session-armor:impersonated:` and 64
  hexadecimal characters and whose client label is
  `link of an impersonated session`; deleting that row ends the
  impersonation, and is audited as `session.ended` with `impersonations: 1`
  and no `uid`, because the row does not name the user. The admin shows no
  "last seen" for it: the row holds the time the impersonation ends in that
  place, and is dropped after it.
- No user may have a subject that begins with `session-armor:`. An identity
  with one is refused, so a user's own subject can never be the one another
  user's links are kept under.
- A state-key rotation changes neither the record nor the link. Both are found
  through the key that was current when the impersonation started, for as long
  as it is among the fallbacks.
- The record moves to a new identifier when the impersonation starts and again
  when it ends, so a copy of the state that was replaced stops working. That
  matters with sessions held in a signed cookie, where an old cookie would
  otherwise stay valid.

Without a registry, an impersonated session held in a signed cookie cannot be
ended early from the server by these calls: it ends when its time is up, or
when `get_sessions_valid_after()` revokes the user's or the actor's sessions.

## Audit events

| Event | When | Fields |
| --- | --- | --- |
| `session.impersonation_started` | `impersonate()` succeeded | `uid` (the user), `actor`, `sid` (first 16 characters of the session identifier), `actor_sid` (the same of the actor's own session, which became this one), `why` (the reason), `expires_at`, `ip_hash` |
| `session.impersonation_ended` | `end_impersonation()` ended the impersonation, or a sign-out or a sign-in dropped the session. If the actor's own session is over, a `session.terminated` for the actor follows | the same; `actor_sid` is the actor's session that goes on, and is missing when none does |
| `session.impersonation_failed` (a warning, `AUDIT_DENIED`) | The switch did not complete, and the session was ended | the same, without `actor_sid` |
| `session.terminated` | An impersonated session was terminated, for example with `impersonation_expired` | [the usual fields](sessions.md#audit-events), and `actor` |
| `request.completed`, `request.failed` (Django's `AuditMiddleware`) | A request was made through an impersonated session, also on an exempt path, when the session was refused, and when it ended during the request | the usual fields, and `actor`. It is reserved evidence on these events: a `before_log` hook that changes it fails the event, and a custom field of that name from `get_extra_fields` is left out, with a warning |
| `session.ended` | The user's sessions were ended and impersonations of the user with them | the usual fields, `impersonations`, how many were still running, and `actor` when an impersonated session asked |

The actor's session goes by a new `sid` when an impersonation starts and by
another when it ends. Follow `actor_sid` to get from one to the next: these are
switches, so the log has no `session.established` or `session.ended` for them.

The reason is 1 to 200 printable characters. It is stored in the session and
written to the audit log, so use a ticket number, not a description of the
customer's problem.

## FastAPI, Starlette, Flask and the engine

The engine does the same with any session mapping. Call it before you store
the user in the session, so that a refusal changes nothing:

```python
# FastAPI or Starlette
from session_armor.adapters.starlette import end_impersonation, impersonate_session

impersonate_session(request, staff_identity, customer_identity, reason="ticket 4711")
request.session["user_id"] = customer_id
...
verdict = end_impersonation(request, customer_identity, staff_identity)
request.session["user_id"] = staff_id

# Flask
armor.impersonate(staff_identity, customer_identity, reason="ticket 4711")
armor.end_impersonation(customer_identity, staff_identity)

# Any framework
guard.impersonate(session, staff_identity, customer_identity, client, reason="ticket 4711")
verdict = guard.end_impersonation(session, customer_identity, staff_identity, client)
```

`end_impersonation` returns the verdict of the actor's own session. When that
session is over, `verdict.ok` is false and the session mapping has been
cleared. The engine also ends an impersonation when `sessions_valid_after`
revokes the actor's sessions: the hook is asked about the actor as well, with
an identity that carries the actor's subject and no claims, so it must not
depend on claims. The Django middleware checks the actor's revocation when
the impersonation ends, and through the registry before that.

With the engine, nothing is written to the session until the actor's session
has verified and the registry has moved the record, and a failure after that
leaves the mapping without state, which `require_establish` refuses.

## What it does not do

- It does not decide who may impersonate whom, or whom nobody may impersonate
  (other staff, administrators). Check that first.
- It does not tell the user. If your users should know that support looked at
  their account, send that notice from the view that starts the impersonation.
- It does not hide anything from the actor. They see what the user sees. Mask
  what support should not read in your own views, using
  `sessions.impersonator(request)`.
- After the state key was rotated and the old key removed from the fallbacks,
  an impersonation started before the rotation cannot return to the actor's
  session: the actor signs in again. Keep a retired key as a fallback for as
  long as a session can last.
