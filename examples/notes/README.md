# Notes: SessionArmor and AccessGate in one small Django project

A working project you can run and read in about ten minutes. It keeps notes.
Each user reads their own notes, and a moderator who signed in during the last
five minutes can delete any note.

- **SessionArmor** makes sure the session behind each request still belongs to
  the browser and user that signed in.
- **AccessGate** decides what that user may do, and denies by default.

It needs Python 3.10 or later, AccessGate 1.2 or later and SessionArmor 1.3 or
later.

## 1. Run it (2 minutes)

```bash
pip install "SessionArmor[django]" "AccessGate[django]"
cd examples/notes
python manage.py migrate
python manage.py shell -c "
from django.contrib.auth.models import Group, User
User.objects.create_user('alice', password='alice-example-pw')
mod = User.objects.create_user('mod', password='mod-example-pw')
mod.groups.add(Group.objects.create(name='moderator'))"
python manage.py runserver
```

Open http://127.0.0.1:8000/ and sign in as `alice`. Add a note and open it. Try
to delete it: Alice is not a moderator, so the answer is 403. The terminal
shows one line for the decision and one for the request:

```text
AUTHZ {"action":"note.delete","effect":"deny","policy":"role","reason":"The subject lacks a required role.",...}
AUDIT_DENIED {"event":"request.completed","method":"POST","path":"/notes/1/delete/","status":403,...}
```

## 2. How the session is protected (3 minutes)

[`config/settings.py`](config/settings.py) adds two middleware after Django's
own session and authentication middleware:

```python
"session_armor.adapters.django.SessionSecurityMiddleware",
"session_armor.adapters.django.AuditMiddleware",
```

[`notes/apps.py`](notes/apps.py) binds every new session at sign-in:

```python
user_logged_in.connect(SessionSecurityMiddleware.establish_on_login)
```

and the settings refuse any session that a sign-in did not bind:

```python
SESSION_ARMOR_REQUIRE_ESTABLISH = True
```

From then on, every request of a signed-in user is checked before a view runs.
The session must come from the same address and browser, the user's identity
must not have changed, and it must be inside the idle timeout (30 minutes) and
the absolute timeout (8 hours). A session that fails is deleted, the event is
logged, and the browser is sent to sign in again.

See it happen. Sign in, copy the `sessionid` cookie from your browser, and
present it from a different client:

```bash
curl -i -H "Cookie: sessionid=PASTE_IT_HERE" http://127.0.0.1:8000/
```

curl sends a different User-Agent, so the answer is a redirect to `/login/`
and the terminal shows:

```text
AUDIT_DENIED {"event":"session.terminated","reason":"fingerprint_mismatch","uid":"1",...}
```

Reload the page in your browser: you are signed out there too. The session no
longer exists on the server, so the copied cookie is worth nothing.

Every line of a session has the same `sid`. Search the output for the one in
this line, and you have the session's whole story: `session.established` when
you signed in, each request since, and how it ended.

The database does not have your cookie either. `SESSION_ENGINE` is
[SessionArmor's](../../docs/session-keys.md), which stores each session under a
hash of its key. Sign in again, look up that hash, and try it as a cookie:

```bash
python manage.py shell -c "
from django.contrib.sessions.models import Session
print(*Session.objects.values_list('session_key', flat=True))"
curl -i -H 'Cookie: sessionid=PASTE_THE_HASH_HERE' http://127.0.0.1:8000/
```

The answer is the login page. The site never gives that hash to anybody, so
whoever sends it has read the database, and the terminal shows an alarm:

```text
AUDIT_DENIED {"event":"session.store_leaked","ip_hash":"...","rid":"...","sid":"...","uid":"1"}
```

## 3. How permissions are decided (3 minutes)

Every rule is in [`notes/policies.py`](notes/policies.py):

```python
POLICIES = [
    SessionAssurancePolicy(),
    SessionAssurancePolicy(actions={"note.delete"}, max_session_age=300, name="recent_login"),
    AuthenticatedPolicy(actions={"note.list", "note.create"}),
    OwnerPolicy(actions={"note.read"}),
    RolePolicy({"moderator"}, actions={"note.delete"}),
]
```

Read it as: nothing is allowed unless a policy allows it, and a deny from any
policy wins.

- The first line connects the two packages. It denies every request whose
  session SessionArmor did not verify on this request. It never allows
  anything: a valid session is required, and it is not enough.
- The second line is "sudo mode": deleting needs a sign-in within the last
  five minutes.
- The other three are the application's rules.

[`notes/views.py`](notes/views.py) asks for a decision in one line per view:

```python
@authorizer.require("note.read", resource_resolver=note_resource)
def note_detail(request, note_id): ...
```

Sign out and sign in as `mod`. Delete a note: it works. Wait five minutes and
try again: 403, with `"policy":"recent_login"` in the log. Sign in again and it
works.

Notice what the views do not contain: no role checks, no `if note.owner ==
request.user`. Changing who may do what is a change to one file.

## 4. How it is tested (2 minutes)

```bash
python manage.py test
```

[`notes/tests.py`](notes/tests.py) has two kinds of test.

`PolicyTests` checks the rules as a table, with no HTTP and no database.
`require_exercised=True` fails the test if a policy is never the deciding one,
so a rule cannot go untested:

```python
PolicyCase.deny(
    MODERATOR, "note.delete", ALICES_NOTE,
    context=evidence(trusted_assurance("3", age=3_600)),
    policy="recent_login",
    name="a moderator who signed in an hour ago does not",
)
```

`trusted_assurance()` comes from `session_armor.testing`. It builds the same
evidence object the middleware publishes, so the policy is tested against the
real thing.

`ViewTests` runs the whole stack through Django's test client: it signs in
through the login form, presents a session from another browser, and shows
that Django's `force_login()` is refused because it binds nothing.
`session_armor.adapters.django.testing.force_login()` is the shortcut that
binds the session.

## Before you deploy something like this

```bash
python manage.py check --deploy
```

reports what this example leaves at development values, including
SessionArmor's own checks. At least: serve over HTTPS and set
`SESSION_COOKIE_SECURE = True`, take `SECRET_KEY` and
`SESSION_ARMOR_STATE_KEY` from a secret store (the values in the settings file
are public), set `DEBUG = False`, and if you run behind a proxy configure
`SESSION_ARMOR_TRUSTED_PROXY_DEPTH` and `SESSION_ARMOR_TRUSTED_PROXY_CIDRS`.

## Where to go next

- [SessionArmor README](../../README.md): every setting, gates, audit events.
- [FastAPI, Starlette and Flask](../../docs/frameworks.md): the same checks
  outside Django.
- [AccessGate](https://github.com/Tunet-xyz/access_gate): attribute policies
  in JSON, signed policy releases, shadow rollouts, and the `accessgate`
  command.
