# Session keys that the server does not store

*New after 1.2.*

Django stores a session under its key, and the key is what the session cookie
holds. So whoever can read the session table has the cookie of everybody who is
signed in: someone with a backup, a replica or a database dump, with an SQL
injection that can only read, or with a log of slow queries. No password and no
second factor is asked for.

SessionArmor's binding makes such a cookie harder to use: by default the request
must also come from the user's address, with the user's `User-Agent`. But somebody
in the same office or behind the same proxy has that address, and many sites turn
the address binding off for their mobile users. Better if the cookie is not there
to be found.

SessionArmor's session engines store a session under a hash of its key. The
browser has the key, the server works the hash out from it, and a hash that is
sent as a cookie opens nothing.

## Turn it on

Change `SESSION_ENGINE` in the settings:

| If it is | Set it to |
| --- | --- |
| `django.contrib.sessions.backends.db`, which is the default | `session_armor.adapters.django.backends.db` |
| `django.contrib.sessions.backends.cached_db` | `session_armor.adapters.django.backends.cached_db` |
| `django.contrib.sessions.backends.cache` | `session_armor.adapters.django.backends.cache` |
| `django.contrib.sessions.backends.file` | `session_armor.adapters.django.backends.db`, because there is none for files |

These are Django's engines with that one difference. They use the same table and
the same cache, so there is nothing to migrate, and an engine of your own can
extend one of them as it extends Django's. Signed cookies are not in the table:
with those the server stores no session.

`python manage.py check --deploy` reports an engine that stores session keys as
`session_armor.W027`.

Before you deploy it, decide about [the sessions there are](#the-sessions-there-are)
and look for [code that uses session keys](#code-that-uses-session-keys).

## The sessions there are

**Sign everybody out once.** That is what happens if you change the engine and
nothing else: it does not look for sessions under their key. It is the safest way,
because older copies of the table have those keys, and now they open nothing.
`manage.py clearsessions` removes the old rows as they expire. To remove them at
once:

```python
from django.contrib.sessions.models import Session

Session.objects.exclude(session_key__startswith="sha256$").delete()
```

**Or let the sessions go on**, in three steps:

1. Deploy the new engine together with
   `SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS = True`. Sessions that are stored
   under their key are accepted and stay as they are, so a server that still runs
   the old version finds them too. New sessions are stored under a hash.
2. When no server runs the old version any more, convert the rest. The command
   comes with the app `"session_armor.adapters.django"` in `INSTALLED_APPS`:

   ```console
   $ python manage.py hash_session_keys
   Hashed the keys of 1284 session(s).
   ```

3. Remove the setting and deploy again.

Know this before you choose the second way:

- Copies of the table from before have the keys of all the sessions that go on.
  If you are here because one got out, sign everybody out.
- While both versions run, a user who signs in at a new server is signed out by
  the first old one that answers them.
- While the setting is on, queries for sessions still have the key in them,
  because a row can have either name. `session_armor.W028` reminds you of it.
- A cache cannot be converted. With the `cache` engine the setting does nothing,
  and everybody signs in again once.

Either way, going back to Django's engine signs everybody out.

## Code that uses session keys

`request.session.session_key` is the key, as before: it is what the browser has.
The table has `stored_name(key)`:

```python
from session_armor.adapters.django.backends import stored_name

row = Session.objects.get(pk=stored_name(request.session.session_key))
```

Look for these in your project and in the packages it uses:

| Code that | Does this now | Write instead |
| --- | --- | --- |
| looks for a key in the session table: `Session.objects.filter(session_key=key)` | **It finds nothing, and `.delete()` on it ends no session and does not say so** | `Session.objects.filter(session_key=stored_name(key))` |
| goes through the rows and opens each session: `SessionStore(row.session_key)` | It raises `SuspiciousSession`, because that is not a key | `row.get_decoded()` to read it, `SessionStore().delete(row.session_key)` to end it |
| has a foreign key to `Session` | The row it names is not there | Set it to `stored_name(key)` |
| keeps keys in a table or a log of its own | It works, but whoever reads that has the users' cookies again | Keep `stored_name(key)`. `SessionStore().delete()` takes it |

**django-allauth's `usersessions` app** is a case of the last one. Its list of
sessions goes on working, but its table has the key of every session. Do not run
its command `clear_usersessions` with the `db` or `cached_db` engine: it looks for
the keys in the session table, does not find them, and takes every session off its
user's list (seen with 65.23). `session_armor.W029` reports the app. SessionArmor's
[session registry](sessions.md) is such a list without keys.

## When somebody has read the store

No browser is ever given a hash. If one comes as a cookie and the store has it,
somebody has read it in the table, the cache, a backup or a log, and tries to use
it. `SessionSecurityMiddleware` answers the request as one without a session, and
writes this to the audit log, at `CRITICAL`:

```text
AUDIT_DENIED {"event":"session.store_leaked","ip_hash":"6d2f…","rid":"0b9c…","sid":"5c18b8afe84d4777","uid":"42"}
```

`uid` and `sid` are the user and the session that the hash belongs to, and
`ip_hash` is the pseudonym of the address that sent it. Have this event wake
somebody up. In a SIEM it is [marked as an alert](siem.md#rules-to-start-with).
Without one, Django can send an e-mail to `ADMINS`:

```python
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {
        "audit": {"class": "logging.StreamHandler"},
        "alarm": {"class": "django.utils.log.AdminEmailHandler", "level": "CRITICAL"},
    },
    "loggers": {
        "security.audit": {"handlers": ["audit", "alarm"], "level": "INFO", "propagate": False},
    },
}
```

When it comes:

- Take it that they have read everything that is kept in the same place. In a
  database that is more than sessions: password hashes, and your users' data.
- Find out how they could read it, and close that first.
- The session itself is not lost, because the hash opens nothing. But if some
  sessions still have their key in the table, or in a copy from before you
  changed the engine, sign everybody out.

Only one thing else causes this event. A user who knows how the hash is made can
work out that of their own cookie and send it. Then the `ip_hash` is the one that
the other events with this `sid` have. They can also do it again and again, so
limit the e-mails if a flood of them would hurt you.

Silence proves nothing. Somebody who knows that these are hashes does not try one.
Nor is there an event once the session is gone from the store.

The engines also work without the middleware. Then a request with a hash for a
cookie gets the answer 400 when something reads its session, Django logs a
`SuspiciousSession`, and nobody is told whose session it was. The same happens
when another middleware reads the session before SessionArmor's has its turn, so
place that one behind it.

## What it does not do

- **What is in a session can still be read.** Django signs that data and does not
  encrypt it. Keep nothing there that a reader of the database should not have,
  such as an access token.
- **It does not stop somebody who can write to the table.** They can store a copy
  of a user's session under the hash of a key of their own.
- **It does not help against a cookie stolen from the browser or on its way.** For
  that there are the binding, the timeouts and the registry.
- **It needs keys that nobody can guess.** Django's are 32 random characters, so
  the hash (SHA-256, of which 160 bits are kept) needs no secret of its own, and
  there is none to rotate. An engine of your own that makes keys in another way
  has to make them as random.

This page is about Django. With Flask, FastAPI or Starlette the session store is
not SessionArmor's: look whether yours keeps the identifier from the cookie as it
is.
