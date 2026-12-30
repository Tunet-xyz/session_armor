# Sign-outs an identity provider orders

*New after 1.2.*

A user who signs in through an identity provider has two sessions: one there
and one in your application. When the provider ends its own, because the user
signed out, left the company or had their account taken over, your application
does not notice. The session here lives on until it times out.

Providers can tell you, in a signed message sent from server to server.
SessionArmor receives the three kinds in use and ends the sessions they name:

| Protocol | Receiver | Sent by, among others |
| --- | --- | --- |
| OpenID Connect Back-Channel Logout 1.0 | `BackChannelLogout` | Keycloak, authentik, Auth0, Ory Hydra, Zitadel |
| Security events (CAEP and RISC, the "Shared Signals"), pushed as RFC 8935 describes | `SecurityEvents` | Okta, Google |
| Global Token Revocation, at Okta "Universal Logout" | `GlobalTokenRevocation` | Okta |

There are three steps: check the provider's signature, record which sign-in a
session came from, and serve the receiver.

You need a [session registry](sessions.md), because ending a session from
outside means finding it. The database registry for Django and
`InMemorySessionRegistry` can look sessions up by provider. A registry of your
own needs [one more method](sessions.md#your-own-store). With Django, run
`manage.py migrate` before the new code serves requests.

## 1. Check the provider's signature

SessionArmor contains no JWT library and opens no connection, so the function
that checks a signature is yours. With PyJWT it is short:

```python
import jwt  # pip install "PyJWT[crypto]>=2.14"

# "jwks_uri" in https://login.example.com/.well-known/openid-configuration
provider_keys = jwt.PyJWKClient("https://login.example.com/jwks.json", timeout=5)


def verify_token(token: str) -> dict:
    return jwt.decode(
        token,
        provider_keys.get_signing_key_from_jwt(token),
        algorithms=["RS256"],  # what your provider signs with, never what the token says
        options={"verify_aud": False},  # the receiver checks the audience and the issuer
        leeway=60,
    )
```

- Use this function for the receivers only. To verify an ID token at sign-in,
  use your OpenID Connect library, which checks the audience and the nonce.
- Use PyJWT 2.14 or later. Earlier versions fetch the provider's keys again
  for every token with an unknown key identifier, which anyone can send, and
  follow redirects while they do.
- Any other library will do. The function returns the claims of a token whose
  signature is good, and raises for every other. When the keys could not be
  fetched, the provider should try again: SessionArmor recognises an error
  that a failed connection caused, and you can raise `ProviderUnavailable`
  yourself.

Everything else the protocols ask of a receiver is checked for you: the
token's type, issuer, audience and times, that it is the kind of token the
receiver is for, and whom it names.

## 2. Record where a session comes from

Your OpenID Connect library gives you the claims of a verified ID token when a
user signs in. Pass them on when you establish the session.

**Django**

```python
from django.contrib.auth import login, logout
from django.shortcuts import redirect, render

from session_armor.adapters.django import sessions
from session_armor.identity_provider import ProviderSession, ProviderSessionEnded


def signed_in(request, user, claims):
    """What your callback view does once the ID token is verified."""

    login(request, user)
    try:
        sessions.establish(request, provider=ProviderSession.from_id_token(claims))
    except ProviderSessionEnded:
        logout(request)
        return render(request, "signed_out_there.html", status=403)
    return redirect("/")
```

It does no harm that `establish_on_login` established the session a moment
before: the session gets a new record that names the provider, and the audit
log has one event for the two.

If your library calls `login()` in a view of its own, override
`get_provider_session(request, user)` in your subclass of
`SessionSecurityMiddleware` instead. `establish_on_login` asks it. Return
`ProviderSession.from_id_token(claims)` for the claims the library verified on
this request, or `None`.

**django-allauth.** `session_armor_allauth.connect()` does it for you
([step-up guide](step-up.md)). allauth must keep the ID token's claims, which
it does for its `openid_connect` provider since 65.11, for Google and for
Apple. Its Microsoft, Okta and Auth0 providers keep only the user's profile;
connect those through `openid_connect`. allauth has a back-channel logout view
of its own, which ends the sessions its `usersessions` app knows: use one or
the other.

**FastAPI and Starlette**: `establish_session(request, identity, provider=...)`.
**Flask**: `armor.establish(identity, provider=...)`. **The engine**:
`guard.establish(session, identity, client, provider=...)`.

`ProviderSessionEnded` means that the provider ended this very sign-in after it
issued the ID token, or issued it too long ago to tell
([below](#what-a-signal-ends)). Nothing was established. Clear the session and
show a page with a link to sign in again. Do not send the user straight back to
the provider: if it goes on ending the sign-in, that is a loop.

A session that is established again without `provider`, for example to start its
timeouts again, still counts as one from the sign-in it came from.

The record holds digests of the issuer, the user and the provider's session,
and the time the ID token was issued. It does not hold their values.

## 3. Serve the receiver

Create it once, when the application starts, and register the view's URL with
the provider. The URL has to be HTTPS and reachable from the provider.

**Django**

```python
from django.urls import path

from session_armor.adapters.django import sessions, signal_view
from session_armor.identity_provider import BackChannelLogout

provider_logout = BackChannelLogout(
    sessions,
    issuer="https://login.example.com",  # "iss" in its ID tokens, letter for letter
    audience="my-client-id",
    verify=verify_token,
)

urlpatterns = [
    path("oidc/logout/", signal_view(provider_logout)),
]
```

With a subclass in `MIDDLEWARE`, pass `sessions.using(MySessionSecurity)`
instead of `sessions`. The view answers `POST` only, and is exempt from the
CSRF check and from `LoginRequiredMiddleware`: the request comes from a server
that has neither a cookie nor a session, and its token is its proof.

**FastAPI and Starlette**

```python
from session_armor.adapters.starlette import signal_endpoint
from session_armor.identity_provider import BackChannelLogout

provider_logout = BackChannelLogout(
    guard,
    issuer="https://login.example.com",
    audience="my-client-id",
    verify=verify_token,
)
app.add_api_route("/oidc/logout", signal_endpoint(provider_logout), methods=["POST"])
```

With Starlette alone: `Route("/oidc/logout", signal_endpoint(provider_logout),
methods=["POST"])`. The receiver runs in the thread pool, so `verify_token`
may wait for the provider's keys.

**Flask**

```python
from session_armor.adapters.flask import signal_view
from session_armor.identity_provider import BackChannelLogout

provider_logout = BackChannelLogout(
    guard,
    issuer="https://login.example.com",
    audience="my-client-id",
    verify=verify_token,
)
app.add_url_rule("/oidc/logout", view_func=signal_view(provider_logout))
```

If you use Flask-WTF's `CSRFProtect`, exempt the view.

**Anything else**: pass the headers and the body to the receiver, and send
what it returns:

```python
answer = provider_logout.handle(content_type, body, authorization=authorization_header)
# answer.status, answer.headers, answer.body
```

Read no more than `MAX_SIGNAL_BYTES` (64 KiB) of the body.

**Try it.** Sign in, end the session at the provider, and look for
`session.provider_signal` in the audit log. A `count` of 1 means it worked. A
`count` of 0 means that the message arrived and no session here was recorded
with that sign-in: check step 2. No event at all means that the message did
not arrive or was not acted on. The `session_armor.session` logger says why: a
`WARNING` with the reason when it was refused, an `INFO` line when it names
somebody `find_users` does not know. SessionArmor's own tests use the messages
that the specifications and the providers' documentation show. They were not
run against the providers themselves, so try yours before you rely on it.

## What a signal ends

| The signal names | What ends |
| --- | --- |
| A session at the provider (`sid`) | The sessions here that came from it. Of the same user, also those that did not record which session they came from: nobody can tell that they are not the one |
| A user, by the provider's own identifier (`sub`) | Every session here that came from that user of this provider. With `find_users`, every session of the users it returns, however they signed in |
| A user in another way, such as an e-mail address | Every session of the users `find_users` returns. Without `find_users`, nothing, and an `ERROR` is logged |

When a user's sessions end, so does whoever is
[impersonating](impersonation.md) that user.

**Only sign-ins from before the signal end.** The time the ID token was issued
is compared with the time the signal was, both by the provider's clock. A
signal that arrives late, or twice, or is sent again by someone who recorded
it, does not sign out a user who has signed in since. The clocks of a
provider's own servers differ a little, so a sign-in up to 5 seconds after the
signal counts as earlier.

**A sign-in that is under way ends too.** Between the ID token and the session
there can be a sign-up form or a second factor. If the signal arrives in that
time, `establish()` raises `ProviderSessionEnded`. To know that, the registry
keeps a note of each signal for as long as a session may last (the absolute
timeout), and for a day at most. With Django the notes are rows of the session
table whose subject begins with `session-armor:`. The admin leaves them out,
and `prune_session_records` deletes them when their time is up. In a store of
your own, let them expire [by their own times](sessions.md#your-own-store).

**An ID token from before a signal is never good again.** Some providers issue
ID tokens that are valid for hours, longer than a note is kept. So a sign-in
whose ID token is older than the absolute timeout, or than a day, is refused
with `ProviderSessionEnded` too: nobody could tell any more whether the
provider has ended it. It matters where a mobile or single-page application
trades an ID token for a session.

### `find_users`

```python
from django.contrib.auth import get_user_model


def find_users(identifier):
    if identifier["format"] == "email":
        return get_user_model().objects.filter(email__iexact=identifier["email"])
    return None
```

It receives a subject identifier in the form of RFC 9493 (`format` and its
members) and returns one user, several or `None`: with Django the user objects
or their subject identifiers, with the engine their subjects.

**Return only users this provider speaks for.** If each of your customers
brings a provider of their own, look among that customer's users. Otherwise
one customer can sign out another's.

### `on_signal`

Called with a `ProviderSignal` once the sessions have ended, for what else is
yours to end, such as refresh tokens and API keys. (Open WebSockets and event
streams can [end with their session](connections.md).) Keep it short, because
the provider waits for the answer; hand longer work to a queue. If it raises,
the provider is told that the signal failed and may send it again.

It is an ordinary function, not an `async` one, and it has to be safe to run
twice: RFC 8935 lets a provider send an event any number of times. Events can
also arrive late and out of order. Ending things is safe then. Before you
*undo* something, such as enabling an account again on `ACCOUNT_ENABLED`,
compare `signal.issued_at` with that of the last signal you acted on for the
user, or an old event sent again would undo a newer one.

## Back-channel logout

| Provider | Where to enter the URL |
| --- | --- |
| [Keycloak](https://www.keycloak.org/docs/latest/server_admin/) | The client's *Backchannel logout URL*, with *Front channel logout* off. Turn *Backchannel logout session required* on, so that one browser is signed out and not all of them |
| [authentik](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/frontchannel_and_backchannel_logout/) | The provider's *Logout URI*, with the *Logout Method* back-channel |
| [Auth0](https://auth0.com/docs/authenticate/login/logout/back-channel-logout/configure-back-channel-logout) | The application's *Back-Channel Logout URI*. It needs an Enterprise plan |
| [Ory Hydra](https://www.ory.com/docs/oauth2-oidc/oidc-logout) | The client's `backchannel_logout_uri`, with `backchannel_logout_session_required` |
| [Zitadel](https://zitadel.com/docs/guides/integrate/back-channel-logout) | The application's `backchannel_logout_uri`. It applies to sign-ins from then on |

The specification has required an expiry (`exp`) in a logout token since
December 2023, and some providers send none. Such a token is accepted: what
makes a repeated one harmless is that it ends nothing signed in since. An
expiry that is there is checked.

Microsoft Entra ID's documentation
([December 2026](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc))
describes front-channel logout only: the user's browser calls your page when
the user signs out. It says nothing when an administrator disables the
account. SessionArmor has no receiver for it. Choose a short
`SESSION_ARMOR_ABSOLUTE_TIMEOUT`, so that users pass the provider's check
again soon.

## Security events

```python
from session_armor.identity_provider import SecurityEvents

events = SecurityEvents(
    guard,  # Django: sessions
    issuer="https://example.okta.com",
    audience="https://app.example.com/okta/events",  # "aud" of the stream you created
    verify=verify_token,
    find_users=find_users,
)
```

Serve it as in step 3. By default these events end sessions; every other one is
acknowledged and passed to `on_signal`:

| Event | Constant |
| --- | --- |
| CAEP `session-revoked` | `SESSION_REVOKED` |
| RISC `sessions-revoked` | `SESSIONS_REVOKED` |
| RISC `account-disabled` | `ACCOUNT_DISABLED` |
| RISC `account-purged` | `ACCOUNT_PURGED` |
| RISC `credential-compromise` | `CREDENTIAL_COMPROMISE` |
| OAuth `tokens-revoked`, which Google sends | `TOKENS_REVOKED` |

CAEP `credential-change` is not among them, because a provider also sends it
when a user adds a second factor. To sign users out for it as well:
`ending_events=SESSION_ENDING_EVENTS | {CREDENTIAL_CHANGE}`.

**The stream's own header.** Some providers send an `Authorization` header you
agreed on. Name it with `authorization_header=`, read from your secret
manager, and a request without it is refused before its token is looked at.

**The verification event.** A provider sends one, with the `state` you gave it,
to test the stream. It reaches `on_signal` in
`signal.events[VERIFICATION]["state"]`; raise
`SignalError("invalid_state", "...")` if it is not the one you asked for.

**Okta** sends `session-revoked` and `credential-change`
([its events](https://developer.okta.com/docs/reference/ssf-transmitter-sets/)).

**Google** ([Cross-Account Protection](https://developers.google.com/identity/protocols/risc))
names itself differently in its events and in its ID tokens, and does not
document a token type:

```python
google = SecurityEvents(
    guard,
    issuer="https://accounts.google.com/",  # "issuer" in its RISC configuration document
    issuer_aliases=["https://accounts.google.com", "accounts.google.com"],  # its ID tokens
    audience=["1234567890-abc.apps.googleusercontent.com"],  # your client IDs
    verify=verify_token,  # with the "jwks_uri" of the same document
    require_type=False,
)
```

## Global Token Revocation

```python
from session_armor.identity_provider import GlobalTokenRevocation

revocation = GlobalTokenRevocation(
    guard,
    issuer="https://example.okta.com",
    audience="https://app.example.com/okta/revoke",  # this endpoint, as Okta calls it
    verify=verify_token,
    find_users=find_users,
    on_signal=revoke_refresh_tokens,
)
```

One request ends everything a user has here, for example because Okta judged
the account to be at risk or an administrator pressed the button
([Universal Logout](https://developer.okta.com/docs/guides/oin-universal-logout-overview/)).
Okta names the user by e-mail address, or, where it provisions your users, by
your own identifier (`iss_sub`, with your issuer), so `find_users` is needed.

The token authenticates the request, and its signature does not cover the user
named beside it. It is therefore accepted once, whatever the answer was: also
one that said there is no such user uses it up. Only after a failure here
(422 or 503) may the provider send the same request again. A token that is
valid for more than an hour is refused. Two copies that arrive in the same
instant can both be accepted.

Behind Apache with mod_wsgi, set `WSGIPassAuthorization On`, or the token never
arrives.

## Several providers

If each customer brings a provider of their own, give the view a function that
picks the receiver. It is called with the request and the URL's arguments
(Flask: the arguments alone), and returns `None` for a customer it does not
know, which is answered `404`:

```python
from functools import lru_cache

from django.urls import path

from session_armor.adapters.django import sessions, signal_view
from session_armor.identity_provider import BackChannelLogout


@lru_cache(maxsize=500)
def receiver_for(slug):
    customer = Customer.objects.filter(slug=slug).first()
    if customer is None:
        return None
    return BackChannelLogout(
        sessions,
        issuer=customer.issuer,
        audience=customer.client_id,
        verify=customer.verify_token,
    )


def pick(request, slug):
    return receiver_for(slug)


urlpatterns = [path("<slug:slug>/oidc/logout/", signal_view(pick))]
```

Keep a receiver once it is made, as `lru_cache` does here: a new one for each
request would fetch the provider's keys each time. Clear the cache when a
customer changes their settings.

## Sign-outs you learn of in another way

For a SAML logout request, a webhook or a nightly comparison with a directory,
check who is asking and make one call:

```python
sessions.end_provider_sessions("https://login.example.com", subject="248289761001")
```

`session_id=` names a session there, `users=` your own users, and `issued_at=`
the provider's time of the message, in seconds since 1970; without it the time
is now. A time more than ten minutes in the future, such as one in
milliseconds, raises `ValueError`: it would keep the user signed out. With the
engine it is `guard.end_provider_sessions(...)`. For a SAML sign-in, build the
record yourself:

```python
ProviderSession(
    issuer=assertion_issuer,
    subject=name_id,
    session_id=session_index,
    issued_at=issue_instant,  # seconds since 1970
)
```

## What the provider is answered

| | Done | Refused | Sessions could not be ended | Keys could not be fetched |
| --- | --- | --- | --- | --- |
| `BackChannelLogout` | 200 | 400 | 400 | 400 |
| `SecurityEvents` | 202 | 400 with an error code | 503 | 503 |
| `GlobalTokenRevocation` | 204 | 401, 400, or 404 for an unknown user | 422 | 503 |

"Done" includes that there was nothing to end. A refusal is logged at `WARNING`
on the `session_armor.session` logger. If the sessions could not be ended or
the keys not fetched, that is logged at `ERROR`: alert on those lines, because
a session the provider ended may still be alive here, and not every provider
tries again.

## Audit events

| Event | When | Fields |
| --- | --- | --- |
| `session.established` | A user signed in through a provider that `establish()` was told of | The [usual fields](sessions.md#audit-events) and `issuer` |
| `session.refused` with the reason `identity_provider` | The provider had ended the sign-in before it was complete | The usual fields |
| `session.provider_signal` | A signal was verified and acted on, also when no session ended | `type` (`backchannel-logout`, `session-revoked`, `global-token-revocation`), `issuer`, `signal` (the token's `jti`), `issued_at`, `count` |
| `session.ended` with the reason `identity_provider` | Once for each user whose sessions ended | The usual fields and the same `signal` |

A message that ends no session by its type, such as a verification event, writes
neither of the last two.

## What this does not do

- A message that never arrives ends nothing. Keep the absolute timeout at what
  you would accept without any of this.
- It ends sessions here. Access and refresh tokens your application issued are
  yours to revoke, in `on_signal`.
- Sessions established before you added step 2 name no provider. They end when
  a signal names their user and `find_users` returns that user, or when they
  time out.
- The endpoint is open to everyone, as it must be. A request costs you at most
  one signature check; rate-limit it like any other public endpoint.
