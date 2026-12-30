# OWASP ASVS 5.0, session management (V7)

This page lines up chapter V7 of the
[OWASP Application Security Verification Standard 5.0.0](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md)
with what SessionArmor does and what stays with your application, and so for the
parts of chapters V4 and V16 that are about WebSockets and about the audit log.
Use it to prepare a verification, not as its result: a requirement is met by a
deployed application, never by a library, and nobody has assessed SessionArmor
against the ASVS on your behalf.

The requirement column is a summary in our words. Read the standard for the
exact text. "Level" is the lowest ASVS level that includes the requirement.
Features marked *1.3* are new after SessionArmor 1.2.

## Summary

| Requirement | Level | SessionArmor |
| --- | --- | --- |
| 7.1.1 Document the timeouts | 2 | Gives you the two values to document |
| 7.1.2 Document the session limit | 2 | Gives you the value and behavior to document (*1.3*) |
| 7.1.3 Document federated session handling | 2 | Gives you the behavior to document (*1.3*) |
| 7.2.1 Verify sessions on a trusted backend | 1 | Covered |
| 7.2.2 Dynamically generated tokens | 1 | Your framework's session, not SessionArmor |
| 7.2.3 Unique, random reference tokens | 1 | Your framework's session, not SessionArmor |
| 7.2.4 New token at authentication | 1 | Covered with Django; partly with cookie-held sessions |
| 7.3.1 Inactivity timeout | 2 | Covered |
| 7.3.2 Absolute lifetime | 2 | Covered |
| 7.4.1 A terminated session cannot be used | 1 | Covered for server-side sessions; needs a registry or a cut-off for cookie-held sessions |
| 7.4.2 End sessions of a disabled account | 1 | Provides the call; your code makes it, or the identity provider orders it (*1.3*) |
| 7.4.3 Offer to end other sessions after a factor change | 2 | Provides the call (*1.3*); your page offers it |
| 7.4.4 Visible logout | 2 | Not covered |
| 7.4.5 Administrators can end sessions | 2 | Covered with a registry (*1.3*) |
| 7.5.1 Re-authenticate before changing sensitive account attributes | 2 | Enforces it; your view performs it |
| 7.5.2 Users can see and end their sessions | 2 | Covered with a registry (*1.3*) |
| 7.5.3 Further authentication before highly sensitive operations | 3 | Enforces it (*1.3*); your view performs it |
| 7.6.1 Session lifetime between relying party and identity provider | 2 | Partly covered (*1.3*): the provider can end sessions here |
| 7.6.2 A session needs user interaction | 2 | Not covered |

## V7.1 Documentation

**7.1.1 (level 2): document the inactivity timeout and the absolute lifetime.**
The values are `SESSION_ARMOR_IDLE_TIMEOUT` (default 1,800 seconds) and
`SESSION_ARMOR_ABSOLUTE_TIMEOUT` (default 28,800 seconds), or `idle_timeout`
and `absolute_timeout` on `SessionArmorConfig`. Choosing them, justifying them
and writing them down is yours. Note `SESSION_ARMOR_LAST_ACTIVE_RESOLUTION`
too: a value above 0 makes the idle timeout that much less exact.

**7.1.2 (level 2): document how many sessions an account may have and what
happens at the limit.** `SESSION_ARMOR_MAX_SESSIONS` and
`SESSION_ARMOR_SESSION_LIMIT_ACTION` (`"evict_oldest"` or `"refuse"`) are the
values, with a session registry (*1.3*). The limit is checked at sign-in and
is not exact under simultaneous sign-ins; say so in what you document. See
[session records](sessions.md#limiting-concurrent-sessions).

**7.1.3 (level 2): document the systems that manage sessions in a federated
setup, and how their lifetimes and terminations are coordinated.** The list of
systems is yours. What to write about termination, where you serve a receiver
(*1.3*): which provider can end sessions here, with which of the three
protocols, and what each signal ends. The tables in
[sign-outs an identity provider orders](identity-provider.md) are a basis.

## V7.2 Fundamental session management

**7.2.1 (level 1): verify sessions on a trusted backend.** Covered. Every
check runs in your server process, on every request that is not exempt: state
integrity, binding, timeouts, claim binding, revocation and, with a registry,
that the session's record still exists. The client holds nothing it can use to
pass a check. Keep `exempt_paths` short: an exempt path is not verified.

**7.2.2 (level 1): tokens are generated dynamically, not static secrets.** This
is your framework's session cookie. SessionArmor issues no token.

**7.2.3 (level 1): reference tokens are unique, random and at least 128 bits.**
Also your framework: Django's session key, or your session store's. With one of
SessionArmor's [session engines](session-keys.md) the server stores a hash of
that key and not the token itself (*1.3*). For reference, the identifier
SessionArmor derives for audit and session records comes from a 256-bit random
nonce, but it is not what the browser presents.

**7.2.4 (level 1): a new token at authentication and re-authentication, and the
old one ends.** With Django, `establish()` cycles the session key and replaces
the security state, and `record_authentication()` cycles the key when a method
is proven later in the session (*1.3*); connect `establish_on_login` and set
`SESSION_ARMOR_REQUIRE_ESTABLISH = True` so that no sign-in path skips it. With
a session held in a signed cookie (Starlette's and Flask's default sessions,
Django's `signed_cookies` backend) the browser gets a new cookie, but the old
one stays cryptographically valid until it times out unless a registry or
`get_sessions_valid_after()` ends it. See 7.4.1.

## V7.3 Session timeout

**7.3.1 (level 2): an inactivity timeout.** Covered: `idle_timeout`. An idle
session ends with `idle_timeout`, is audited as `session.terminated`, and the
user must sign in again. If your pages send requests by themselves, name their
paths (`passive_paths`, *1.3*), or a session does not become idle while a page is
open. What [counts as activity](timeouts.md) belongs in the document that 7.1.1
asks for.

**7.3.2 (level 2): an absolute maximum lifetime.** Covered: `absolute_timeout`,
counted from when the session was established and not extended by activity.
`establish()` at a new sign-in starts a new session.

Both are enforced on the server from times covered by the state MAC. A session
whose stored times were changed ends with `state_integrity_failure`.

## V7.4 Session termination

**7.4.1 (level 1): after logout or expiry the session cannot be used.**

- Server-side sessions (Django's database, cache or file backends): the
  framework's logout deletes the session, and SessionArmor flushes it on every
  violation and timeout.
- Cookie-held sessions cannot be deleted on the server. Use one of the two
  mechanisms the standard names: a session registry, where a session is valid
  only while its record exists (connect `forget_on_logout`; with the engine,
  call `sign_out()`), or a per-user cut-off with `get_sessions_valid_after()`.
  With a registry, a session that a view drops without signing it out ends as
  well (*1.3*). `manage.py check --deploy` reports `session_armor.W014` when a
  signed-cookie deployment has neither.
- A WebSocket or an event stream that is open when the session ends goes on
  unless it is closed. `recheck_interval` does that (*1.3*;
  `SESSION_ARMOR_RECHECK_INTERVAL` in Django); see
  [Connections that stay open](connections.md).

**7.4.2 (level 1): end all sessions when an account is disabled or deleted.**
SessionArmor provides the call and your account code makes it:
`sessions.end_all_sessions(user)` with a registry, or store a time that
`get_sessions_valid_after(user)` returns. Nothing ends sessions by itself when
you set `is_active = False`; Django's own authentication backend then stops
returning the user (`ModelBackend` does this), which signs them out of Django
but is not this package's doing, and does not happen with every backend.
Where accounts are kept at an identity provider that sends security events or
Global Token Revocation, a
[receiver](identity-provider.md) ends the sessions when the provider disables
the account (*1.3*).

**7.4.3 (level 2): after a change of an authentication factor, offer to end the
other sessions.** `sessions.end_other_sessions(request)` keeps the session
that made the change and ends the rest (*1.3*). The offer is a control on your
page. `sessions.credential_changed(request)` does the same without an offer
and names the credential in the audit event, and the django-allauth bridge
calls it for a changed, set or reset password (*new after 1.2*).

**7.4.4 (level 2): logout is visible on every signed-in page.** Yours.

**7.4.5 (level 2): administrators can end the sessions of one user or of all
users.** With the database registry (*1.3*): deleting a session record in the
Django admin ends that session and writes a `session.ended` audit event, and
`sessions.end_all_sessions(user)` ends one user's. To end every user's
sessions, replace the state key without listing the old one in
`SESSION_ARMOR_STATE_KEY_FALLBACKS`: every session then fails its integrity
check on its next request.

## V7.5 Defenses against session abuse

**7.5.1 (level 2): full re-authentication before changing attributes that
affect authentication or recovery.** `require_trusted_session(max_age=...)`
refuses a view unless the sign-in is recent, and
`require_trusted_session(authentication_methods=..., max_authentication_age=...)`
unless the named methods were proven recently (*1.3*). The refused user is
sent to your sign-in or step-up page; verifying the password or code there is
yours, followed by `establish()` or `record_authentication()`. Put the
requirement on every view that changes an email address, a phone number, a
password or an MFA setting. See [step-up authentication](step-up.md).

**7.5.2 (level 2): users can view their sessions and, after re-authenticating
with at least one factor, end any or all of them.** `sessions.session_records()`,
`end_session()`, `end_other_sessions()` and `end_all_sessions()` with a
registry (*1.3*). The functions take the user from the request, so a user
reaches only their own sessions. The re-authentication is not automatic: put
`require_trusted_session(max_age=...)` on the views that end sessions, as
[the example](sessions.md#an-active-sessions-page) says.

**7.5.3 (level 3): further authentication before highly sensitive
operations.** The same mechanism as 7.5.1 (*1.3*): record the method when your
view has verified it, and require it, with a maximum age, on the operation.
With AccessGate,
`SessionAssurancePolicy(required_authentication_methods=..., max_authentication_age=...)`
makes it part of the authorization decision, and the denial carries a
challenge that tells the client to step up. SessionArmor records that your
application says a method was proven; it does not verify codes or passkeys.

## V7.6 Federated re-authentication

**7.6.1 (level 2): session lifetime and termination between the relying party
and the identity provider behave as documented.** Partly covered. Termination:
a [receiver](identity-provider.md) ends the sessions here when the provider
sends a back-channel logout, a security event or a Global Token Revocation
(*1.3*). A provider that sends none of them, or a message that is lost, ends
nothing. Lifetime: the absolute timeout bounds how long a session outlives the
provider's, and `get_critical_claims()` ends a session when a claim you bind
(a tenant, an authentication time) changes. Sending the user back to the
provider when its authentication is too old is yours.

**7.6.2 (level 2): a session is created only with the user's consent or an
explicit action.** Not covered. It concerns your sign-in flow.

## WebSockets (V4.4)

Section V4.4 of
[chapter V4](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x13-V4-API-and-Web-Service.md)
is about the WebSockets of an application:

| Requirement | Level | SessionArmor |
| --- | --- | --- |
| 4.4.1 Every WebSocket uses TLS | 1 | Your server's: SessionArmor does not refuse `ws://` |
| 4.4.2 The `Origin` of a handshake is compared with a list of allowed ones | 2 | [Covered](connections.md#whose-pages-may-open-a-websocket) (*1.3*): the list is the site itself and `websocket_origins`, or `CSRF_TRUSTED_ORIGINS` in Django with the [middleware for WebSockets](connections.md#websockets-in-django). Flask-SocketIO has a list of its own |
| 4.4.3 Where the application's sessions cannot be used, dedicated tokens keep the rules for sessions | 2 | Not needed where it verifies the handshake: that is done with the session of the user's requests |
| 4.4.4 Such a token is obtained or validated through the HTTPS session | 2 | The same |

That a WebSocket ends with its session is part of 7.4.1, above.

## The audit log (V16)

[Chapter V16](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)
is about the logs of the whole application. These of its requirements, all of
level 2, concern what SessionArmor writes about sessions (*1.3*):

| Requirement | SessionArmor |
| --- | --- |
| 16.2.1 Entries say when, where, who and what | Each event names the user, the session, a pseudonym of the client's address and, in Django, the request. The time is your log formatter's to write; the [OCSF and ECS formatters](siem.md) write it |
| 16.2.2 Clocks agree, and times are in UTC or say their offset | The OCSF and ECS formatters write UTC. Keeping the clocks right is yours |
| 16.3.1 Every authentication is logged, whether it succeeded or not | Covers what reaches it: a sign-in that got a session, with the methods your code names, one that was refused a session, and a method proven later. A wrong password or code does not: your sign-in logs it |
| 16.4.1 Logged data is encoded against log injection | An event is one line of ASCII JSON, without control characters or terminal sequences in its values |
| 16.4.2 Logs are protected and cannot be modified | With a [signing key](../README.md#tamper-evident-audit-events), changed and forged events are found, and missing ones unless they were the last. Who may read or delete the logs is yours |

The [table of events](sessions.md#audit-events) says what is written when.

## What a verifier should also read

- [Security model](security-model.md): the limits of binding. A fingerprint is
  not device identity, and a copied cookie replayed from a similar client may
  not be noticed.
- [Threat model](THREAT_MODEL.md) and [security assurance](SECURITY_ASSURANCE.md):
  each control with the code and tests behind it.
- ASVS chapters V6 (authentication) and V3 (web frontend, including cookie
  attributes) are outside this package. `manage.py check --deploy` reports
  session cookies without `Secure`, `HttpOnly` or `SameSite`
  (`session_armor.W010` to `W012`), which those chapters ask for.
