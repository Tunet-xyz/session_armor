# SessionArmor threat model

This threat model covers the SessionArmor package at a specific source
revision. It is not a system accreditation and must be combined with the host
application's identity, data, deployment, and operational threat models.

## Security objective

For every non-exempt authenticated request, SessionArmor must either establish
fresh, subject-bound session evidence or stop the request and flush the session.
It must not turn malformed state, extension failure, proxy ambiguity, or cache
corruption into an authenticated pass-through.

## Assets and trust boundaries

- Django's authenticated user, session identifier, cookie, and server-side
  session record are security assets.
- Socket peer and HTTP headers cross an untrusted network boundary. A forwarded
  chain becomes trusted only after the configured proxy count and every trusted
  hop match explicit CIDRs.
- User/identity hooks, gate checks, audit customizers, session backends, log
  handlers, and clocks are application-controlled extension boundaries.
- `request.session_assurance` crosses from SessionArmor into authorization. It
  contains no raw fingerprint values, tokens, cookies, or claim collections.

## Threats and controls

| Threat | Package control | Residual responsibility |
| --- | --- | --- |
| Stolen-cookie replay | Keyed continuity factors, absolute/idle expiry, claim binding, session-key rotation, audit events for the beginning and the end of each session | Fingerprints are not device identity; call `establish()` at login and keep cookies secure |
| Middleware is ordered so that it never sees a signed-in user, or a setting is invalid | System checks `session_armor.E001` to `E006` fail `manage.py check` | Install the optional app and run the check in the release pipeline; verify a custom authentication middleware's position by hand |
| Somebody reads the session store: a backup, a replica, a dump, an SQL injection that can only read, a log of queries. With Django's own engines each row's key is a valid cookie | The engines in `adapters/django/backends` store a session under a hash of its key, and a hash that is sent as a cookie opens nothing. If the store has it, that is recorded as `session.store_leaked` at `CRITICAL`; a user can cause that event with the hash of their own cookie, and gains nothing by it. `check --deploy` reports an engine that stores keys (`W027`), an unfinished change (`W028`) and `allauth.usersessions`, which has a table of keys (`W029`) | Choose the engine: Django's is the default. Sign everybody out if the old table got out. Keep no session key in a table or log of your own. Whoever can write to the table can store a session for themselves, and what is in a session is not encrypted |
| Session outlives a credential change or compromise | `get_sessions_valid_after()` terminates every session established before a stored time (`session_revoked`), on any backend | Store the time on password change, recovery and compromise reports |
| One session must be ended without ending the user's others, or a cookie-held session must be ended at all | With a session registry, a session is valid only while its record exists; removing the record refuses the session on any backend (`session_ended`), and a registry that cannot be read refuses the request. A registry requires sessions to be bound at login, so an ended session's cookie is never bound again. A replayed old copy of a cookie cannot remove the live session's record. Ending a user's sessions ends every one there is when the call begins, whatever their requests do at the same moment: a record is never missing while an impersonation starts or ends, and a state-key rotation changes no record. That holds on a store that shows each call what others have stored and removed before it; `session_armor.W026` reports a MySQL or MariaDB isolation level that does not | Keep the store writable by the application only: whoever can delete records signs users out, and whoever can insert one restores a session whose cookie they hold. Turning the registry on signs every user out once. Connect `forget_on_logout`: if the registry fails at sign-out, a copy of a cookie-held session stays valid until it times out, and the failure is logged at `ERROR` |
| A stolen password is used alongside the owner's sessions, or an account is shared | `SESSION_ARMOR_MAX_SESSIONS` ends the least recently seen sessions, or refuses the new sign-in, and audits each ended session | The limit is checked at sign-in and is not exact under simultaneous sign-ins; `"refuse"` lets someone with the password lock the owner out. With no limit, a user's records are still capped at 1,000 |
| Address binding signs out IPv6 users, so operators turn it off | `SESSION_ARMOR_BIND_IPV6_PREFIX` and `SESSION_ARMOR_BIND_IPV4_PREFIX` bind to the client's network; prefixes shorter than /48 and /24 are refused | A copied cookie replayed from the same network is not refused by the address; keep the User-Agent binding and the timeouts |
| User-Agent binding signs users out at every browser update, so operators turn it off | `SESSION_ARMOR_USER_AGENT_BINDING = "stable"` binds to the header without its version numbers; the browser, engine and platform still have to match, and the default stays exact | A copied cookie replayed from the same browser family and platform at another version is not refused by this factor; keep address binding and timeouts |
| Binding is enforced blind, or never enforced because its effect is unknown | A termination names the factors that changed; `SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"` audits each change (`session.binding_changed`) without ending the session, publishes evidence with no binding factors, and warns at `check --deploy` (`session_armor.W019`) | Observing stops no copied cookie, and leaves each session bound to its last user: end the sessions that changed before enforcing again. The per-factor digests are a diagnosis outside the state MAC, never decide whether a session is accepted, and show a reader of a signed cookie only how many factors are bound |
| Unbound session bound by the wrong client | `establish()` and the `establish_on_login` receiver bind at login; `SESSION_ARMOR_REQUIRE_ESTABLISH` refuses a session that was never bound | Establish every login path, then turn the setting on |
| State confusion or partial migration | Versioned complete state, strict type/range checks, integrity verified before timestamps are acted on, fail-closed flush | Roll out key and settings changes deliberately; list retired state keys in `SESSION_ARMOR_STATE_KEY_FALLBACKS` so existing sessions survive rotation |
| Digest ambiguity or comparison oracle | Length framing, purpose-separated HMAC-SHA256, constant-time comparison | Keep state keys and the audit pepper secret; drop a key that may have leaked instead of keeping it as a fallback |
| Forwarded-header spoofing | Ignore-by-default policy, exact hop count, CIDR validation, invalid-chain rejection | Set the proxy depth and CIDRs from the real ingress path |
| Client-address header spoofing (`SESSION_ARMOR_CLIENT_IP_HEADER`) | Off by default; the header is read only from the listed networks and must hold exactly one address; a list, a repeated header or a missing one is refused, never replaced by the proxy's address; the header from any other peer is refused; chain headers are refused as its name; it cannot be combined with a depth; with `SESSION_ARMOR_PROXY_SECRET_HEADER`, a request from the listed networks must also carry a secret, compared in constant time and kept out of reprs and logs, and `check --deploy` warns (`W020`) when a header or a forwarded chain is believed from public networks without one, and (`W025`) when the secret's header has a name that Django's error reports would show | A CDN's ranges are shared by its customers: set the proxy secret or close the origin to all but your own CDN configuration, confirm the CDN replaces the header, have the server drop header names with underscores, and do not let the server rewrite the connecting address from `X-Forwarded-For`. A spoofed address defeats IP binding and falsifies the address pseudonym in audit events; it does not defeat the other binding factors |
| Clock rollback/future state | Finite non-negative timestamps and bounded future skew | Keep server clocks synchronized |
| Truthy gate result or stale grant | Typed decisions, only SessionArmor evidence counts as a trusted session, identity/session cache scope, bounded/versioned sticky passes | Use TTL gates, state versions, or `invalidate()` where access can be revoked |
| Audit forgery or evidence overwrite | Structured JSON, recursive sanitation, reserved fields, full request IDs | Protect log transport, storage, access, and retention; redact secrets in custom audit paths |
| A sensitive action is performed with a long-lived or unattended session | `require_trusted_session(max_age=...)` refuses the view unless the session is verified on this request and was established recently, and required bindings are present | Apply it to every sensitive view, connect `establish_on_login`, and pick `max_age` for the action's risk |
| A sensitive action is performed by a session that proved only a weak method, or a session's record of proven methods is forged | The methods a session proved, with times, are recorded only through `establish()` and `record_authentication()`, bound to the session's nonce and the subject with a purpose-separated HMAC, verified with the rest of the state before any timeout, and dropped when the session is established again; an altered, partial or transplanted record ends the session; `record_authentication()` refuses a request whose session is not verified; `require_trusted_session(authentication_methods=..., max_authentication_age=...)` and AccessGate's `SessionAssurancePolicy` refuse a session without the method | Verify each method in your own code before recording it, rate-limit that verification, record only the method that was verified, and choose the methods and ages an action needs. SessionArmor verifies no method and ranks none |
| Support staff acting as a user cannot be told from the user: the audit log blames the user, a new session passes a recent-sign-in check, and the access never ends | An impersonated session names the actor, the reason and its deadline in state the state MAC covers, so removing or adding the marker ends the session; `establish()` refuses an impersonated session, and a switch that does not complete ends the session instead of leaving one without the marker. Impersonation requires `SESSION_ARMOR_REQUIRE_ESTABLISH`, so a session without state is never bound on first use. Evidence names the actor and carries no authentication methods; step-up requirements about the user's own authentication are not met; the session ends after `SESSION_ARMOR_IMPERSONATION_LIFETIME` and never outlives the actor's own; it cannot impersonate further; starting, ending, failing and terminating one are audited with the actor | The application decides who may impersonate whom and whether the user is told; SessionArmor makes neither decision. The actor sees what the user sees. Without a registry, an impersonated session in a signed cookie cannot be ended before its deadline |
| The identity provider ends a user's session (a sign-out, a disabled account, a takeover) and the session here lives on | `establish(provider=...)` records which sign-in a session comes from, and a receiver ends the sessions that a provider's back-channel logout, security event or Global Token Revocation names. A sign-in under way at that moment is refused or ended, whichever of the message and the session is stored first, and an ID token from before the message never starts a session after it, however long the token itself is valid. What could not be done is answered as a failure and logged at `ERROR`, never as done | The provider has to send the message and it has to arrive: keep an absolute timeout you would accept without it. Alert on the `ERROR` lines. End what else is yours (refresh tokens, API keys) in `on_signal` |
| Someone signs users out with a forged, copied or misdirected message of an identity provider | A message counts only with a token that `verify` accepts and whose type, issuer, audience, time of issue, identifier and content are those of its protocol; one that is expired, unsigned (`none`) or has critical headers unknown here is refused. It ends sessions and does nothing else, and only those of sign-ins from before it by the provider's own clock, so a copy ends nothing new. A revocation token is accepted once, whatever the answer was. No more than 64 KiB of a request are read | `verify` is yours: pin the algorithms and take the keys only from the provider's address, as the recipe in the [guide](identity-provider.md) does. `find_users` must return only users this provider speaks for, or one customer's provider can sign out another's users. Rate-limit the endpoint |
| Nobody can tell afterwards when a stolen session began, what was done in it, or that it ended | `session.established`, `session.refused`, `session.ended` and `session.terminated` name a session by the same `sid`, which Django's request events carry too. What a rolled-back transaction took back is not reported as done: a session that lives on has no end in the log, and one that no browser was given has no beginning | Keep the log for as long as an investigation may need it, away from the host. On an exempt path only `forget_on_logout` tells of a sign-out. A session nobody uses again has no end in the log: it is over after its idle timeout |
| A view drops a session without signing it out (it clears the session, or signs somebody else in), and a copy of a cookie-held one goes on working | With a registry, an adapter compares the sessions a request was served on with the one it leaves behind, and removes the record of each that is gone; in Django also when the transaction that had removed it was rolled back | It does not look on an exempt path. In Flask, Starlette and an adapter of your own, use a registry that does not write in the view's transaction |
| A page of another site opens a WebSocket as whoever is signed in and reads what comes, or a stolen cookie that every page refuses opens one | A handshake is verified as a request is, and refused, for visitors too, if its `Origin` is neither the site itself nor one of the `websocket_origins`. In Django `SessionSecurityWebSocketMiddleware` does that, with `CSRF_TRUSTED_ORIGINS` and on exempt paths as well. The refusal of a user who is signed in is audited, with the site that asked | In Django nothing in `MIDDLEWARE` runs for a WebSocket: put the middleware around the router in `asgi.py`. A client that sends no `Origin` is no browser and passes that rule, not the others. List only sites you trust with your users' data. In FastAPI, Starlette and Flask nobody asks on exempt paths. Keep the session cookie `SameSite` as well |
| A screen that its user has left stays signed in, because the page on it polls or reconnects | A request to one of the `passive_paths` (`SESSION_ARMOR_PASSIVE_PATHS` in Django) and a WebSocket handshake are verified and do not count as activity, nor does the request of an `EventSource` with `recheck_interval`. Only the server's configuration says which requests these are: a header for it would let whoever has a stolen cookie use a session that its user's list of sessions shows as not used | Name the paths: SessionArmor cannot tell what a page asks for by itself. Somebody who has the cookie can be active; that is what the binding and the absolute timeout are for. A stolen cookie that is used for passive requests alone is not seen in `last_seen_at`, and dies with the idle timeout |
| A WebSocket or an event stream goes on after its session has ended: the user signed out, was signed out, or has gone home | With `recheck_interval` (`SESSION_ARMOR_RECHECK_INTERVAL` in Django), the session behind each open connection is verified again at that interval, when it times out, and at once when the same process ends it, and the connection is closed when the session is over. An open connection and what is sent over it never count as activity. A check that fails twice in a row closes the connection too | It is off by default, and needs a registry to notice that a session was ended. Tell the other processes with `recheck_connections()` where the interval is too long. Decide about each message with an authorization layer |
| Audit events altered, removed, forged or copied after they were written | With `SESSION_ARMOR_AUDIT_SIGNING_KEY`, each event carries a per-process chain, a sequence number and an HMAC; `verify_audit_log()` reports invalid, unsigned, missing and replayed events | Keep the key from whoever can edit the logs, ship logs off the host promptly (a chain's end cannot be proven), and run the verifier where logs are collected. In an event translated to OCSF or ECS the seal covers the line it holds, not the fields made from it |
| Authorization/session confusion | Versioned assurance schema, one subject identifier for state, evidence, gates and audit, ordered evidence timeline, exact subject match, freshness policy, deny-only boundary | Let an authorization layer such as AccessGate make every grant |
| Checks skipped by request shape | Authentication read from `is_authenticated` alone, never the user object's truth value; exemptions matched on the routed path, by segment, never for a path with `.` or `..` segments | Keep `exempt_paths` minimal |

## Required invariants

1. A non-exempt authenticated request either receives fresh, subject-bound
   evidence or is stopped and its session flushed.
2. Malformed state, extension failure, proxy ambiguity, and cache corruption
   never produce an authenticated pass-through.
3. By default, a gate whose check raises rejects the request; it never passes
   it.
4. A cached gate decision applies only to the identity and session it was
   computed for.
5. `request.session_assurance` never contains raw fingerprint values, tokens,
   cookies, or claim collections.
6. Session evidence never grants authorization by itself.
7. Evidence names an authentication method only if the application recorded
   it for this session and subject, and never with a time outside the session.
8. A session someone uses in a user's place says so in its evidence for as
   long as it lasts, never carries an authentication method, and ends no later
   than the deadline it was given.
9. A message of an identity provider can only end sessions, and none of a
   sign-in from more than five seconds after it. No sign-in from before it
   starts a session afterwards.
10. With a registry, a session whose end is in the audit log is refused from
    then on, unless the registry failed to remove its record, which is logged
    at `ERROR`. No session ends there twice.
11. With an engine that stores session keys as hashes, nothing that the engine
    wrote to the table or the cache opens a session, and neither does the query
    that wrote it. While `SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS` is on, that
    does not hold for the queries, nor for sessions from before the engine.

## Out of scope

SessionArmor does not verify the signatures of an identity provider's tokens
(the application's `verify` does), implement MFA, authorize objects, secure
TLS or cookies, guarantee durable log delivery, or replace application
incident response. Django itself, authentication-provider token validation,
edge configuration, object authorization policies, SIEM durability, and
production secret rotation are dependencies of a deployment, not package
controls.

## Residual risks

- Fingerprint continuity is not device identity. An attacker with a valid
  cookie and matching observable factors can still replay it.
- With `SESSION_ARMOR_REQUIRE_ESTABLISH` off (the default), unless the login
  view calls `establish()`, the first authenticated request after login binds
  the session, whichever client sends it. With a stateless backend such as
  signed cookies, the login cookie stays unbound until it expires. Turning the
  setting on removes this risk: an unestablished session is terminated.
- IP binding can reject legitimate mobile or privacy-network changes.
- The Starlette and Flask adapters usually run over a cookie-backed session.
  Terminating one clears the browser's cookie but cannot recall a copy;
  the binding, the signed timestamps and `sessions_valid_after` limit what a
  copy is worth. A server-side session store removes the risk.
- Without `recheck_interval`, the session of a WebSocket or an event stream is
  verified when it is opened and never again: a connection that stays open
  outlives a later timeout or revocation unless the application closes it. With
  it, a session that ended in another process goes on in an open connection for
  up to that interval, and about twice as long while its store cannot be asked.
  Under WSGI a stream ends when it next has something to send, and not before.
- The Starlette and Flask adapters verify only requests whose
  `identity_resolver` names a user. A resolver that returns `None` for a
  signed-in user leaves that request unverified; its evidence says
  `unauthenticated`, so an AccessGate `SessionAssurancePolicy` still denies.
- An identity provider's message that never arrives ends nothing, and nobody
  here can notice that it is missing.
- The token of a Global Token Revocation is a bearer token whose signature does
  not cover the user named beside it. Whoever takes one off the wire before it
  is used can name another user with it, and two requests with one token in the
  same instant can both be accepted.
- The digests of the provider's user and session in a session record are not
  keyed, so that they stay the same across servers and state keys. Someone who
  reads the store and knows a user's identifier at the provider can find that
  user's records; the record names the application's own subject anyway.
- AccessGate remains the authorization boundary; SessionArmor evidence is a
  prerequisite, not a grant.

## Review triggers

Review this model for every change to the session state format, fingerprint
factors, proxy handling, timestamp validation, gate caching, audit fields, the
assurance schema, or the AccessGate bridge, and for every new extension hook or
setting. Record newly accepted residual risks before merge.
