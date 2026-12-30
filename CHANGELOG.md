# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Python 3.14 is supported, the free-threaded build included: the test suite
  runs on both.
- `SESSION_ARMOR_CLEAR_SITE_DATA` (`clear_site_data=` on the Starlette and
  Flask adapters): a `Clear-Site-Data` header, such as `"cache", "storage"`,
  on the response that signs a user out and on the response that ends a
  terminated session, so a shared browser does not keep the session's cached
  pages and stored data. Off by default. See `docs/sessions.md`.
- Impersonation: support staff can use a session in a user's place without
  becoming indistinguishable from the user. `sessions.impersonate(request,
  user, reason=...)` and `sessions.end_impersonation(request, actor)` (Django,
  around your own login), `SessionGuard.impersonate()` and
  `end_impersonation()`, and helpers for Flask, FastAPI and Starlette. The
  session that results is the user's, with the actor, the reason and a
  deadline in state that the state MAC covers. Evidence names the actor
  (`SessionAssurance.impersonator`, `impersonated`,
  `impersonation_expires_at`) and carries no authentication methods. It ends
  after `SESSION_ARMOR_IMPERSONATION_LIFETIME` seconds (900 by default) with
  the new termination reason `impersonation_expired`, never outlives the
  actor's own session, cannot impersonate further, and returns to the actor's
  session with its original start time and authentication record. With a
  registry it lives on the actor's record and takes no place among the user's
  sessions. `session.impersonation_started` and `session.impersonation_ended`
  are audited with the actor and the reason, and a switch that does not
  complete ends the session and is audited as
  `session.impersonation_failed`. Impersonation requires
  `SESSION_ARMOR_REQUIRE_ESTABLISH = True` (`require_establish=True`), and
  `establish()` refuses an impersonated session, so a second sign-in cannot
  turn one into an ordinary session of the user, including when Django's
  `login()` flushes the session first. The session ends with its actor: it
  is terminated when the actor is revoked, deactivated or removed
  (`get_impersonator()`), and the lifetime is never configured above a day.
  It also ends with the user's own sessions: `end_all_sessions(user)`,
  `credential_changed()` and `end_other_sessions()` sign out whoever is
  impersonating that user (`end_impersonations=False` leaves them), and the
  `session.ended` event counts those still running as `impersonations` and
  names who asked as `actor` when that was an impersonated session.
  `AuditMiddleware` adds `actor` to `request.completed` and `request.failed`
  of a request made through an impersonated session, also on an exempt path
  and when the session was refused or ended during the request. A
  `before_log` hook cannot change it, and a custom field of that name is
  left out of those events with a warning; on any other request `actor`
  remains a field name of the application's. No identity may have a subject
  that begins with `session-armor:`.
  SessionArmor does not decide who may impersonate whom. See
  `docs/impersonation.md`.
- Audit events in the schemas a SIEM reads. `session_armor.siem.OCSFFormatter`
  writes them as events of the Open Cybersecurity Schema Framework 1.10.0 and
  `ECSFormatter` as documents of the Elastic Common Schema 9.5.0. Both are
  `logging` formatters without dependencies; `to_ocsf()` and `to_ecs()`
  translate stored lines. A field that the schema has no place for keeps its
  name under `unmapped` or `session_armor`, and a line that cannot be read
  becomes an event that says so. Sealed events verify in either form. See
  `docs/siem.md`, which also has rules to start with.
- The audit log has the beginning and the end of every session, in Django,
  Flask, FastAPI and Starlette, with or without a registry.
  `session.established` is written when a user signs in, with the
  authentication methods and the identity provider if the sign-in names them,
  and with `first_use` for a session that a request bound and no login: that
  is how to find a login that `SESSION_ARMOR_REQUIRE_ESTABLISH = True` would
  lock out. `session.refused` is a sign-in that got no session, because of the
  session limit or because the identity provider had ended it.
  `session.ended` says why a session ended when somebody wanted it to:
  `signed_out`, `replaced` by another sign-in, `ended_on_request`,
  `session_limit`, `credential_changed` or `identity_provider`. All of them,
  and `session.terminated`, name the session as `sid`, and in Django the
  request as `rid`; several sessions that ended at once are named as `sids`.
  Events of sessions that were ended through the registry are written when the
  database transaction has committed, and not at all when it is rolled back,
  which brings the sessions back. In Django a sign-in is written when the view
  has answered: one that was established twice is one event, and one whose view
  failed is none. See "Audit events" in `docs/sessions.md`.
- Open connections end with their session. A WebSocket or an event stream was
  verified when it was opened, and went on after the user had signed out. With
  `recheck_interval=20` on the Starlette adapter's `SessionArmorMiddleware` its
  session is looked at again every 20 seconds, at the moment it times out, and
  at once when the same process ends it, and the connection is closed when the
  session is over: a WebSocket with code 3000, an event stream by ending the
  response. The application sees a client that has left and needs no code for
  it. An open connection never counts as activity of its user. Other responses
  are finished; `live_media_types` names those that have no end of their own.
  Each connection that is closed is audited as `session.connection_closed`.
  For other frameworks `SessionGuard.recheck()` looks at the session of an open
  connection without changing anything, and
  `SessionGuard.recheck_connections(subject)` has the watched connections of a
  user looked at now, when another process ended the session. In Django
  `SESSION_ARMOR_RECHECK_INTERVAL = 20` does it for the event streams that views
  return, and `SESSION_ARMOR_LIVE_MEDIA_TYPES` names what else has no end. Each
  look reads the session and the user again, so a user who was deactivated or
  has a new password loses the stream too. `sessions.recheck_connections(user)`
  has them looked at now, and the middleware's `reload_user(request)` can be
  overridden for users that something other than Django's `login()` signs in.
  `FlaskSessionArmor` has `recheck_interval` and `live_media_types` for event
  streams. A WebSocket in Flask is a loop of the application's, which asks with
  the new `armor.recheck()`, and so do the handlers of Flask-SocketIO, for which
  nothing verified the session. When a WebSocket in Flask ends, an extension
  that keeps sessions on the server stores the session as it was at the
  handshake: SessionArmor sees to it that one which was signed out meanwhile
  does not come back that way. Off by default. See `docs/connections.md`.
- Requests that a page sends by itself do not keep its session alive. A page that
  asks for news every minute did, for as long as it was open, so its session
  never timed out for want of activity. `passive_paths=("/unread",)` on the
  Starlette and Flask adapters and `SESSION_ARMOR_PASSIVE_PATHS` in Django name
  such paths. Their requests are verified like all others, and leave the time of
  the last activity as it is, in the session and in its registry record. In
  Django `SessionSecurityMiddleware.is_passive(request)` can be overridden, and
  with the engine it is `SessionGuard.evaluate(..., passive=True)`. With
  `recheck_interval` the requests of an `EventSource` are no activity either: a
  browser repeats them by itself. A request that only looks like one, and gets
  something other than an event stream, is. `check --deploy` warns
  (`session_armor.W030`) when `SESSION_SAVE_EVERY_REQUEST` is `True` with them:
  the answer to a slow one then undoes what the user did meanwhile. See
  `docs/timeouts.md`.
- A page can ask how long its session lasts. With `status_path="/session"`
  (`SESSION_ARMOR_STATUS_PATH`) the middleware answers there with the seconds
  until each of the two timeouts, or that nobody is signed in. To ask is no
  activity; a `POST` says that the user is there. The guide has a script that
  keeps whoever works in a page signed in, warns whoever does not two minutes
  before the end, as WCAG 2.2 asks for, and goes to the login page when the
  session is over, and another one that opens a WebSocket or an `EventSource`
  again. `SessionGuard.time_left(assurance)` and
  `sessions.time_left(request)` (Django) return the same as `TimeLeft`.
- WebSockets of a Django site are verified like its requests. Nothing in
  `MIDDLEWARE` runs for a WebSocket, and the stack that Channels brings asks
  nothing about the session, so a stolen cookie that every page refuses opened
  one. `SessionSecurityWebSocketMiddleware` in
  `session_armor.adapters.django.websockets` goes around the router in
  `asgi.py`, in place of `AuthMiddlewareStack` and
  `AllowedHostsOriginValidator`. It refuses a handshake when nobody is signed
  in (`allow_anonymous=True` lets visitors through), when the session has timed
  out, was ended or is used by another client, and when a page of another site
  asks: the `Origin` header has to be this site or in `CSRF_TRUSTED_ORIGINS`.
  With `SESSION_ARMOR_RECHECK_INTERVAL` the WebSocket is closed when its session
  is over, and the consumer's `disconnect()` is called. A handshake that is
  refused to a user who is signed in is audited as `session.connection_refused`.
  `manage.py check --deploy` names the consumers that Channels gives a session
  without it (`session_armor.W031`), and imports `ASGI_APPLICATION` for that.
- A page of another site gets no WebSocket. Browsers let it open one with the
  cookies of whoever looks at it, unless `SameSite` holds them back, and read
  what comes; CORS does not apply. `SessionArmorMiddleware` (FastAPI, Starlette)
  and `FlaskSessionArmor` refuse a handshake whose `Origin` header is neither of
  this site nor in `websocket_origins`, which takes origins such as
  `"https://app.example.com"` and `"https://*.example.com"`; `None` turns the
  check off, and on `exempt_paths` nobody asks. The log says which site was
  refused and what the server takes its own for. A refused handshake is audited
  as `session.connection_refused` once in ten minutes, and ends no session: that
  is for the next request. For other frameworks there is
  `SessionGuard.evaluate_handshake()`. See `docs/connections.md`.
- Django session engines that do not store session keys.
  `session_armor.adapters.django.backends.db`, `.cached_db` and `.cache` are
  Django's engines of the same name, except that they store a session under a
  hash of its key. The key is what the cookie holds, so with Django's own
  engines whoever reads the session table, a backup of it or a log of its
  queries has the cookie of everybody who is signed in. There is nothing to
  migrate. Everybody signs in again once; or the sessions go on, with
  `SESSION_ARMOR_ACCEPT_PLAIN_SESSION_KEYS = True` until
  `manage.py hash_session_keys` has converted them. Code that looks for session
  keys in the table has to change: it has `stored_name(key)`, and
  `SessionStore(row.session_key)` raises `SuspiciousSession` instead of passing
  for an empty session. When somebody sends a hash that is in the store as a
  cookie, they have read the store, and `session.store_leaked` is audited at
  `CRITICAL`. See `docs/session-keys.md`.
- `manage.py check --deploy` warns about an engine that stores session keys,
  Django's default one included (`session_armor.W027`), about a change to
  another that is not finished (`W028`), and about `allauth.usersessions` next
  to an engine that stores none, because that app has a table with every key
  (`W029`). A pipeline that runs the command with `--fail-level WARNING` stops
  at W027 until you change the engine or silence the check.
- A session that a view drops without signing it out, because it clears the
  session or signs somebody else in, ends when the request is answered: its
  registry record is removed, so a copy of its cookie is refused, and the audit
  log says so. In every adapter; a path in `exempt_paths` is left alone.
- MCP reference recipes `follow_a_session`, which reads one session's story out
  of the audit log, and `store_no_session_keys`, workflows
  `investigate_a_session` and `stop_storing_session_keys`, and the entries
  `sessionEvents` and `sessionEngines` of the public API resource.
- Sign-outs an identity provider orders. `session_armor.identity_provider` has
  a receiver for each way a provider says that a user's session is over:
  `BackChannelLogout` (OpenID Connect; Keycloak, Auth0 and others),
  `SecurityEvents` (CAEP and RISC events pushed as RFC 8935 describes; Okta,
  Google) and `GlobalTokenRevocation` (Okta's Universal Logout). Each checks
  the message as its specification asks and ends the sessions it names.
  `establish(..., provider=ProviderSession.from_id_token(claims))` records
  which sign-in a session came from, in every adapter; with django-allauth,
  `connect()` does it. `signal_view()` (Django, Flask) and
  `signal_endpoint()` (FastAPI, Starlette) serve a receiver. A signal ends
  only sessions of sign-ins from before it, so a late or repeated one signs
  nobody out who has signed in since, and a sign-in it overtakes is refused
  with `ProviderSessionEnded`. So is one whose ID token is older than the
  absolute timeout or a day: nobody could tell any more whether the provider
  has ended it. `end_provider_sessions()` is for a sign-out you
  learn of in another way. Audited as `session.provider_signal`, and as
  `session.ended` with the reason `identity_provider`. The function that
  checks the signature is the application's: the guide has one for PyJWT,
  which the test suite runs against forged tokens. It needs a session
  registry; the database registry gets three columns, so run
  `manage.py migrate` before the new code serves requests, and a registry of
  your own needs one more method, `provider_records()`. See
  `docs/identity-provider.md`.
- `sessions.establish()` (Django) binds the session in a login view without
  building the middleware by hand.
- `StepUpRequirement` and every `require_trusted_session` take
  `allow_impersonation`. By default an impersonated session meets no
  requirement about how or when the user authenticated (`max_age`,
  `authentication_methods`, `max_authentication_age`); `False` refuses it
  whatever else is asked, and `True` judges it like any session. The new
  reason is `impersonation_not_allowed`. A user's own session is judged as
  before.
- `session_armor.testing.trusted_assurance(impersonator=...)` builds the
  evidence of an impersonated session for tests.
- A changed credential ends the user's other sessions.
  `sessions.credential_changed(request, credential="password")` (Django) and
  `SessionGuard.credential_changed(subject, keep=...)` end every other
  session of the user, keep the one that made the change with a new key, and
  write a `session.ended` audit event with the reason `credential_changed`
  and the credential's name. From a signed-out browser, as after a password
  reset, every session ends. The django-allauth bridge's `connect()` now does
  this when allauth announces a password that was changed, set or reset, and
  for second factors with `end_other_sessions_on=[..., "mfa_added",
  "mfa_removed"]`; `end_other_sessions_on=()` turns it off. It needs a
  session registry and does nothing without one.
- NIST SP 800-63B-4: `docs/nist-800-63b.md` lines up the publication's session
  requirements with what SessionArmor does and what stays with the
  application. `SESSION_ARMOR_NIST_AAL = 1`, `2` or `3` makes
  `manage.py check --deploy` report a timeout longer than that level's limit
  (`session_armor.W021`), a session cookie without the `__Host-` prefix
  (`W022`), a cookie that outlives the session (`W023`) and session data held
  in a signed cookie (`W024`); an invalid value is `session_armor.E007`. The
  setting is off by default and changes nothing at run time.
  `session_armor.nist.timeout_findings()` makes the timeout comparison for
  any framework.
- `SessionGuard`, the session checks as a framework-neutral engine: binding to
  the client and the user's critical claims, idle and absolute timeouts,
  server-side revocation, key rotation, and a `session.terminated` audit event
  for each violation. `SessionArmorConfig` validates its options when it is
  created. The engine and the Django middleware accept each other's session
  state when they share a key.
- `session_armor.adapters.starlette` for FastAPI and Starlette:
  `SessionArmorMiddleware`, `establish_session()` for the login route, and the
  `require_trusted_session()` dependency for sensitive routes ("sudo mode").
  WebSocket handshakes are verified and accepted only for a session that was
  already bound. Install `SessionArmor[fastapi]` or `SessionArmor[starlette]`.
- `session_armor.adapters.flask`: `FlaskSessionArmor`, which verifies the
  session ahead of every other `before_request` function, with `establish()`
  and a `require_trusted_session()` view decorator. Install
  `SessionArmor[flask]`.
- `session_armor.testing`: `trusted_assurance()`, `unverified_assurance()`,
  `attach_assurance()`, `make_test_guard()` and `established_session()` build
  real evidence and session state for tests, now that a test double is not
  accepted as a trusted session.
- `session_armor.adapters.django.testing.force_login()` signs a user in on
  Django's test client and binds the session. Django's own `force_login()` and
  `login()` use a request with no client address, which cannot be bound, so
  with `SESSION_ARMOR_REQUIRE_ESTABLISH` the next request was refused.
- `examples/notes`: a runnable Django project that uses SessionArmor and
  AccessGate together, with a ten-minute walkthrough. The test suite runs it.
- MCP reference recipes `fastapi_sessions`, `flask_sessions` and
  `test_with_real_evidence`, and the framework adapters and test helpers in
  the public API resource.
- Step-up by authentication method. A session records which authentication
  methods it has proven and when, as the application reports them:
  `authentication_methods=` on `establish()` (all adapters), the Django hook
  `SessionSecurityMiddleware.get_authentication_methods()`, and
  `record_authentication()` after a method is proven later
  (`SessionGuard.record_authentication()`,
  `session_armor.adapters.django.sessions.record_authentication()`,
  `session_armor.adapters.starlette.record_authentication()`,
  `FlaskSessionArmor.record_authentication()`). SessionArmor verifies no
  method; it binds the record to the session and user with the state key, and
  a record that was altered or moved ends the session
  (`state_integrity_failure`).
- `SessionAssurance.authentication`, `authentication_methods`,
  `authenticated_at` and `authenticated_with()`.
  `to_authorization_context()` carries the record as `authentication`, a
  mapping of method to time; the schema is still `session-armor.assurance/v1`.
- `StepUpRequirement(authentication_methods=..., max_authentication_age=...)`
  and the same arguments on every `require_trusted_session`, with the new
  reasons `authentication_method_required` and
  `recent_authentication_required`. The Django decorator takes `step_up_url`,
  where a signed-in user is sent to prove the method.
- A `session.authentication_recorded` audit event, sealed when an audit
  signing key is set.
- `SESSION_ARMOR_USER_AGENT_BINDING = "stable"` (`user_agent_binding` on
  `SessionArmorConfig`) binds a session to the User-Agent without its version
  numbers, so a browser or operating-system update no longer ends the session;
  another browser, platform or kind of device still does. The default stays
  `"exact"`. Sessions bound to the exact header are accepted from it and
  re-bound, so the change signs nobody out once every instance has it.
- `session_armor.adapters.django.allauth` (install `SessionArmor[allauth]`):
  authentication methods from django-allauth with no application code.
  `AllauthSessionSecurityMiddleware` reads the steps allauth recorded for a
  login (`pwd`, `otp`, `webauthn`, `recovery_code`, `code`, `social`), and
  `connect()` establishes every login with them and records a
  re-authentication through allauth's views when it happens. A code sent by
  e-mail or SMS is recorded as `code`, never as `otp`. See "With
  django-allauth" in `docs/step-up.md`. Methods are read only from a django-allauth
  release that ties its authentication records to a user (65.21 or later,
  which needs Python 3.11); with an older one the bridge reads none and logs a
  warning.
- `SESSION_ARMOR_CLIENT_IP_HEADER` (`client_ip_header` on `SessionArmorConfig`)
  names a header in which a CDN writes the one client address, such as
  `CF-Connecting-IP`, as an alternative to counting `X-Forwarded-For` hops.
  It is read only when the connecting address is inside
  `SESSION_ARMOR_TRUSTED_PROXY_CIDRS` and must hold exactly one address: a
  list, a repeated or missing header is refused, as is the header from any
  other address. `X-Forwarded-For` and `Forwarded` are refused as its name,
  as are standard request headers such as `Host`, and it cannot be combined
  with a proxy depth. `ClientContext` gains
  `proxy_client_ip` for adapters of other frameworks. Read "Behind a CDN" in
  `docs/sessions.md` for what the origin must guarantee before you set it.
- `SESSION_ARMOR_PROXY_SECRET_HEADER` and `SESSION_ARMOR_PROXY_SECRETS`
  (`proxy_secret_header` and `proxy_secrets`) name a header in which your CDN
  or proxy sends a secret to the origin. A CDN's addresses are shared by its
  other customers, so the address shows which CDN connected and the secret
  shows that the request came through your configuration. A request from
  `SESSION_ARMOR_TRUSTED_PROXY_CIDRS` without one of the secrets has no
  client address, for a client-address header and for a forwarded chain.
  Values are compared in constant time, several are accepted for rotation,
  and `ClientContext` gains `proxy_secret`. `check --deploy` warns with the
  new `session_armor.W020` when a client address, from a header or from a
  forwarded chain, is believed from public networks without a secret, and
  with `session_armor.W025` when the secret's header has a name that Django's
  error reports would show in clear. Secrets of `None` or `""` count as not
  set.
- `repr(SessionArmorConfig)` no longer shows `state_key`,
  `state_key_fallbacks`, `audit_pepper` or `audit_signing_key`.
- `SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"` (`binding_enforcement`)
  keeps a session whose client changed, writes a `session.binding_changed`
  audit event, re-binds the session and calls `on_binding_change` (a method of
  the Django middleware, an option of the Starlette and Flask adapters;
  `SessionVerdict.binding_changed` and `.changed_factors` with the engine).
  Evidence names no binding factors while observing, and `check --deploy`
  warns with the new `session_armor.W019`.
- A `session.terminated` event for `fingerprint_mismatch` now has a `factors`
  field naming the binding factors that changed, from keyed per-factor digests
  stored with the session (`_sa_factors`), which hold neither a factor's name
  nor its value. The digests decide nothing about whether a session is
  accepted.
- `authentication=` on `session_armor.testing.trusted_assurance()` and
  `authentication_methods=` on `established_session()` and the Django
  `force_login()` helper.
- The audit-log verifier reads JSON logs: `verify_audit_log`,
  `parse_audit_line` and `python -m session_armor.verify_audit` find an event
  in the text of a JSON record, as JSON log formatters, container logs and
  exports of logging services write it, and one that stands on its own as bare
  JSON. Until now every line of such a log was skipped as some other line.
- MCP reference recipe `step_up_by_method`, workflow `step_up_by_method` and
  the `authenticationMethods` entry of the public API resource.
- Session records. With a session registry (`SESSION_ARMOR_REGISTRY`, or
  `SessionGuard(config, registry=...)`), each established session has a
  record, and a session is valid only while its record exists. Users can list
  their sessions and end one (`session_armor.adapters.django.sessions`, or
  `SessionGuard.sessions()`, `end_session()`, `end_other_sessions()`,
  `end_all_sessions()` and `sign_out()`); the ended session's next request is
  refused with the new reason `session_ended`, on any session backend. A
  record holds no cookie, session key, nonce or raw address. Turning the
  registry on signs every user out once; rotating the state key does not, and
  leaves records and session identifiers as they are, provided that the
  retired key stays among the fallbacks for one absolute timeout. Ending a
  user's sessions reaches every one there is, whatever their requests do at
  the same moment, on a store that shows each call what others have stored and
  removed before it. A registry requires sessions to be bound at login
  (`require_establish`).
- `session_armor.adapters.django.registry`: an optional app with a database
  registry (`DatabaseSessionRegistry`, table `session_armor_session`), a
  read-only admin in which deleting a record ends the session, and the
  `prune_session_records` management command. It reads from the database it
  writes to, whatever the router says about reads. `SessionRegistry` is the
  five-method protocol for your own store; `InMemorySessionRegistry` is for
  tests and single-process applications, and deletes its old records itself.
  For other stores, `SessionArmorConfig.record_expires_at(record)` and
  `sessions.record_expires_at(record)` (Django) say when a record may be
  dropped, and `SessionGuard.prune_sessions()` or `prune_session_records`
  deletes the old ones when the registry has a `prune()` method.
- A limit on concurrent sessions: `SESSION_ARMOR_MAX_SESSIONS` with
  `SESSION_ARMOR_SESSION_LIMIT_ACTION` `"evict_oldest"` (the default) or
  `"refuse"` (`establish()` raises `SessionLimitExceeded`). With or without a
  limit, a user never keeps more than 1,000 session records.
- Network binding: `SESSION_ARMOR_BIND_IPV6_PREFIX` and
  `SESSION_ARMOR_BIND_IPV4_PREFIX` (`bind_ipv6_prefix` and `bind_ipv4_prefix`
  on `SessionArmorConfig`) bind a session to the client's network instead of
  its exact address, for IPv6 devices that change address inside their /64.
  The defaults keep the exact address. Sessions bound before the change keep
  working and are re-bound on their next request.
- `SessionSecurityMiddleware.forget_on_logout`, a receiver for
  `user_logged_out`; `sign_out_session()` for FastAPI and Starlette and
  `FlaskSessionArmor.sign_out()`.
- System checks `session_armor.W018` for an in-memory registry in a deployment,
  `session_armor.W026` for a database registry on MySQL or MariaDB with
  `REPEATABLE READ`, and `session_armor.E006` for the database registry without
  its app.
  `session_armor.W014` (cookie-held sessions cannot be recalled) is not
  raised when a registry is configured, unless there are exempt paths, where
  only `forget_on_logout` notices a sign-out, and it is not connected.
- MCP reference recipes `list_and_end_sessions`,
  `session_records_any_framework` and `ipv6_network_binding`, the six new
  settings, and the new termination reason. A settings review never
  imports a registry class named in the settings it is given.
- Guides: [Session records, session limits and network binding](docs/sessions.md),
  [FastAPI, Starlette, Flask and other frameworks](docs/frameworks.md)
  and [Testing](docs/testing.md).

### Security

- Two faults of the code in `main` that no release has had. A Flask view that
  made a request to its own application in the same thread went on with that
  request's evidence (`g.session_assurance`), which can be another user's: each
  request now has its own, also after one inside it. And `session.ended`
  events were written while the view's transaction was still open, so when it
  was rolled back the log said that sessions had ended which lived on.
- The audit-log verifier (`verify_audit_log`, `python -m
  session_armor.verify_audit`) accepted an event that names a field twice:
  it verified the last value, while another reader of the same line can keep
  the first. Such a line, and an audit line whose event is cut short or is
  not JSON, is now reported as altered (`invalid`) instead of verified or
  ignored. `parse_audit_line()` returns `None` for them. A line of another
  logger that only mentions `AUDIT {` is still ignored.
- The audit-log verifier knew an event by the word `AUDIT` before it, which
  the seal does not cover: the last event of a log could be altered and its
  marker changed (`xAUDIT {...}`), and the line was ignored as another
  logger's. An event is now judged whenever it names the three seal fields,
  whatever stands before or after it, and two different events in one line are
  reported as altered.
- The audit-log verifier needed time that grew with the square of a line's
  length for a line that repeats `AUDIT {`: 49 seconds for one megabyte, now 20
  milliseconds.
- `verify_audit_log()` raises `TypeError` for lines that are not text. A log
  opened in binary mode had every line skipped, and a report without findings.
- The session limit is applied again once a new session's record is stored.
  Two sign-ins at the same moment could each see room and leave the user
  over `SESSION_ARMOR_MAX_SESSIONS` until the next sign-in; now the stalest
  beyond the limit are ended (`evict_oldest`) or the sign-in is refused
  (`refuse`). Records seen at the same time are listed in one order on every
  server, and an evicted session is reported once. Inside an open database
  transaction (`ATOMIC_REQUESTS`) simultaneous sign-ins cannot see each
  other's records at all, and with `refuse` the user then stayed over the
  limit. The database registry now applies the limit again when the
  transaction commits: the stalest beyond it are ended, or with `refuse` the
  sessions established last, and each is audited. A custom registry gets
  the same by providing `after_commit(callback)`;
  `SessionLedger.settle()` is the step it runs.

### Changed

- An object is true to Python whatever it says, so
  `if request.session_assurance:` let everybody in, a test with
  `assert requirement.check(...)` passed for a refusal, and
  `if verify_audit_log(...):` accepted an altered log. A `SessionAssurance`, a
  `GateDecision` and an `AuditLogReport` that are used as a boolean now cause a
  `FutureWarning` that names what to test: `.trusted`, `.passed` or `.ok`. They
  are still true; SessionArmor 2.0 will raise `TypeError`. A `SessionVerdict`,
  which is new in this release, raises it from the start.
- `request.completed` and `request.failed` have a `sid`, which names the
  session the request was made in, when `SessionSecurityMiddleware` is
  installed. A `sid` of your own from `get_user_identity()` or
  `get_extra_fields()` is written in its place. `session.terminated` has the
  `sid` too, when the state of the session verified, and the `rid` of the
  request.
- `establish()` called twice in one request gives the Django session one new
  key, not two, so that whatever noted the key in between, such as allauth's
  `usersessions`, stays right.
- Helpers the engine and the Django adapter share (log sanitising, exempt-path
  matching, address parsing, MAC framing) moved to a private framework-neutral
  module. The Django adapter's behaviour and its importable names are
  unchanged.
- A trusted proxy network broader than /8 (IPv4) or /16 (IPv6) is refused in
  `SESSION_ARMOR_TRUSTED_PROXY_CIDRS` and `trusted_proxy_cidrs`, as a
  catch-all already was: two halves of the address space are a catch-all in
  parts. List your proxies' real ranges.

### Documentation

- The tests run and type-check the examples of the README and the guides, and
  follow their links. That corrected imports that were missing in many of them,
  an `AppConfig` without a name, which Django refuses, and links of the README
  that worked on GitHub and not on PyPI.

## [1.2.0] - 2026-12-26

### Added

- `require_trusted_session`, a Django view decorator for sensitive actions. It
  runs the view only for a session SessionArmor verified on this request, and
  `max_age` requires a login within that many seconds ("sudo mode");
  `binding_factors` and `claims_bound` require those bindings. A GET or HEAD
  that does not qualify is redirected to log in and returns to its own path;
  other methods get `403`; `on_fail` replaces both. Sync, async and
  class-based views are supported. The framework-neutral
  `session_armor.StepUpRequirement.check()` returns the `GateDecision` behind
  it.
- `python -m session_armor.verify_audit FILE...` verifies sealed audit logs from
  the command line: exit status `0` verified, `1` altered, forged, unsigned,
  replayed or missing events (listed with file and line), `2` the logs could
  not be checked. The key comes from an environment variable or a file, never
  from the command line.
- Tamper-evident audit events. With `SESSION_ARMOR_AUDIT_SIGNING_KEY` set (at
  least 32 bytes), every line `AuditMiddleware` and
  `SessionSecurityMiddleware` write on the audit logger carries `chain` (the
  writing process), `seq` (its event number) and `mac` (HMAC-SHA256 over every
  other field, under a subkey derived for this purpose).
  `session_armor.verify_audit_log(lines, key)` returns an `AuditLogReport` of
  altered or forged events, unsigned lines, gaps where events are missing, and
  replayed or reordered events; `verify_audit_entry`, `parse_audit_line` and
  `AuditSealer` are public too, and none of them needs Django. While the
  setting is on, `chain`, `seq` and `mac` are reserved audit fields that hooks
  cannot supply or alter. Without the setting, audit lines and field names are
  unchanged. An invalid key is reported
  by the `session_armor.E001` system check.
- Django system checks. Add `"session_armor.adapters.django"` to
  `INSTALLED_APPS` and `manage.py check` reports, before any request, every
  invalid SessionArmor setting (`session_armor.E001`, with the message the
  middleware would raise on the first signed-in request) and the middleware
  orders that silently disable protection: no `SessionMiddleware` first
  (`E002`), `SessionSecurityMiddleware` before `AuthenticationMiddleware`
  (`E003`), a gate before `AuthenticationMiddleware` (`E004`), a
  trusted-session gate before `SessionSecurityMiddleware` (`E005`), and no
  `SessionSecurityMiddleware` at all (`W001`). `manage.py check --deploy` adds
  warnings `W010` to `W017` for session cookie flags, keys shorter than 32
  bytes, signed-cookie sessions that cannot be revoked, unbound first use,
  IP binding behind an undeclared proxy, and binding switched off. The app is
  optional and adds no models, migrations, URLs or templates.
- MCP server: two tools that compute with the installed package.
  `review_settings` runs the system checks above, deployment advice included,
  over settings an agent passes, and returns each finding with its ID, message
  and hint. It accepts only the settings SessionArmor reads (so a misspelled
  name is refused), imports only Django's and SessionArmor's own middleware,
  never loads the caller's project, and never returns a setting value; a
  placeholder stands in for each key. `get_reference` returns every setting
  with its default and guidance, every termination reason and system check
  with its fix, quantum-readiness guidance, and seven complete recipes. A
  `reference` resource holds the same tables. The test suite runs every recipe
  and compares the tables with the source.
- `SESSION_ARMOR_REQUIRE_ESTABLISH` (default `False`). When `True`, an
  authenticated session that `establish()` never bound is terminated with the
  new reason `session_not_established` instead of being bound to the first
  client that presents its cookie. This closes the trust-on-first-use window
  the threat model lists as a residual risk, including an unbound login cookie
  replayed against a signed-cookie session backend.
- `SessionSecurityMiddleware.establish_on_login`, a receiver for Django's
  `user_logged_in` signal that calls `establish()` for every login:
  `user_logged_in.connect(MySessionSecurity.establish_on_login)`. A login it
  cannot bind is logged and left unestablished; configuration errors propagate.
- `SessionSecurityMiddleware.get_sessions_valid_after(user)`: override it to
  return the time before which a user's sessions are revoked (after a password
  change, an account recovery, or a lost device). Every session established
  earlier is terminated with the new reason `session_revoked` on its next
  request, including a signed-cookie session that no server can delete, and
  `refresh_assurance()` withdraws its trust at once. The default revokes
  nothing.
- `session_armor.adapters.django.utils.subject_identifier(user)`: the first of
  `sub`, `pk`, and `id` that is neither `None` nor empty, as a string.

### Changed

- Session state, assurance evidence, the gate cache scope, and audit events name
  the subject through `subject_identifier()`. An empty `sub` now counts as
  absent, so such a user is named by its primary key; before, every request of
  that user was terminated with `session_evaluation_error` and every gate
  rejected it. `AuditMiddleware`'s default `uid` is that identifier as a
  string: a non-string `sub` such as a UUID no longer fails the event with
  `AuditEmissionError`, and a user with only `id` is no longer recorded with an
  empty `uid`.
- `SessionAssurance` refuses to issue trusted evidence whose times are out of
  order (`established_at <= last_activity_at <= verified_at`) and evidence
  naming more than 32 binding factors, the limits AccessGate's
  `SessionAssurancePolicy` applies when it reads the evidence. The middleware
  never produced either.

### Documentation

- The security model has a "Quantum readiness" section: SessionArmor's
  cryptography is HMAC-SHA256 only, 32-byte keys keep a post-quantum margin,
  and TLS and identity-provider signatures are what a deployment still has to
  migrate.

### Security

- `is_authenticated()` no longer consults the user object's own truth value. A
  user class that defines `__len__` or `__bool__` (a claims mapping, for
  example) could be falsy while authenticated, and such a request passed
  `SessionSecurityMiddleware`, `AuditMiddleware`, and every gate unchecked.
- Session state is verified before its timestamps are acted on. Altered state
  with old timestamps used to be reported as `absolute_timeout` or
  `idle_timeout`, run `on_timeout()`, and be audited at `INFO` as routine; it is
  now `state_integrity_failure` at `WARNING` (`AUDIT_DENIED`). A session that
  has really expired is still a timeout, from any client.
- A path with a `.` or `..` segment is never exempt, in all three middlewares:
  `/static/../admin/` no longer inherits the exemption of `/static`.
- A gate with `requires_trusted_session = True` accepts only SessionArmor's own
  trusted `SessionAssurance`. Another object on `request.session_assurance` with
  a truthy `trusted` attribute used to satisfy it.

## [1.1.0] - 2026-12-22

### Added

- A Contributor Covenant 2.1 code of conduct, and issue templates for bug
  reports and feature requests that send vulnerability reports to private
  reporting.
- `python -m session_armor.mcp` starts the MCP server, like the
  `sessionarmor-mcp` command.
- The Django extra allows Django 6 (`Django>=4.2,<7`); CI tests Django 4.2,
  5.2, and 6.1.

### Changed

- The Product URL points at `www.tunet.xyz`, which serves the product page.
- README examples corrected: the gate example exempts the page its rejection
  redirects to, critical claims and audit identity values are converted to
  strings, and the audit logger's name and levels are documented.
- The security policy uses the layout shared by the Tunet libraries: private
  reporting through the Security tab or by email, one set of response targets
  (critical fixes within 7 days instead of 30), package scope, and secure-use
  guidance.
- `VERSIONING.md` is worded for outside readers; its rules are unchanged.
- Documentation has the layout shared by the Tunet libraries: a docs index, and
  the same sections in the release procedure, threat model, assurance case,
  audit scope, secure-development notes, and MCP README. The security model and
  AccessGate guide now say that a state version alone does not age out a sticky
  pass, that a non-zero proxy depth needs the trusted CIDRs, and that
  AccessGate's default assurance policy denies evidence without claim or
  continuity binding. The release procedure marks the archive checks the
  workflow does not do, and the Documentation URL points at the docs index.
- README sections follow the order the Tunet libraries share: features, version
  status, installation, quick start, usage, MCP server, scope and limitations,
  documentation, development, contributing, and license, with PyPI, Python, and
  license badges. The MCP section says its tools return guidance instead of
  generating drafts, and the proxy comment says a non-zero depth also needs
  CIDRs.
- The README links GeoCanon at its renamed repository, `Tunet-xyz/geo_canon`, and
  calls the owner the owner; links use descriptive labels.
- The AccessGate integration guide moved to `docs/access-gate-integration.md`,
  matching the other kebab-case guide names.
- The copyright year in LICENSE and the README is 2026, the year the project
  started.
- The agent contract names the installed `sessionarmor-mcp` stdio server
  instead of promising a hosted endpoint, adds the `cli` operation mode, quotes
  the `SessionArmor[django]` install in `djangoAdapter`, and points `docsUrl` at
  `docs/README.md`.
- The MCP server's `prompts/get` fills a template in one pass and rejects
  undeclared, missing, or non-string arguments; `tools/call` checks each
  tool's required arguments, types, and allowed values; tool descriptions say
  the tools return contract guidance, and every tool reply says it does not
  run SessionArmor or generate code; error details are cut to 200 characters.
- Package metadata drops the end-of-life Django 5.0 and 5.1 classifiers, adds
  6.1 and `Typing :: Typed`, and its keywords add `mcp`; the sdist ships
  `CODE_OF_CONDUCT.md` and the root `conftest.py`.
- The assurance workflow builds from the hash-locked build requirements without
  build isolation and validates the SPDX SBOM with `pyspdxtools`, as the
  publish workflow now does too; both set `SOURCE_DATE_EPOCH` from the commit.
  CodeQL uses the same codeql-action release as the Scorecard SARIF upload, and
  workflow files end in `.yaml`.

### Security

- `SessionSecurityMiddleware` records each session it terminates as a
  `session.terminated` event on the `security.audit` logger, whatever the
  middleware order, with the reason, the subject identifier, and the keyed IP
  hash that request events carry, and never the path, User-Agent, or raw
  address. Timeouts are logged at `INFO` and every other reason at `WARNING`
  (`AUDIT_DENIED`); the new `audit_logger_name` attribute changes the logger.
  In the documented middleware order, terminations used to leave no audit
  record. An application that already logs terminations from `on_violation()`
  will see two records.

## [1.0.0] - 2026-11-05

### Changed

- Stabilized the documented framework-neutral assurance and gate-decision APIs,
  Django middleware adapters, extension hooks, and local MCP entry point.
- Adopted the shared SemVer, owner-review, manual-workflow, and immutable-release
  policy in `VERSIONING.md`, with matching Claude and Codex instructions.
- Aligned package, runtime, and public MCP versions; preserved the assurance v1
  schema and the 0.6 middleware behavior.
- Declared packaged MIT license files and a PEP 639-capable build backend.
- Made the hash-locked release toolchain cover Windows, Linux, and Python 3.10+
  instead of relying on a Linux/Python 3.13-only dependency resolution.
- Allowed the AccessGate 1.x release in the development integration dependency.

### Documentation

- Documented the stable API, pre-0.5 migration boundaries, supported integration
  ranges, and the local-only scope of the public agent contract.

### Security

- Updated the locked setuptools build tool to 84.2.1, addressing
  GHSA-xmj3-9gf7-h52w in the previous Windows build toolchain.

## [0.6.0] - 2026-10-29 (not published to PyPI; included in 1.0.0)

### Security

- `SessionSecurityMiddleware`, `GateMiddleware` and `AuditMiddleware` match
  `exempt_paths` against `request.path_info` (the path Django routes on) instead
  of `request.path`, so a `SCRIPT_NAME` taken from a forwarded request header
  can no longer exempt a protected view. Remove any mount prefix written into
  `exempt_paths`.
- An exempt path of `/` exempts only the root URL; as a prefix it used to exempt
  every path from session checks, gates and audit.
- `SESSION_ARMOR_STATE_KEY`, `SESSION_ARMOR_AUDIT_PEPPER` and fallback keys must
  be `str` or `bytes`; other types, such as an integer that `bytes()` turned into
  a public all-zero key, raise `SessionConfigurationError`.
- `hash_ip()` hashes values in the reserved `session-armor:` namespace under a
  separate derived key, so no digest can equal a state-MAC subkey when the audit
  pepper and the state key share `SECRET_KEY`. Other digests are unchanged.
- Gate cache entries record the gate class that wrote them; a gate never reuses a
  result cached by a different class with the same `gate_id`.
- Audit: `error_type` is reserved evidence that hooks can neither supply nor
  change, `get_extra_fields()` keys that repeat identity keys raise
  `AuditEmissionError`, and `before_log()` edits made in place on reserved fields
  are rejected like edits on a copy.
- Audit: a client IP that cannot be validated is recorded as `ip_hash: null`
  instead of losing the event, and a request whose view logs the user out is
  recorded and attributed to the user it arrived with.

### Added

- `SESSION_ARMOR_STATE_KEY_FALLBACKS` for graceful key rotation: retired keys only
  verify existing state, which is then re-signed with the current key. When it is
  unset, a state key that follows `SECRET_KEY` honours `SECRET_KEY_FALLBACKS`.
- `SessionSecurityMiddleware.establish(request, user=None)` binds a session during
  the login request.
- `SessionSecurityMiddleware.refresh_assurance(request, user=None)` re-verifies
  the session and re-issues trusted evidence right before a late authorization
  decision, and `rebaseline_claims(..., refresh_assurance=True)` does the same
  after a claim rebaseline, so integrations never build `SessionAssurance`.
- `SessionSecurityMiddleware.has_state()`, `discard_state()` and
  `binding_digests()` replace reading the private `_sa_*`/`_ss_*` keys and
  re-deriving per-factor diagnostics.
- `GateMiddleware.error_cache_ttl` caps how long a rejection from `on_error()` is
  reused, `follow_session_exemptions` lets a gate follow SessionArmor's own
  exemptions, and `get_cached_decision()` returns the last stored gate result.
- `AuditMiddleware.get_audit_path()` keeps secrets carried in URL paths out of
  audit records; the returned path stays reserved evidence.

### Changed

- A request without a User-Agent is bound to an explicit "absent" marker instead
  of failing evaluation; a session started with a User-Agent still ends with
  `fingerprint_mismatch` if the header disappears.
- IPv4-mapped IPv6 peers (`::ffff:a.b.c.d`) are returned and matched in IPv4
  form. Dual-stack deployments see one `fingerprint_mismatch` per live session and
  new audit `ip_hash` values for those clients after upgrading;
  `::ffff:0:0/96` is rejected as a catch-all CIDR.
- With a non-zero `SESSION_ARMOR_TRUSTED_PROXY_DEPTH`, `get_client_ip` reads only
  the client entry and the trusted hops, and forwarded entries may carry a port.
- `GateMiddleware` no longer converts exceptions from the view or inner
  middleware into `gate_evaluation_error` rejections; only gate evaluation fails
  closed.
- Evidence never reports `established_at`/`last_activity_at` later than its
  `verified_at` when another instance's clock ran ahead, so AccessGate no longer
  denies those sessions with `invalid_session_timeline`.
- HMAC subkeys are cached per key and purpose, and audit events the logger would
  drop are validated but not rendered; stored MACs and emitted lines are
  unchanged.
- Django hooks declare `HttpResponseBase` return types; the branch-coverage gate
  is 83% with new fail-closed regression tests, and a bridge test runs real
  evidence through AccessGate (the `dev` extra installs AccessGate).
- Release workflows stay manually dispatched but refuse refs other than `main`
  or `v<version>`, run lint, type checks and tests first, and build with the
  hash-locked tools in `requirements/build.txt`.

### Fixed

- Contained session-evaluation and re-verification errors are logged at WARNING
  with a traceback on `session_armor.session`; an exception from `on_timeout()` is
  logged and no longer replaces the timeout reason; a malformed
  `SESSION_ARMOR_STATE_KEY_FALLBACKS` is reported on the first request.
- `on_violation()` runs once even when terminating the session fails.
- The default `get_login_url()` honours a lazy `LOGIN_URL` such as
  `reverse_lazy(...)`.
- Gates with `requires_auth = False` no longer reject every anonymous request.
- `GateDecision` applies the string-length and finite-number checks to list items
  in `context`.
- Audit entries over 16,384 characters are re-rendered with only the reserved and
  identity fields and `truncated: true` instead of being cut into invalid JSON.
- The MCP server writes ASCII-only JSON, reads stdin as UTF-8 under any locale,
  answers unserializable responses with -32603 and invalid UTF-8 with -32700
  instead of exiting, omits `outputSchema` when a tool defines none, answers
  `ping`, and rejects a `null` request id; its contract lists every setting the
  package reads.
- The `get_client_ip` docstring, the README "check once" gate example and the
  SECURITY.md support table match the code and the 0.5.x line.

## [0.5.0] - 2026-08-16

### Changed

- Split the dependency-free assurance and gate-decision contracts from the
  optional Django middleware adapter.
- Moved Django middleware imports to `session_armor.adapters.django` and made
  Django installable through the `SessionArmor[django]` extra.
- Removed the old root and module-level middleware imports so framework
  boundaries remain explicit.

### Fixed

- Use Django session mapping views when inspecting session keys, avoiding
  `KeyError: 0` during real `SessionStore` initialization and validation.

## [0.4.0] - 2026-08-15 (not published to PyPI; included in 0.5.0)

### Security

- Replaced ambiguous unkeyed fingerprint and claim digests with keyed,
  domain-separated HMAC-SHA256 over a length-framed representation and
  constant-time comparison.
- Added strict validation for session state version, completeness, timestamps,
  future clock values, security settings, proxy chains, factor inputs, and
  extension-hook outputs. Invalid state is flushed and fails closed.
- Forwarded headers are now ignored by default. Enabling them requires exact
  trusted proxy CIDRs and a bounded hop count; catch-all CIDRs are rejected.
- Gate results are typed `GateDecision` values, cache entries are bound to the
  subject/session scope, malformed cache values are ignored, and unbounded
  sticky approvals are never reused.
- Audit records use full 128-bit request IDs, structured JSON, recursive value
  validation, reserved-field protection, explicit suppression policy, and
  exception-path events.

### Added

- Immutable `SessionAssurance` evidence on every request and a stable,
  primitive-only authorization context contract for AccessGate.
- Public `rebaseline_claims()` API for reviewed server-side identity changes.
- AccessGate integration, threat model, secure-development, audit-scope, and
  release documentation.

### Changed

- The runtime dependency is bounded to the tested Django 4.2 and 5.2 release
  lines; unsupported future major versions cannot be selected silently.
- Security settings are consistently namespaced under `SESSION_ARMOR_*`.
- Gate hooks now consume and return `GateDecision`; error paths cannot opt into
  pass-through.
- Private `_ss_*` state is migrated to versioned `_sa_*` state on the next
  authenticated request, rotating the Django session key.

## [0.3.0] - 2026-07-15 (not published to PyPI; included in 0.5.0)

### Security

- **Audit IP pseudonymization is now non-reversible.** `AuditMiddleware` previously logged the client IP as an unsalted, truncated SHA-256, which is trivially reversible for the small IPv4 space — defeating the "privacy-preserving" guarantee. IPs are now hashed with a keyed HMAC-SHA256 (`hash_ip()`), peppered by the new `SESSION_ARMOR_AUDIT_PEPPER` setting (falls back to `SECRET_KEY`). Hash tokens stay deterministic for correlation but change value; back-compat with previously logged tokens is intentionally broken.
- **`SESSION_ARMOR_TRUSTED_PROXY_DEPTH` now defaults to `1` instead of `0`.** The previous default trusted the leftmost, fully client-controlled `X-Forwarded-For` entry, allowing source-IP spoofing of fingerprint binding and audit logs when the setting was left unset (contradicting the documented default). Deployments with no reverse proxy that relied on the old leftmost behavior must set the value to `0` explicitly.
- **Audit log injection hardening.** All string fields in an audit entry — including custom `get_user_identity()` / `get_extra_fields()` values such as a JWT `sub` claim — are now run through `sanitize_for_log()`, not just `path` and `ua`. This prevents embedded newlines/control characters in attacker-influenced fields from forging log lines.
- **Exempt-path matching respects segment boundaries.** `exempt_paths` now matches on path segments (via the shared `path_is_exempt()` helper), so an exemption like `/health` no longer accidentally also exempts sibling paths such as `/health-internal`. Prefixes that already end in `/` are unaffected.

### Added

- **`GateMiddleware.sticky_pass_max_age`** — optional absolute lifetime cap (seconds) for sticky passes (`recheck_after_pass=False`). Set it on authorization/entitlement gates so a revoked user can't retain access indefinitely; `None` (default) keeps the previous unbounded behavior.
- **`SessionSecurityMiddleware.last_active_resolution`** — minimum seconds between `_ss_last_active` writes (default `0` = every request, unchanged). Raise it to reduce session-store write amplification on busy sessions.
- **Security CI workflow** — `bandit` static analysis (blocking) and `pip-audit` dependency scanning (non-blocking, plus a weekly schedule) added under `.github/workflows/security.yaml`; both tools added to the `dev` extra.
- **Packaged MCP contract** — added the `sessionarmor-mcp` stdio command and public agent contract for review-first middleware, audit, gate, and rollout guidance.

## [0.2.0] - 2026-06-12 (not published to PyPI; included in 0.5.0)

### Added

- **GateMiddleware `recheck_after_pass`** — set to `False` for "check once" gates (onboarding, compliance): a passing result stays cached for the whole session instead of being re-checked on a TTL. Failures still re-check on the TTL, and `invalidate()` still forces an immediate re-check.
- **GateMiddleware `get_state_version(request)` hook** — return a cheap version stamp (e.g. a Django cache key bumped when an admin publishes a new document version or adds an onboarding step) and the cached gate result is invalidated for every active session the moment the stamp changes, without per-request database hits.
- `invalidate()` now also clears the stored version stamp.

## [0.1.0] - 2026-05-22

### Added

- **SessionSecurityMiddleware** — Client fingerprint binding (IP + User-Agent hash), absolute/idle session timeouts, JWT claim drift detection, session fixation prevention via `cycle_key()`.
- **AuditMiddleware** — Privacy-preserving audit trail for authenticated requests with request ID correlation, hashed IPs, sanitized log entries.
- **GateMiddleware** — Base class for building cacheable, hookable conditional gates (compliance, onboarding, feature flags, maintenance).
- **Utilities** — `get_client_ip()` with proxy-depth awareness, `hash_value()`, `sanitize_for_log()` with control character stripping, `is_authenticated()`.
- Full hook system on all three middleware classes for zero-subclass-needed customization.
- `SESSION_ARMOR_TRUSTED_PROXY_DEPTH` setting to prevent X-Forwarded-For spoofing.
- `fail_open=False` as defense-grade default on GateMiddleware.
- CI/CD with GitHub Actions (tests on Python 3.10–3.13, PyPI publishing via trusted publishing).

[Unreleased]: https://github.com/Tunet-xyz/session_armor/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/Tunet-xyz/session_armor/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Tunet-xyz/session_armor/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Tunet-xyz/session_armor/releases/tag/v1.0.0
[0.5.0]: https://github.com/Tunet-xyz/session_armor/releases/tag/v0.5.0
[0.1.0]: https://pypi.org/project/SessionArmor/0.1.0/
