# SessionArmor security model

SessionArmor adds reviewable session-integrity, audit, and request-gate controls to an existing Django application. It is a defence-in-depth component, not an authentication or authorization system by itself.

## What it helps mitigate

- Reuse of a session from a request context whose configured IP or User-Agent fingerprint has changed.
- Sessions remaining usable beyond configured absolute or idle timeouts.
- Sessions remaining usable after a password change or a reported compromise, when `get_sessions_valid_after()` is implemented, including signed-cookie sessions that cannot be deleted server-side.
- Sessions being taken over by whoever reads the session table, a backup of it or a log of its queries, with one of the [session engines that store no keys](session-keys.md).
- A session cookie being bound to the wrong client when it was never bound at login (`SESSION_ARMOR_REQUIRE_ESTABLISH`).
- Selected authenticated claims changing without the session being re-established.
- Missing or unsafe audit events for authenticated requests and for the beginning and end of sessions, including control-character log injection and reversible IPv4 pseudonyms.
- Compliance, onboarding, maintenance, and similar workflow checks being implemented inconsistently across views.
- Sticky gate passes remaining valid indefinitely when `sticky_pass_max_age` is set. A state version alone does not age a pass out; it forces a re-check only when the version changes.

## Deployment assumptions

SessionArmor assumes the application already uses:

- HTTPS, secure cookies, CSRF protection, and an appropriately configured Django session backend.
- Authentication and authorization checks suited to the application.
- A correct `SESSION_ARMOR_TRUSTED_PROXY_DEPTH` for the real reverse-proxy chain, with `SESSION_ARMOR_TRUSTED_PROXY_CIDRS` listing those proxies' networks; a non-zero depth without the CIDRs is a configuration error. With `SESSION_ARMOR_CLIENT_IP_HEADER` instead: an origin that only your own CDN configuration can reach, a CDN that replaces the header, and a server that drops header names with underscores ([Behind a CDN](sessions.md#behind-a-cdn)).
- A secret `SESSION_ARMOR_AUDIT_PEPPER`, preferably separate from `SECRET_KEY` when independent rotation is useful.
- Optionally, `SESSION_ARMOR_AUDIT_SIGNING_KEY` (at least 32 bytes) to seal audit events. It must not be readable by whoever can edit the stored logs; the verifier (`verify_audit_log`) needs the same key.
- Centralized logging with access controls, retention limits, and monitoring appropriate to the data recorded by custom hooks.

## Important limitations

- A fingerprint is not device identity. A stolen cookie replayed from a sufficiently similar request context may not be detected.
- IP binding can produce false positives on mobile networks, corporate egress pools, VPNs, and privacy relays. Override `get_fingerprint_factors()` or disable individual inputs when the deployment requires it. For IPv6 clients that change address inside their network, bind to the network (`SESSION_ARMOR_BIND_IPV6_PREFIX = 64`) before turning the binding off; see [network binding](sessions.md#network-binding).
- A session registry puts its store on the path of every protected request, and a store that cannot be read refuses requests. A session limit is checked at sign-in and is not exact under simultaneous sign-ins. Ending a session takes effect when the store's write commits, and a failed removal at sign-out leaves a cookie-held session valid until it times out. A session needs the state key it was established under for as long as it lives, so removing a retired key early ends the sessions from before the rotation. See [session records](sessions.md).
- A session here outlives the one at the identity provider unless the provider sends a message, it arrives, and you serve a receiver for it. Some providers send none. See [Sign-outs an identity provider orders](identity-provider.md).
- With Django's own session engines the server stores what the cookie holds. The [engines that store a hash](session-keys.md) protect against a reader of the store, not against somebody who can write to it, and do not hide what is in a session.
- The exact User-Agent changes at every browser update, which ends the session. `SESSION_ARMOR_USER_AGENT_BINDING = "stable"` binds to the header without its version numbers; see [User-Agent binding](sessions.md#user-agent-binding).
- `SESSION_ARMOR_BINDING_ENFORCEMENT = "observe"` is a measurement: a binding change is audited and the session is kept, so a copied cookie is not stopped by the binding, and evidence names no binding factors. See [Observing before you enforce](sessions.md#observing-before-you-enforce).
- Trusting the wrong `X-Forwarded-For` hop can make the fingerprint attacker-controlled. Set the proxy depth from the actual deployment topology, not from a generic example.
- Audit pseudonymization reduces direct exposure but does not make logs anonymous. Deterministic tokens and custom fields can still be personal data.
- `GateMiddleware` is not a replacement for object-level authorization. Revocable entitlements should use normal TTL rechecks, `get_state_version()`, explicit invalidation, or a bounded `sticky_pass_max_age`.
- SessionArmor does not provide MFA, credential policy, malware protection, transport security, breach detection, or a compliance certification.
- Audit emission occurs after a normal response is produced. If a view performs
  an irreversible side effect before audit emission fails, the resulting 500
  response cannot roll that side effect back; use transactional outbox/audit
  patterns for operations that require atomic business and audit persistence.

## Quantum readiness

SessionArmor contains no public-key cryptography. Session state, continuity
binding, claim binding, the session identifier, and audit pseudonyms are all
HMAC-SHA256 under a secret key, with constant-time comparison. A quantum
computer does not break that construction; the known attack (Grover's search)
only halves the effective length of the key. So:

- Use at least 32 random bytes (256 bits) for `SECRET_KEY`,
  `SESSION_ARMOR_STATE_KEY`, and `SESSION_ARMOR_AUDIT_PEPPER`. The package
  accepts 16 bytes, which leaves little post-quantum margin. A key from Django's
  `get_random_secret_key()` is long enough.
- Nothing else in SessionArmor needs to change for a post-quantum deployment,
  and no stored session state has to be migrated.

What a deployment must still move to post-quantum algorithms lies outside the
package: TLS key exchange for the session cookie in transit, and the signatures
on identity-provider tokens. Signed AccessGate policies can already carry a
hybrid classical and post-quantum signature; see AccessGate's policy format
guide.

## Operational defaults to review

| Control | Default | Deployment decision |
| --- | --- | --- |
| Absolute timeout | 8 hours | Match account sensitivity and reauthentication policy. |
| Idle timeout | 30 minutes | Balance exposure against expected user workflows. If your pages poll, name the paths in `SESSION_ARMOR_PASSIVE_PATHS` (`passive_paths`), or an open page keeps its session until the absolute timeout; and warn the user before the end. See [the guide](timeouts.md). |
| IP binding | Enabled | Tune for mobile, VPN, and proxy behavior. |
| Network binding | Exact address | Shorten `SESSION_ARMOR_BIND_IPV6_PREFIX` to 64 where IPv6 clients are signed out by address changes. Shorten the IPv4 prefix only with a reason: a /24 can be a whole office or carrier range. |
| Session registry and limit | Off | Turn the registry on, with `SESSION_ARMOR_REQUIRE_ESTABLISH = True`, to list and end single sessions; it signs every user out once. Prefer `"evict_oldest"` to `"refuse"` for a limit. |
| Session keys in the store | Stored by Django's own engine | Change `SESSION_ENGINE` to SessionArmor's engine of the same name, which stores a hash. Everybody signs in again once, unless you let the sessions go on; see [the guide](session-keys.md). |
| Sign-outs an identity provider orders | Off | Where users sign in through a provider that sends them, record the sign-in and serve a receiver. Without one, the absolute timeout is how long a disabled account stays signed in. |
| Open connections | Verified when they are opened | Where you use WebSockets or event streams, set `recheck_interval` (`SESSION_ARMOR_RECHECK_INTERVAL` in Django), or they go on after their session has ended; see [the guide](connections.md). |
| WebSockets of a Django site | Not verified: nothing in `MIDDLEWARE` runs for them | Put `SessionSecurityWebSocketMiddleware` around the router in `asgi.py`; see [the guide](connections.md#websockets-in-django). |
| Pages that may open a WebSocket | Those of the site itself | List your other sites in `websocket_origins` (`CSRF_TRUSTED_ORIGINS` in Django). With `None` a page of any site can use the session of whoever looks at it; see [the guide](connections.md#whose-pages-may-open-a-websocket). |
| User-Agent binding | Enabled, exact header | Treat as a weak continuity signal, not identity proof. Set `SESSION_ARMOR_USER_AGENT_BINDING = "stable"` for browser users, or every browser update signs them out. |
| Binding enforcement | Enforced | Use `"observe"` for a limited time to count changes by factor before enforcing on an existing population; `check --deploy` warns while it is on. |
| Establishment required | Off | Turn `SESSION_ARMOR_REQUIRE_ESTABLISH` on once every login calls `establish()` (or the `establish_on_login` receiver is connected); until then the first request binds the session. |
| Trusted proxy depth | 0 | Forwarded headers are ignored until both an exact depth and exact trusted CIDRs are configured. |
| Audit pepper | `SECRET_KEY` fallback | Prefer a dedicated secret where rotation or cross-service correlation matters. |
| Gate failure behavior | Closed | Override only after explicitly accepting the availability/security tradeoff. |

## Release and rollout checklist

1. Add `"session_armor.adapters.django"` to `INSTALLED_APPS` and run `python manage.py check --deploy` in the release pipeline; resolve or deliberately silence each `session_armor.*` message.
2. Verify middleware ordering after Django session and authentication middleware (the checks cover Django's own middleware, not a custom authentication middleware).
3. Bind sessions at login (`establish()` or the `establish_on_login` receiver), then set `SESSION_ARMOR_REQUIRE_ESTABLISH = True`.
4. Set `SESSION_ENGINE` to an engine that [stores no session keys](session-keys.md), and send its `session.store_leaked` event to somebody who acts on it.
5. Confirm proxy depth using requests observed through the production ingress path.
6. Exercise fingerprint changes, idle/absolute expiry, claim drift, exempt paths, and custom rejection responses. Leave a page open for longer than the idle timeout, and see that its session has ended.
7. Verify that audit output contains no secrets or unnecessary personal data from custom hooks.
8. Test gate invalidation and revocation behavior, including long-lived sessions and connections that are open when the session ends. With an identity provider, end a session there and see it end here.
9. Roll out with observable rejection reasons (each `session.terminated` audit event names one) and a documented recovery path for false positives.

For vulnerability reporting and supported versions, see [`SECURITY.md`](../SECURITY.md).
