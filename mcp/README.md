# SessionArmor MCP server

This directory holds SessionArmor's public agent contract and a launcher for
the packaged stdio MCP server. Agents can use it to discover SessionArmor's
middleware, settings, and extension points, review a user's settings with the
package's own system checks, look up every setting, termination reason, and
system check, start from complete recipes, and get guidance for security
settings, gates, and rollout plans. The server runs locally under the caller's
control, makes no network connections, and needs no credentials or account.
There is no hosted SessionArmor MCP service, and nothing here gives access to
the owner's agents, accounts, or infrastructure.

## Run

After installing SessionArmor:

```bash
sessionarmor-mcp
python -m session_armor.mcp     # the same server
```

From a source checkout:

```bash
python mcp/server.py
```

## Files

| File | Purpose |
| --- | --- |
| `README.md` | This guide. |
| `agent-contract.json` | The public agent contract, byte-identical to the packaged `src/session_armor/mcp/agent-contract.json`. |
| `server.py` | Runs the packaged server, `session_armor.mcp.server`, from a source checkout. |

## Methods and tools

The server implements `initialize`, `ping`, `resources/list`,
`resources/read`, `tools/list`, `tools/call`, `prompts/list`, and
`prompts/get`.

Two tools compute their results with the installed package:

| Tool | Result |
| --- | --- |
| `review_settings` | Runs SessionArmor's Django system checks, the deployment ones included, over the settings you pass, and returns each finding with its ID, message, and hint. Needs Django installed. Only `manage.py check --deploy` in your project looks at your ASGI application (`session_armor.W031`). |
| `get_reference` | Returns a reference topic or one entry: `recipes`, `settings`, `termination-reasons`, `system-checks`, `quantum-readiness`. |

The other tools return the contract's guidance for their task, with the
arguments you passed and the contract's access and safety rules. The calling
agent writes any settings or gate code, for a person to review.

| Tool | Guidance on |
| --- | --- |
| `describe_offering` | SessionArmor's middleware, settings, extension points, and safe operating model. |
| `list_public_capabilities` | Package APIs, settings, extension points, docs, and security references. |
| `map_workflow_to_tools` | Mapping a goal to public APIs, settings, approvals, and verification steps. |
| `prepare_security_configuration` | A reviewed settings plan for timeouts, fingerprint binding, proxy trust, and claim drift. |
| `draft_gate_middleware` | A typed, fail-closed `GateMiddleware` subclass with identity-bound caching and rejection handling. |
| `operate_browser_docs` | Walking a user through public docs, PyPI, GitHub issues, or security references in a browser. |

Resources: `overview`, `public-apis`, `workflows`, `browser-surfaces`,
`security-and-audit`, and `reference`. Prompt: `agent_onboarding`.

### Reviewing settings

```json
{
  "name": "review_settings",
  "arguments": {
    "settings": {
      "MIDDLEWARE": [
        "django.contrib.sessions.middleware.SessionMiddleware",
        "session_armor.adapters.django.SessionSecurityMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware"
      ],
      "SECRET_KEY": "placeholder-of-the-real-key-length",
      "SESSION_ARMOR_IDLE_TIMEOUT": 900,
      "SESSION_COOKIE_SECURE": true
    }
  }
}
```

That example returns the error `session_armor.E003` (the middleware runs before
authentication and protects no session) and the warning `session_armor.W015`
(sessions are not required to be bound at sign-in). The findings are the ones
`python manage.py check --deploy` reports in a project with
`"session_armor.adapters.django"` installed.

- Send a placeholder of the same length in place of every key. Only lengths are
  checked, and no key is ever returned. A finding can name a value that it is
  about, such as a timeout or the session engine.
- Only `SESSION_ARMOR_*` settings, `MIDDLEWARE`, `SESSION_ENGINE`,
  `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE`,
  `SESSION_COOKIE_NAME`, `SESSION_COOKIE_PATH`, `SESSION_COOKIE_DOMAIN`,
  `SESSION_COOKIE_AGE`, `SESSION_EXPIRE_AT_BROWSER_CLOSE`,
  `SESSION_SAVE_EVERY_REQUEST`, `SECRET_KEY`, `SECRET_KEY_FALLBACKS`,
  `SECURE_PROXY_SSL_HEADER`, and `USE_X_FORWARDED_HOST` are accepted. Any other
  name is refused, which also catches a misspelled `SESSION_ARMOR_*` setting.
- Settings left out take their defaults. Without `MIDDLEWARE` the order is not
  reviewed, and without `SECRET_KEY` its length is not; the result's `notes` say so.
- Only middleware and session engines under `django.` and `session_armor.` are
  imported. Other middleware entries keep their position but are not inspected,
  so a subclass of your own is not recognised, and an engine of your own is not
  reviewed: run `manage.py check --deploy` in the project for those.
- The review uses a private, minimal Django configuration. The caller's project
  settings are never loaded.

### Recipes and reference

`get_reference` with `{"topic": "recipes"}` lists the recipes; add
`"name": "revoke_sessions"` for one. The test suite runs every recipe against
the package and passes the recipes' settings through `review_settings`.

| Recipe | Shows |
| --- | --- |
| `install_middleware` | The optional app, middleware order, and hardened cookies |
| `bind_sessions_at_login` | `establish_on_login` and `SESSION_ARMOR_REQUIRE_ESTABLISH` |
| `store_no_session_keys` | A session engine that stores hashes, so a leaked session table opens no session, and the code that has to change with it |
| `revoke_sessions` | Sign-out-everywhere with `get_sessions_valid_after()` |
| `compliance_gate` | A fail-closed `GateMiddleware` for trusted sessions |
| `custom_binding_and_claims` | Custom continuity factors and critical claims |
| `behind_a_proxy` | Trusted proxy depth and networks |
| `behind_a_cdn` | A CDN's one-address client header, read only from the CDN's networks |
| `sudo_mode_view` | A view that requires a login within the last N seconds |
| `step_up_by_method` | Recording the authentication methods a session proved and requiring one, with its age, for a view |
| `impersonate_a_user` | A session used in a user's place: started, limited, kept out of step-up requirements, and returned to the actor |
| `binding_that_fits_real_users` | A User-Agent binding that survives browser updates, and observing binding changes before enforcing |
| `sealed_audit_log` | Sealed audit events and a verifier for altered, forged, replayed and missing ones |
| `audit_events_for_a_siem` | Audit events written as OCSF or ECS by a logging formatter, still verifiable when sealed |
| `follow_a_session` | One session in the audit log, from its sign-in to its end, by its `sid` |
| `access_gate_step_up` | AccessGate authorization with recent, bound session evidence |
| `fastapi_sessions` | Session verification in FastAPI or Starlette: bind at login, verify every request, sudo mode |
| `flask_sessions` | The same in Flask |
| `end_open_connections` | FastAPI and Starlette: WebSockets and event streams that are closed when their session is over |
| `end_open_connections_in_django` | The same in Django, with the WebSockets of Channels verified like requests |
| `end_open_connections_in_flask` | The same in Flask: event streams, and a WebSocket's loop that asks whether it goes on |
| `warn_before_a_timeout` | An idle timeout that open pages do not keep off, and a script that warns users before it |
| `test_with_real_evidence` | Tests that use real evidence from `session_armor.testing` |
| `list_and_end_sessions` | A session registry in Django: an "active sessions" page, ending a session, and a session limit |
| `session_records_any_framework` | The same with `SessionGuard`, for FastAPI, Flask or any other framework |
| `sign_out_with_the_identity_provider` | An identity provider ending sessions here: checking its signature, recording the sign-in, serving the receiver |
| `ipv6_network_binding` | Binding to the client's network so IPv6 address changes do not sign users out |

`settings` gives each setting's default, type, effect, and guidance;
`termination-reasons` and `system-checks` give each reason's or check's meaning
and fix. Tests compare all three tables with the source.

## Limits

The server reads one JSON-RPC message per line. It answers with a JSON-RPC
error, and keeps serving, when a line is longer than 1,100,000 characters
(newline included), is not valid UTF-8 JSON, repeats an object key, uses `NaN`
or `Infinity`, has a number longer than 256 characters, or has an invalid
request shape. `prompts/get` fills a template in one pass and rejects
undeclared, missing, or non-string arguments; `tools/call` checks each tool's
required arguments, types, and allowed values; error details are cut to 200
characters. `review_settings` needs Django in the server's environment
(`pip install "SessionArmor[django]"`) and says so when it is missing.

## Boundaries

- SessionArmor controls security-sensitive middleware, so the contract is
  review-first: a person approves every production change.
- Agents must not depend on raw session data, cookies, personal audit data,
  or private application code unless the user supplies a safe, redacted
  sample.
- Never give the server, or an agent, a real `SECRET_KEY`, state key, or audit
  pepper. `review_settings` needs only a placeholder of the same length.
- Agents work from published package APIs, public documentation, and this
  contract. They must not assume access to private source code, unredacted
  settings, production data, or provider dashboards unless the user grants
  it.
