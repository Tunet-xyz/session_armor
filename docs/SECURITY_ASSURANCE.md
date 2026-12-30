# SessionArmor security assurance case

This document links SessionArmor's security claims to repository evidence.
Passing evidence increases confidence; it is not an independent audit or a
certification, and it does not establish that every deployment is secure.

## Claims and evidence

| Claim | Implementation | Automated evidence |
| --- | --- | --- |
| Sessions end on continuity, expiry, or claim violations | `adapters/django/session.py` | `tests/test_session.py`, `tests/test_fail_closed_paths.py` |
| State is verified before its timestamps are acted on | `adapters/django/session.py` | `tests/test_session.py` (`TestIntegrityBeforeTimeouts`) |
| With `SESSION_ARMOR_REQUIRE_ESTABLISH`, only `establish()` binds a session | `adapters/django/session.py` | `tests/test_session.py` (`TestRequireEstablish`, `TestEstablishOnLogin`) |
| Invalid settings and middleware orders that bypass protection are reported before a request | `adapters/django/checks.py` | `tests/test_checks.py` |
| Consumers of Channels that get a session nobody has verified are named by `check --deploy`, whatever is around them, unless it hides what it is around | `adapters/django/checks.py` | `tests/test_channels_check.py` |
| A user's sessions can be revoked from the server on any backend | `adapters/django/session.py` | `tests/test_session.py` (`TestRevocation`) |
| No authenticated request skips the middleware by its user type or a dot-segment path | `adapters/django/utils.py` | `tests/test_utils.py`, `tests/test_session.py`, `tests/test_audit.py` |
| Malformed state and extension failures fail closed | session and gate middleware | `tests/test_fail_closed_paths.py` |
| Forwarded headers are trusted only through configured hops and CIDRs | `adapters/django/utils.py` | `tests/test_utils.py`, `tests/test_fail_closed_paths.py` |
| A client-address header is read only from the listed networks, must hold exactly one address, is refused from any other peer and is never replaced by the proxy's address | `_primitives.py` (`header_client_ip`), `guard.py`, `adapters/django/utils.py` | `tests/test_client_ip_header.py`, `tests/test_checks.py` |
| With a proxy secret configured, a request from the listed networks without one of the secrets has no client address, in the engine and in Django alike, for a header and for a chain | `_primitives.py` (`proxy_is_proved`), `guard.py`, `adapters/django/utils.py` | `tests/test_proxy_secret.py` |
| Gate decisions are typed, identity-bound, and bounded in time; only SessionArmor evidence is a trusted session | `adapters/django/gate.py`, `decisions.py` | `tests/test_gate.py` |
| Audit events are structured and sanitized | `adapters/django/audit.py` | `tests/test_audit.py`, `tests/test_utils.py` |
| Each terminated session is audited, whatever the middleware order | `adapters/django/session.py` | `tests/test_session.py` |
| A step-up view runs only for trusted SessionArmor evidence that meets its age and binding requirements; a refused request never reaches the view | `step_up.py`, `adapters/django/decorators.py` | `tests/test_step_up.py` |
| Evidence names an authentication method only when it was recorded for this session and subject; a changed, partial, malformed, transplanted or mistimed record ends the session; nothing is recorded on a session that does not verify; the Django middleware and `SessionGuard` accept each other's records | `authentication.py`, `guard.py`, `adapters/django/session.py`, `assurance.py`, `step_up.py` | `tests/test_authentication.py`, `tests/test_access_gate_bridge.py`, `tests/test_starlette_adapter.py`, `tests/test_flask_adapter.py` |
| An impersonated session names its actor in evidence, cannot be turned into an ordinary session (by removing the marker, by `establish()` or a second sign-in, or by a switch that fails half way) or made from one, carries no authentication methods, ends at its deadline and no later than the actor's own session, cannot impersonate, and returns the actor's session with its original start time and record | `impersonation.py`, `SessionGuard.impersonate` and `end_impersonation` in `guard.py`, the same in `adapters/django/session.py`, `StepUpRequirement.allow_impersonation` | `tests/test_impersonation.py`, `tests/test_django_impersonation.py` (with Django's own `login()` and a real session store), adapter tests, and `tests/test_access_gate_bridge.py` with AccessGate's policy. Reviewed twice by automated adversarial reviews during development; each finding has a regression test under "found in review" or "found in a second review" (the second found that Django's `login()` could flush the marker, and that the Django adapter did not ask about the actor on each request). No human audit |
| A relaxed binding accepts only a stricter earlier binding of the same client; an observed binding change is audited, re-bound, ends nothing by itself, and is never published as an enforced factor; the per-factor digests name what changed, hold neither a factor's name nor its value, cannot raise into validation, and never decide acceptance | `binding.py`, `guard.py`, `adapters/django/session.py`, `adapters/django/checks.py` | `tests/test_binding.py`, `tests/test_network_binding.py`, `tests/test_checks.py`, `tests/test_starlette_adapter.py`, `tests/test_flask_adapter.py` |
| The audit verification command reports findings by file and line, never prints the key, and does not report an unverified log as verified | `verify_audit.py` | `tests/test_verify_audit.py` |
| Outside Django the same checks hold: the engine fails closed, verifies state before acting on its timestamps, and agrees with the Django middleware on session state | `guard.py`, `_primitives.py` | `tests/test_guard.py` |
| The Starlette and Flask adapters verify before the application or any other hook runs, never name the reason to the client, and refuse a WebSocket handshake for an unbound session | `adapters/starlette.py`, `adapters/flask.py` | `tests/test_starlette_adapter.py`, `tests/test_flask_adapter.py` |
| In FastAPI, Starlette and Flask a handshake that is not on an exempt path gets a WebSocket only where a request of the same client with the same session would be served, and only for a page of this site or of a listed one. It changes nothing in the session, ends none, and marks none as used | `SessionGuard.evaluate_handshake` in `guard.py`, `_handshakes.py`, the adapters | `tests/test_handshakes.py` (which origins are which), `tests/test_guard_handshakes.py` (each way a session can be unusable), `tests/test_starlette_handshakes.py`, `tests/test_flask_handshakes.py` |
| A handshake of a Django site's WebSocket gets one only where a request of the same client with the same cookie would be served, and, on every path, only for a page that Django's own check of the `Origin` would take a form from. It changes nothing in the session | `adapters/django/websockets.py`, `adapters/django/session.py` | `tests/test_django_websockets.py` (each way a session can be unusable, in every kind of session store; the rule about origins against Django's own `CsrfViewMiddleware`), `tests/test_django_channels.py` (with the consumers and the router of Channels) |
| A request that is no activity (one of the `passive_paths`, a WebSocket handshake, a question at the `status_path`, and with `recheck_interval` the request of an `EventSource`) is verified and refused like any other, and moves neither the session's time of last use nor its record's, so the session times out while a page goes on asking. Nobody can use a session unseen by sending the header of an `EventSource`: whoever gets anything but an event stream for it was active. A page is told of its own session how long it lasts, and of one that is over nothing but that | `_activity.py`, `guard.py`, `registry.py`, `adapters/starlette.py`, `adapters/flask.py`, `adapters/django/session.py` | `tests/test_activity.py` (random orders of requests that count and that do not), `tests/test_starlette_activity.py`, `tests/test_flask_activity.py`, `tests/test_django_activity.py`, `tests/test_timeouts_docs.py`. During development the scripts of the two guides ran in Chromium against FastAPI and Django |
| With `recheck_interval` (`SESSION_ARMOR_RECHECK_INTERVAL` in Django), a WebSocket or an event stream is closed when its session is over: at once when the same process ended it, at the moment it times out, and otherwise at the next look. In Flask that is so for event streams, and a WebSocket asks with `recheck()` in its own loop. A look changes nothing, marks nobody as active, is never missed because it was too early, and does not close a connection for one failure. An application needs no code of its own for the end, its errors stay its own, other responses are finished, and nothing is left behind | `_live.py`, `_connections.py`, `SessionGuard.recheck` in `guard.py`, `registry.py`, `adapters/starlette.py`, `adapters/django/_live.py`, `adapters/django/session.py`, `adapters/flask.py` | `tests/test_recheck.py`, `tests/test_live_connections.py`, `tests/test_live_parts.py`, `tests/test_django_live.py`, `tests/test_django_websockets.py`, `tests/test_django_channels.py`, `tests/test_flask_live.py`, `tests/test_connections_docs.py`. During development also on real sockets with uvicorn (each of its WebSocket implementations) and hypercorn, in Django with daphne, gunicorn and waitress too, with Chromium as the client, and with about 16,000 random connections whose sessions ended at random moments: no end was missed. In Flask with its own server, gunicorn (threads and gevent) and waitress, and with Flask-Login, Flask-Session, Flask-Sock and Flask-SocketIO |
| A WebSocket in Flask that ends stores nothing that has been overtaken: with sessions on the server, one that was signed out while it was open does not come back, with a registry or without, and what other requests did to one that goes on stays | `adapters/flask.py` | `tests/test_flask_live.py`. During development with Flask-Session, which stored it again before |
| With a registry, the audit log tells the beginning and the end of each session once: one whose end it tells is refused from then on, and one that a failed answer or a rolled-back transaction left alive has no end in it, whatever a view does with the session | `_served.py`, `adapters/django/session.py`, `guard.py`, `adapters/starlette.py`, `adapters/flask.py` | `tests/test_django_lifecycle.py`, `tests/test_session_lifecycle.py`, `tests/test_starlette_lifecycle.py`, `tests/test_flask_lifecycle.py`: each case by hand, and random histories of sign-ins, sign-outs, failures and rollbacks after which the log and the registry have to agree |
| With a session engine that stores hashes, no session key is in the table, the cache or a query; a hash opens no session in any spelling, also on a database that takes different characters for equal, and cannot end or change the one it belongs to; a hash that the store has and that is sent as a cookie is audited whatever the request does. Otherwise the engines do what Django's do. During the change, servers with either engine serve the same session, and the conversion ends none | `adapters/django/backends/`, `adapters/django/management/`, `adapters/django/session.py`, `adapters/django/checks.py` | `tests/test_session_engines.py`, `tests/test_session_keys_docs.py`, `tests/test_checks.py` |
| The evidence that a Flask view reads is that of its own request, also after it made another request to its own application | `adapters/flask.py` | `tests/test_flask_lifecycle.py` |
| Sealed audit events: an altered, forged, unsigned, missing or replayed event is reported, in plain text and in JSON records, whatever stands before it on its line, and hooks cannot write the seal | `audit_integrity.py`, `adapters/django/audit.py` | `tests/test_audit_integrity.py`, `tests/test_session.py` |
| An audit event written as OCSF or ECS is valid in that schema, leaves out no value, is never lost to its translation, and stays verifiable when sealed, whatever text a client put into it | `siem.py`, `audit_integrity.py` | `tests/test_siem.py`, `tests/test_siem_docs.py`, and a check of every audit line that any test writes (`conftest.py`). The tests hold a table of the schemas' rules; during development the events were also validated against the JSON Schemas of OCSF 1.7 to 1.10 and Elastic's list of ECS 9.5.0 fields. Not tried with a live SIEM |
| Assurance evidence is versioned, subject-bound, ordered in time, and fresh, under the contract AccessGate names | `assurance.py` | `tests/test_assurance.py`, `tests/test_access_gate_bridge.py` |
| With a registry, a session is refused once its record is removed; a user reaches only their own records; the limit ends or refuses sessions as configured; a store failure never keeps a session alive or binds one; a registry is refused without `require_establish`; a key rotation keeps sessions and their records; a stale copy of the state cannot end the live session; ending all sessions reaches every record, in every order in which its calls to the store can fall among those of a request after a key rotation or of an impersonation that starts or ends; the database registry reads where it writes | `registry.py`, `_records.py`, `guard.py`, `adapters/django/session.py`, `adapters/django/sessions.py`, `adapters/django/registry/` | `tests/test_registry.py`, `tests/test_registry_orders.py`, `tests/test_django_registry.py`, and `tests/test_registry_database.py` on a database server (skipped on SQLite) |
| A message of an identity provider ends the sessions it names, those being signed in at that moment included, and none signed in since; an ID token from before it starts no session afterwards; a token that is forged, expired, used before, for someone else or of another kind ends nothing; keys that cannot be fetched and a store that fails are never answered as done | `identity_provider.py`, `_provider_records.py`, `guard.py`, `adapters/django/session.py`, `adapters/django/views.py`, `adapters/django/allauth.py`, `adapters/flask.py`, `adapters/starlette.py` | `tests/test_identity_provider.py` (with messages copied from the specifications and the providers' documentation), `tests/test_identity_provider_orders.py` (every order in which the calls to the store can fall), `tests/test_django_identity_provider.py`, `tests/test_allauth_bridge.py`, adapter tests, `tests/test_registry_database.py` on a database server, and `tests/test_identity_provider_docs.py`, which runs the guide's signature check against forged tokens and a key server that fails. Not run against a live provider |
| Network binding accepts only addresses inside the bound network, refuses prefixes shorter than /24 and /48, and keeps sessions bound to an exact address | `_primitives.py`, `guard.py`, `adapters/django/session.py` | `tests/test_network_binding.py`, `tests/test_django_registry.py` |
| A settings review never imports a class or a session engine named in the settings it is given, other than Django's and SessionArmor's own | `mcp/server.py` | `tests/test_mcp_tools.py` |
| The MCP server is bounded and read-only | `mcp/server.py` | `tests/test_mcp_server.py` |
| Release metadata and build inputs agree | `pyproject.toml`, `requirements/`, release tools | `tests/test_release_tools.py`, `tests/test_release_identity.py` |

## Evidence commands

Run from a clean checkout of the revision being assessed:

```bash
python -m pip install -e ".[dev]"
ruff check src tests tools
mypy src/session_armor --ignore-missing-imports
bandit -r src/session_armor tools
pip-audit
pytest --cov=session_armor --cov-branch --cov-report=term-missing
```

## Workflow evidence

The GitHub workflows are manual: only the owner starts them, and none runs on
a schedule (Dependabot checks dependencies weekly). Record which of them ran
for the assessed commit.

| Workflow | What it runs |
| --- | --- |
| `tests.yaml` | Ruff, mypy, and pytest with branch coverage on Python 3.10–3.14 with Django 5.2 and on Python 3.12–3.14 with Django 6.1, both also on the free-threaded 3.14; Django 4.2 in the `minimum-dependencies` job; the session registry on PostgreSQL in the `registry-database` job |
| `security.yaml` | Bandit and a dependency audit |
| `assurance.yaml` | The adversarial, MCP, and release suites, a hash-locked package build with a validated SBOM, and a `py.typed` check |
| `codeql.yaml` | CodeQL with the security-extended queries |
| `scorecard.yaml` | OpenSSF Scorecard |
| `publish.yaml` | Verification, a hash-locked build with a validated SBOM and checksums, and PyPI publication with PEP 740 attestations |

Keep the workflow URLs and logs, commit SHA, release checksums, SBOM, and PyPI
provenance as the evidence bundle; workflow artifacts expire.

## Manual evidence still required

- Independent design review and targeted penetration testing before
  high-impact deployment.
- Consumer tests of the exact middleware ordering, proxy path, session backend,
  identity claims, AccessGate policy set, audit sink, and failure and recovery
  paths.
- Repository settings from GitHub (see
  [secure development](SECURE_DEVELOPMENT.md#repository-controls)).
