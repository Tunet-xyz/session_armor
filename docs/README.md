# SessionArmor documentation

Start with the [README](../README.md) for installation, settings, gates, and
audit customization. These documents go further.

## Guides

| Guide | Contents |
| --- | --- |
| [Notes example](../examples/notes/README.md) | A runnable Django project that uses SessionArmor and AccessGate together, with a ten-minute walkthrough |
| [Security model](security-model.md) | What SessionArmor mitigates, deployment assumptions, limitations, defaults, and the rollout checklist |
| [FastAPI, Starlette, Flask and other frameworks](frameworks.md) | The framework-neutral `SessionGuard` engine, its options, the Starlette and Flask adapters, WebSockets, proxies, and cookie sessions |
| [Session records, session limits and network binding](sessions.md) | Listing and ending a user's sessions, limiting concurrent sessions, the database registry, writing your own store, and binding to a network for IPv6 clients |
| [Timeouts and activity](timeouts.md) | What keeps a session alive and what does not, requests that a page sends by itself, asking how long a session lasts, and a script that warns the user before it ends |
| [Connections that stay open](connections.md) | Closing WebSockets and event streams when the session they were opened with is over, and verifying the WebSockets of a Django site: what each side sees, a page that connects again, several processes, and other frameworks |
| [Session keys that the server does not store](session-keys.md) | Django session engines that store a hash of the key, so a leaked session table opens no session: how to change to them, code that has to change, and what to do when the alarm comes |
| [Step-up authentication](step-up.md) | Recording which authentication methods a session has proven, requiring a method and its age for a sensitive action, and what the record does not establish |
| [Sign-outs an identity provider orders](identity-provider.md) | Ending sessions when Keycloak, Okta, Auth0, Google or another provider says so: back-channel logout, security events (CAEP, RISC) and Global Token Revocation, with a recipe for checking their signatures |
| [Impersonation](impersonation.md) | Support staff using a session in a user's place: a session that names the actor, ends after a set time, stays out of what a step-up guards, and returns to the actor's own |
| [Audit events for a SIEM](siem.md) | Writing audit events as OCSF or ECS, what each event and field becomes, rules to start with, and how sealed events stay verifiable |
| [Testing](testing.md) | Building real evidence in tests with `session_armor.testing` |
| [AccessGate integration](access-gate-integration.md) | Passing session-assurance evidence to AccessGate, long requests, schema compatibility, and testing |
| [MCP server](../mcp/README.md) | The local stdio server: settings review, reference tables, recipes, limits, and boundaries |

## Security

| Document | Contents |
| --- | --- |
| [NIST SP 800-63B-4, session management](nist-800-63b.md) | The session requirements by section, the time limits of each assurance level, and the opt-in deploy checks that compare your settings with them |
| [OWASP ASVS 5.0, session management](asvs-session-management.md) | Chapter V7, and what V4 and V16 say about WebSockets and the audit log, requirement by requirement: what SessionArmor covers, what it only supports, and what stays with the application |
| [Security policy](../SECURITY.md) | Supported versions, private vulnerability reporting, and response targets |
| [Threat model](THREAT_MODEL.md) | Assets, trust boundaries, threats, controls, and residual risks |
| [Security assurance](SECURITY_ASSURANCE.md) | The evidence behind each security claim, and what it does not establish |
| [Audit scope](AUDIT_SCOPE.md) | What a package security review covers and where to start |
| [Secure development](SECURE_DEVELOPMENT.md) | How changes are designed, tested, reviewed, and released |

## Releases and contributing

| Document | Contents |
| --- | --- |
| [Changelog](../CHANGELOG.md) | Changes in each version, and which versions reached PyPI |
| [Versioning policy](../VERSIONING.md) | SemVer and release rules shared by the Tunet libraries |
| [Release procedure](RELEASE.md) | Verification, build, and owner-approved publication |
| [Contributing](../CONTRIBUTING.md) | How to report issues and propose changes |
| [Code of conduct](../CODE_OF_CONDUCT.md) | Expected behavior in project spaces |

## Links

- [PyPI](https://pypi.org/project/SessionArmor/)
- [GitHub](https://github.com/Tunet-xyz/session_armor)
- [Product page](https://www.tunet.xyz/engineering/session-armor/)
- [Tunet open-source libraries](https://www.tunet.xyz/engineering/)
