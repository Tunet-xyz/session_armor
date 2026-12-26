"""Who may do what. Every rule of the application is in this file.

AccessGate denies by default: an action no policy allows is refused. A deny
from any policy wins over an allow from another.
"""

from access_gate import (
    AuthenticatedPolicy,
    AuthorizationEngine,
    OwnerPolicy,
    RolePolicy,
    SessionAssurancePolicy,
    Subject,
)
from access_gate.adapters.django import DjangoAuthorizer

POLICIES = [
    # Every action needs a session SessionArmor verified on this request.
    # This policy only ever denies: a valid session grants nothing by itself.
    SessionAssurancePolicy(),
    # Deleting also needs a sign-in within the last five minutes.
    SessionAssurancePolicy(actions={"note.delete"}, max_session_age=300, name="recent_login"),
    AuthenticatedPolicy(actions={"note.list", "note.create"}),
    OwnerPolicy(actions={"note.read"}),
    RolePolicy({"moderator"}, actions={"note.delete"}),
]


def build_engine(audit_sink=None) -> AuthorizationEngine:
    return AuthorizationEngine(POLICIES, audit_sink=audit_sink)


def subject_from_request(request) -> Subject:
    """Describe the signed-in user to AccessGate: its id and its group names."""

    user = request.user
    if user.is_authenticated is not True:
        return Subject("", authenticated=False)
    return Subject(
        str(user.pk),
        authenticated=True,
        roles=frozenset(user.groups.values_list("name", flat=True)),
    )


def build_authorizer() -> DjangoAuthorizer:
    try:
        # AccessGate 1.3: one log line per decision on "access_gate.audit".
        from access_gate.observability import LoggingAuditSink
    except ImportError:
        sink = None
    else:
        sink = LoggingAuditSink()
    return DjangoAuthorizer(build_engine(sink), subject_resolver=subject_from_request)


authorizer = build_authorizer()
