"""Framework-neutral session-assurance contracts with an optional Django adapter for session integrity, privacy-aware audit logging, and configurable request gates."""

from ._activity import TimeLeft
from .assurance import (
    ASSURANCE_CONTEXT_KEY,
    ASSURANCE_SCHEMA,
    AssuranceStatus,
    SessionAssurance,
)
from .audit_integrity import (
    AuditLogReport,
    AuditSealer,
    parse_audit_line,
    verify_audit_entry,
    verify_audit_log,
)
from .decisions import GateDecision, GateOutcome
from .exceptions import AuditEmissionError, SessionArmorError, SessionConfigurationError
from .guard import ClientContext, SessionArmorConfig, SessionGuard, SessionIdentity, SessionVerdict
from .registry import (
    InMemorySessionRegistry,
    ProviderKeys,
    ProviderSessionRegistry,
    SessionLimitExceeded,
    SessionRecord,
    SessionRegistry,
)
from .step_up import StepUpRequirement

__all__ = [
    "ASSURANCE_CONTEXT_KEY",
    "ASSURANCE_SCHEMA",
    "AssuranceStatus",
    "AuditEmissionError",
    "AuditLogReport",
    "AuditSealer",
    "ClientContext",
    "GateDecision",
    "GateOutcome",
    "InMemorySessionRegistry",
    "ProviderKeys",
    "ProviderSessionRegistry",
    "SessionArmorConfig",
    "SessionArmorError",
    "SessionAssurance",
    "SessionConfigurationError",
    "SessionGuard",
    "SessionIdentity",
    "SessionLimitExceeded",
    "SessionRecord",
    "SessionRegistry",
    "SessionVerdict",
    "StepUpRequirement",
    "TimeLeft",
    "parse_audit_line",
    "verify_audit_entry",
    "verify_audit_log",
]

__version__ = "1.2.0"
