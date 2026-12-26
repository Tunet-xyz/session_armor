"""Framework-neutral session-assurance contracts with an optional Django adapter for session integrity, privacy-aware audit logging, and configurable request gates."""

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
from .step_up import StepUpRequirement

__all__ = [
    "ASSURANCE_CONTEXT_KEY",
    "ASSURANCE_SCHEMA",
    "AssuranceStatus",
    "AuditEmissionError",
    "AuditLogReport",
    "AuditSealer",
    "GateDecision",
    "GateOutcome",
    "SessionArmorError",
    "SessionAssurance",
    "SessionConfigurationError",
    "StepUpRequirement",
    "parse_audit_line",
    "verify_audit_entry",
    "verify_audit_log",
]

__version__ = "1.1.0"
