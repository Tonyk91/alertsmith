"""Alertsmith — gated, auditable agent access to security alert triage."""

from .audit import AuditLog
from .corpus import generate, split
from .gate import Capability, Gate, GateViolation
from .models import ActionProposal, Alert, Severity, TriageResult, Verdict
from .server import AlertsmithService
from .triage import explain, rank, triage

__version__ = "0.1.0"

__all__ = [
    "AlertsmithService", "AuditLog", "Gate", "GateViolation", "Capability",
    "Alert", "ActionProposal", "Severity", "TriageResult", "Verdict",
    "generate", "split", "triage", "rank", "explain",
]
