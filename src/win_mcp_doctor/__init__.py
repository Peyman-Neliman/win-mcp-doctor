"""win-mcp-doctor: Read-only Windows diagnostics & SARIF linter for MCP configs and logs."""

from __future__ import annotations

__version__ = "0.1.2"

from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.models import (
    AuditOptions,
    AuditReport,
    ExitCode,
    Finding,
    RuleSpec,
    Severity,
)
from win_mcp_doctor.rules import RULES, RULES_BY_ID

__all__ = [
    "RULES",
    "RULES_BY_ID",
    "AuditOptions",
    "AuditReport",
    "ExitCode",
    "Finding",
    "RuleSpec",
    "Severity",
    "__version__",
    "audit_targets",
]
