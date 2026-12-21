"""MCP Elicitation URL Phish Guard: validates MCP URL-mode elicitation payloads."""
from .core import (
    ElicitationAuditReport,
    ElicitationGuardError,
    ElicitationPolicy,
    UrlFinding,
    audit_elicitation_request,
    audit_url,
    parse_guard_payload,
)

__version__ = "0.1.0"
__all__ = [
    "ElicitationAuditReport",
    "ElicitationGuardError",
    "ElicitationPolicy",
    "UrlFinding",
    "audit_elicitation_request",
    "audit_url",
    "parse_guard_payload",
]
