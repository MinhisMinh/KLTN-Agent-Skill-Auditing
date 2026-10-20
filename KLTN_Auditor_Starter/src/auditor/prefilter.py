"""Conservative research prefilter. REVIEW != MALICIOUS; no auto-BLOCK.

The thresholds are hypotheses for a pipeline smoke test, not a calibrated detector.
"""
from __future__ import annotations
from .contracts import Action, AuditDecision

def decide(row: dict) -> AuditDecision:
    case_id = str(row["case_id"])
    def present(name: str) -> bool:
        return int(row.get("has_" + name) or 0) > 0
    if present("API_DYNAMIC_CODE") and present("ENC_BASE64_LONG"):
        return AuditDecision(case_id, Action.REVIEW, "Combined dynamic-code and long encoded-text indicators; verify intent and data flow")
    if present("API_PROCESS_EXEC") or present("API_PRIVILEGE"):
        return AuditDecision(case_id, Action.REVIEW, "Sensitive execution or privilege-related indicator; context needed")
    if int(row.get("files_python_ast_parse_error") or 0) > 0:
        return AuditDecision(case_id, Action.UNKNOWN, "Parser coverage incomplete")
    return AuditDecision(case_id, Action.UNKNOWN, "No conclusive indicator; other views and task policy not evaluated")
