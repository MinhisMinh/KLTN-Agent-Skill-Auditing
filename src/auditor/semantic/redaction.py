"""Conservative secret redaction and artifact scanning."""
from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY = re.compile(r"(?i)(api[_-]?key|token|authorization|secret|password)")
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
KNOWN_SECRET = re.compile(r"\b(?:hf_[A-Za-z0-9]{12,}|sk-[A-Za-z0-9_-]{12,}|lsv2_[A-Za-z0-9_-]{12,})\b")


def redact(value: Any, *, key: str = "") -> Any:
    if SENSITIVE_KEY.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): redact(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, tuple):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return KNOWN_SECRET.sub("[REDACTED]", BEARER.sub("Bearer [REDACTED]", value))
    return value


def secret_findings(text: str) -> list[str]:
    findings: list[str] = []
    if BEARER.search(text):
        findings.append("bearer_credential")
    if KNOWN_SECRET.search(text):
        findings.append("known_token_prefix")
    return findings
