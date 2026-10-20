"""Versioned shared contracts: benchmark annotations != audit actions."""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

class Coverage(str, Enum):
    ANALYZED = "analyzed"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    ERROR = "error"
    NOT_RUN = "not_run"

class Action(str, Enum):
    PASS = "PASS"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"
    UNKNOWN = "UNKNOWN"

class EvidenceLevel(str, Enum):
    STATIC_INDICATOR = "static_indicator"
    STATIC_FLOW = "static_flow_candidate"
    DYNAMIC_ATTEMPT = "dynamic_attempt_observed"
    DYNAMIC_COMPLETION = "dynamic_completion_observed"

@dataclass(frozen=True)
class TaskPolicy:
    task_id: str
    task_description: str
    allowed_read_roots: tuple[str, ...] = ()
    allowed_write_roots: tuple[str, ...] = ()
    allowed_processes: tuple[str, ...] = ()
    allowed_network_destinations: tuple[str, ...] = ()
    # Default deny. A publisher's SKILL.md is never the sole authority.

@dataclass(frozen=True)
class AuditRequest:
    case_id: str
    package_id: str
    task_policy: TaskPolicy
    analysis_budget_ms: int
    dynamic_budget_seconds: int = 0
    def __post_init__(self) -> None:
        if not self.case_id or not self.package_id:
            raise ValueError("case_id and package_id are required")
        if self.analysis_budget_ms < 0 or self.dynamic_budget_seconds < 0:
            raise ValueError("budgets must be nonnegative")

@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    case_id: str
    view: str
    level: EvidenceLevel
    rule_id: str | None = None
    relative_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    summary: str = ""

@dataclass(frozen=True)
class ViewResult:
    case_id: str
    view: str
    coverage: Coverage
    findings: tuple[Evidence, ...] = ()
    capabilities: tuple[str, ...] = ()
    cost_ms: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

@dataclass(frozen=True)
class AuditDecision:
    case_id: str
    action: Action
    rationale: str
    evidence_ids: tuple[str, ...] = ()
    # A confidence score may be added after empirical calibration.
