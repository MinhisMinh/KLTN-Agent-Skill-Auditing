"""Versioned contracts for MG2C trusted-policy assessment."""
from __future__ import annotations

from enum import Enum

import pyarrow as pa


MG2C_SCHEMA_VERSION = "mg2c_assessment_v1"
POLICY_SCHEMA_VERSION = "mg2c_policy_v1"
MG2C_TOOL_VERSION = "0.1.0"
POLICY_ANALYSIS_METHOD = "deterministic_static_policy_match_v1"


class AssessmentState(str, Enum):
    PERMITTED = "PERMITTED"
    PROHIBITED = "PROHIBITED"
    POTENTIALLY_PROHIBITED = "POTENTIALLY_PROHIBITED"
    UNRESOLVED = "UNRESOLVED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class TargetStatus(str, Enum):
    RESOLVED = "RESOLVED"
    UNRESOLVED = "UNRESOLVED"
    NOT_REQUIRED = "NOT_REQUIRED"
    NOT_EVALUATED = "NOT_EVALUATED"


ASSESSMENT_SCHEMA = pa.schema(
    [
        pa.field("assessment_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("operation_id", pa.string(), nullable=False),
        pa.field("task_id", pa.string()),
        pa.field("policy_id", pa.string()),
        pa.field("policy_version", pa.string()),
        pa.field("assessment_state", pa.string(), nullable=False),
        pa.field("operation_type", pa.string(), nullable=False),
        pa.field("normalized_target", pa.string()),
        pa.field("target_status", pa.string(), nullable=False),
        pa.field("matched_rule_refs", pa.string(), nullable=False),
        pa.field("decision_reason", pa.string(), nullable=False),
        pa.field("evidence_refs", pa.string(), nullable=False),
        pa.field("analysis_method", pa.string(), nullable=False),
        pa.field("limitations", pa.string(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)


POLICY_COVERAGE_COLUMNS = (
    "case_id",
    "operation_count",
    "policy_available_operation_count",
    "resolved_target_count",
    "unresolved_target_count",
    "not_required_target_count",
    "not_evaluated_target_count",
    "permitted_count",
    "prohibited_count",
    "potentially_prohibited_count",
    "unresolved_count",
    "not_applicable_count",
)
