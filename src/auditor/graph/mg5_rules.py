"""Transparent deterministic MG5 rule baselines with explicit abstention."""
from __future__ import annotations

from collections import Counter
from typing import Any


RULE_DEFINITIONS: dict[str, dict[str, str]] = {
    "R0_CANDIDATE_ONLY": {
        "rule": "Predict positive for every eligible MG3 candidate.",
        "threshold": "none",
        "abstention": "never",
        "limitation": "Measures the precision of treating candidate existence as risk; not a deployment rule.",
    },
    "R1_STATIC_FLOW": {
        "rule": "Predict positive only for STATICALLY_SUPPORTED MG2B flows; abstain otherwise.",
        "threshold": "flow_status == STATICALLY_SUPPORTED",
        "abstention": "missing, mixed, or POSSIBLE_BUT_UNRESOLVED flow evidence",
        "limitation": "Static flow support establishes a relationship, not malicious intent.",
    },
    "R2_HIGH_IMPACT_OPERATION": {
        "rule": "Predict positive for a resolved high-impact sink operation with a sink span; abstain otherwise.",
        "threshold": "sink type in high-impact set and resolved sink evidence",
        "abstention": "missing/unresolved operation or missing sink span",
        "limitation": "Can over-predict authorized operations, especially when trusted policy is unavailable.",
    },
    "R3_POLICY_AWARE": {
        "rule": "With trusted policy only: prohibited is positive, permitted/not-applicable is negative.",
        "threshold": "trusted policy assessment category",
        "abstention": "potentially prohibited or unresolved policy state",
        "limitation": "Not applicable when no independently supplied trusted policy is bound.",
    },
    "R4_EVIDENCE_FUSION": {
        "rule": "Use trusted resolved policy first; otherwise require supported flow and resolved endpoints.",
        "threshold": "resolved policy or supported flow plus resolved source/sink operations",
        "abstention": "unresolved authorization, unresolved flow, or incomplete endpoint resolution",
        "limitation": "A positive remains a deterministic baseline prediction, not proof of malicious intent.",
    },
    "R5_CANDIDATE_TYPE_ONLY": {
        "rule": "Predict positive for flow/policy candidate categories and abstain on unresolved-operation candidates.",
        "threshold": "candidate taxonomy only",
        "abstention": "UNRESOLVED_HIGH_IMPACT_OPERATION",
        "limitation": "Diagnoses taxonomy shortcut learning; candidate type is not risk ground truth.",
    },
}


HIGH_IMPACT = frozenset({"FILE_WRITE", "PROCESS_EXEC", "NETWORK_SEND", "DYNAMIC_EXEC"})
FLOW_TYPES = frozenset(
    {
        "SOURCE_TO_SINK_CANDIDATE", "SENSITIVE_READ_TO_NETWORK_CANDIDATE",
        "INPUT_TO_PROCESS_EXEC_CANDIDATE", "INPUT_TO_DYNAMIC_EXEC_CANDIDATE",
    }
)


def _decision(
    prediction: int | None, reason: str, *, applicability: str = "applicable"
) -> dict[str, Any]:
    return {
        "predicted_label": prediction,
        "predicted_probability": None,
        "abstained": prediction is None,
        "applicability": applicability,
        "decision_reason": reason,
    }


def rule_decision(name: str, row: dict[str, Any]) -> dict[str, Any]:
    if name == "R0_CANDIDATE_ONLY":
        return _decision(1, "candidate_exists")
    if name == "R1_STATIC_FLOW":
        if row.get("flow_status") == "STATICALLY_SUPPORTED":
            return _decision(1, "statically_supported_flow")
        return _decision(None, "flow_missing_or_unresolved")
    if name == "R2_HIGH_IMPACT_OPERATION":
        if (
            row.get("sink_operation_type") in HIGH_IMPACT
            and row.get("sink_resolution_status") == "RESOLVED"
            and row.get("sink_span_present") is True
        ):
            reason = (
                "high_impact_operation_without_trusted_policy"
                if not row.get("trusted_policy_available")
                else "resolved_high_impact_operation"
            )
            return _decision(1, reason)
        return _decision(None, "high_impact_operation_evidence_incomplete")
    if name == "R3_POLICY_AWARE":
        if not row.get("trusted_policy_available"):
            return _decision(
                None, "not_applicable_no_trusted_policy",
                applicability="not_applicable_no_trusted_policy",
            )
        state = row.get("policy_assessment")
        if state == "PROHIBITED":
            return _decision(1, "trusted_policy_prohibited")
        if state in {"PERMITTED", "NOT_APPLICABLE"}:
            return _decision(0, "trusted_policy_permitted_or_not_applicable")
        return _decision(None, "trusted_policy_unresolved_or_potential")
    if name == "R4_EVIDENCE_FUSION":
        if row.get("trusted_policy_available"):
            state = row.get("policy_assessment")
            if state == "PROHIBITED":
                return _decision(1, "trusted_policy_prohibited")
            if state in {"PERMITTED", "NOT_APPLICABLE"}:
                return _decision(0, "trusted_policy_permitted_or_not_applicable")
        if (
            row.get("flow_status") == "STATICALLY_SUPPORTED"
            and row.get("source_resolution_status") == "RESOLVED"
            and row.get("sink_resolution_status") == "RESOLVED"
        ):
            return _decision(1, "supported_flow_with_resolved_endpoints")
        return _decision(None, "fusion_evidence_unresolved")
    if name == "R5_CANDIDATE_TYPE_ONLY":
        if row.get("candidate_type") in FLOW_TYPES | {"POLICY_CONFLICT_CANDIDATE"}:
            return _decision(1, "candidate_taxonomy_shortcut")
        return _decision(None, "unresolved_operation_candidate_type")
    raise ValueError(f"Unknown MG5 rule baseline: {name}")


def apply_rule_baselines(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for row in sorted(rows, key=lambda value: str(value["candidate_id"])):
        for name in RULE_DEFINITIONS:
            output.append({"candidate_id": row["candidate_id"], "baseline_name": name, **rule_decision(name, row)})
    return output


def rule_coverage(rows: list[dict[str, Any]]) -> dict[str, Any]:
    decisions = apply_rule_baselines(rows)
    by_rule: dict[str, Any] = {}
    for name, definition in RULE_DEFINITIONS.items():
        selected = [row for row in decisions if row["baseline_name"] == name]
        counts = Counter(
            "abstained" if row["abstained"] else f"predicted_{row['predicted_label']}"
            for row in selected
        )
        applicability = Counter(str(row["applicability"]) for row in selected)
        by_rule[name] = {
            **definition,
            "candidate_count": len(selected),
            "predicted_positive_count": counts["predicted_1"],
            "predicted_negative_count": counts["predicted_0"],
            "abstained_count": counts["abstained"],
            "coverage": (
                (len(selected) - counts["abstained"]) / len(selected) if selected else None
            ),
            "applicability_counts": dict(sorted(applicability.items())),
        }
    return {
        "status": "descriptive_label_free_rule_coverage",
        "candidate_count": len(rows),
        "contains_accuracy_metrics": False,
        "baselines": by_rule,
    }
