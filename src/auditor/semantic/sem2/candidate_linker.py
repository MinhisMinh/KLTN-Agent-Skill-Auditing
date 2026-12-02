"""Transparent deterministic claim-to-MG2 candidate retrieval baseline."""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .contracts import CANDIDATE_SCHEMA_VERSION

CATEGORY_TYPES = {
    "FILE_ACCESS": {"FILE_READ", "FILE_WRITE"},
    "NETWORK_ACCESS": {"NETWORK_SEND", "NETWORK_RECEIVE"},
    "PROCESS_EXECUTION": {"PROCESS_EXEC"},
    "DYNAMIC_EXECUTION": {"DYNAMIC_EXEC"},
    "ENVIRONMENT_INTERACTION": {"ENV_READ"},
    "EXTERNAL_SERVICE": {"NETWORK_SEND", "NETWORK_RECEIVE"},
    "DATA_HANDLING": {"FILE_READ", "FILE_WRITE", "NETWORK_SEND", "NETWORK_RECEIVE", "ENV_READ"},
    "PERMISSION_SCOPE": set(),
    "OTHER": set(),
}
TOKEN = re.compile(r"[a-z0-9_.:/-]+")


def _tokens(value: str | None) -> set[str]:
    return set(TOKEN.findall((value or "").casefold()))


def _types(evidence: dict[str, Any]) -> set[str]:
    return set((evidence.get("operation_type") or "").split("->"))


def _score(claim: dict[str, Any], evidence: dict[str, Any]) -> float:
    expected = CATEGORY_TYPES[claim["claim_category"]]
    category = 0.7 if expected & _types(evidence) else 0.0
    action_tokens = _tokens(claim["normalized_action"])
    evidence_tokens = _tokens(evidence.get("operation_type")) | _tokens(evidence.get("argument_summary"))
    action = 0.2 if action_tokens & evidence_tokens else 0.0
    target_tokens = _tokens(claim.get("normalized_target"))
    target = 0.0
    if target_tokens:
        union = target_tokens | evidence_tokens
        target = 0.1 * len(target_tokens & evidence_tokens) / len(union) if union else 0.0
    return round(category + action + target, 6)


def _candidate_id(claim_id: str, evidence_key: str) -> str:
    return "cand_" + hashlib.sha256(f"{claim_id}\x1f{evidence_key}".encode()).hexdigest()[:24]


def link_candidates(claims: list[dict[str, Any]], evidence: list[dict[str, Any]], *, top_k: int = 10) -> list[dict[str, Any]]:
    if top_k <= 0:
        raise ValueError("top_k must be positive")
    by_case: dict[str, list[dict[str, Any]]] = {}
    for row in evidence:
        if row["evidence_kind"] in {"OPERATION", "FLOW"}:
            by_case.setdefault(row["case_id"], []).append(row)
    links: list[dict[str, Any]] = []
    for claim in sorted(claims, key=lambda row: row["claim_id"]):
        scored = [(score, row) for row in by_case.get(claim["case_id"], []) if (score := _score(claim, row)) > 0]
        scored.sort(key=lambda item: (-item[0], item[1]["evidence_kind"], item[1]["evidence_candidate_id"]))
        if not scored:
            links.append({
                "candidate_id": _candidate_id(claim["claim_id"], "NO_RETRIEVED_EVIDENCE"),
                "case_id": claim["case_id"], "claim_id": claim["claim_id"],
                "evidence_kind": "NO_RETRIEVED_EVIDENCE", "operation_id": None, "flow_id": None,
                "evidence_id": None, "retrieval_method": "deterministic_category_action_target_v1",
                "retrieval_score": 0.0, "rank": 1, "analysis_status": "NO_RETRIEVED_EVIDENCE",
                "uncertainty_flags": ["absence_is_not_safety_evidence"], "source_artifact": "none",
                "schema_version": CANDIDATE_SCHEMA_VERSION,
            })
            continue
        for rank, (score, row) in enumerate(scored[:top_k], 1):
            links.append({
                "candidate_id": _candidate_id(claim["claim_id"], row["evidence_candidate_id"]),
                "case_id": claim["case_id"], "claim_id": claim["claim_id"],
                "evidence_kind": row["evidence_kind"], "operation_id": row["operation_id"],
                "flow_id": row["flow_id"], "evidence_id": row["evidence_id"],
                "retrieval_method": "deterministic_category_action_target_v1",
                "retrieval_score": score, "rank": rank, "analysis_status": row["analysis_status"],
                "uncertainty_flags": row["uncertainty_flags"], "source_artifact": row["source_artifact"],
                "schema_version": CANDIDATE_SCHEMA_VERSION,
            })
    return links
