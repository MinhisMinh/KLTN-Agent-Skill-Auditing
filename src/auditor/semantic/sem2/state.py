"""Typed state for the fixed SEM2 LangGraph."""
from __future__ import annotations

from typing import Any, TypedDict


class Sem2State(TypedDict, total=False):
    run_id: str
    phase: str
    mode: str
    case_ids: list[str]
    documents: list[Any]
    document_rows: list[dict[str, Any]]
    claims: list[dict[str, Any]]
    evidence: list[dict[str, Any]]
    links: list[dict[str, Any]]
    coverage: list[dict[str, Any]]
    extraction_runs: list[dict[str, Any]]
    mg2_provenance: dict[str, Any]
    benchmark_provenance: dict[str, Any]
    _evidence_counts: dict[str, dict[str, Any]]
    trace_status: str
    extraction_fingerprint: str
    structured_output_capability: dict[str, Any]
    segment_status: list[dict[str, Any]]
    progress: dict[str, Any]
    completion_status: str
    batch_context: dict[str, Any]
