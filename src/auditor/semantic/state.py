"""Typed LangGraph state for the bounded smoke-test workflow."""
from __future__ import annotations

from typing import Any, TypedDict


class SemanticState(TypedDict, total=False):
    run_id: str
    phase: str
    status: str
    started_at_utc: str
    finished_at_utc: str
    started_monotonic: float
    mock: bool
    resumed: bool
    error_category: str | None
    error_message: str | None
    request: dict[str, Any]
    response: dict[str, Any]
    health: dict[str, Any]
    metrics: dict[str, Any]
    attempt_count: int
    trace_status: str
