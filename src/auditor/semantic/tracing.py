"""Optional metadata-only LangSmith emission."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from .config import SemanticConfig


def emit_metadata_trace(config: SemanticConfig, state: dict[str, Any]) -> str:
    if not config.tracing_enabled:
        return "disabled"
    try:
        from langsmith import Client

        client = Client(api_key=config.langsmith_api_key)
        run_id = UUID(state["run_id"])
        client.create_run(
            name="sem1-infrastructure-smoke-test",
            run_type="chain",
            id=run_id,
            project_name=config.langsmith_project,
            start_time=datetime.fromisoformat(state["started_at_utc"]),
            inputs={"schema_version": "sem1_infrastructure_pilot_v1", "mock": state["mock"]},
            extra={"metadata": {"model": config.model, "content_tracing": False}},
        )
        client.update_run(
            run_id,
            end_time=datetime.now(timezone.utc),
            outputs={"status": state.get("status"), "attempt_count": state.get("attempt_count", 0)},
            error=state.get("error_category"),
            project_name=config.langsmith_project,
        )
        return "emitted_metadata_only"
    except Exception:
        return "failed_nonfatal"
