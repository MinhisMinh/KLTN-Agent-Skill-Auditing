"""Endpoint readiness checks with honest remote-GPU availability."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .config import SemanticConfig
from .llm_client import ClientFailure, SemanticClient


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def collect_gpu_telemetry() -> dict[str, Any]:
    # The OpenAI-compatible endpoint does not expose trusted GPU metrics. Running
    # nvidia-smi here would describe the local client, not the Kaggle server.
    return {
        "gpu_telemetry_status": "unavailable_remote_not_exposed",
        "gpu_count": None,
        "gpu_memory_used_mb": None,
    }


def check_endpoint(client: SemanticClient, config: SemanticConfig) -> dict[str, Any]:
    row: dict[str, Any] = {
        "checked_at_utc": utc_now(),
        "process_started": False,
        "endpoint_reachable": False,
        "authenticated": False,
        "model_loaded": False,
        "inference_passed": False,
        "model": config.model,
        "latency_ms": None,
        "error_category": None,
        **collect_gpu_telemetry(),
    }
    try:
        models, latency = client.check_models()
        row.update(process_started=True, endpoint_reachable=True, authenticated=True, latency_ms=latency)
        row["model_loaded"] = config.model in models
        if not row["model_loaded"]:
            row["error_category"] = "model_not_loaded"
    except ClientFailure as exc:
        row["error_category"] = exc.category
        if exc.category == "authentication":
            row.update(process_started=True, endpoint_reachable=True)
        elif exc.category not in {"unreachable", "timeout"}:
            row.update(process_started=True, endpoint_reachable=True, authenticated=True)
    return row
