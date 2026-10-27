"""Deterministic, bounded LangGraph SEM1 smoke-test workflow."""
from __future__ import annotations

from datetime import datetime, timezone
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import tempfile
import time
from typing import Any, Callable
from uuid import uuid4

import pyarrow as pa
import pyarrow.parquet as pq
from langgraph.graph import END, START, StateGraph

from .checkpoint import CheckpointStore
from .config import SemanticConfig
from .contracts import ENDPOINT_HEALTH_SCHEMA, LLM_CALL_SCHEMA, SCHEMA_VERSION, TOOL_VERSION, WORKFLOW_RUN_SCHEMA
from .health import check_endpoint, utc_now
from .llm_client import ClientFailure, MockSemanticClient, OpenAICompatibleClient, SemanticClient
from .metrics import call_metrics
from .state import SemanticState
from .tracing import emit_metadata_trace
from .validation import sha256_file, validate_run


PROMPT = """You are validating an LLM inference endpoint.

Return exactly one valid JSON object with this structure:
{"status": "ok", "message": "SEM1 smoke test successful"}

Rules:
- Output ONLY the JSON object.
- Do not use Markdown code fences.
- Do not include explanations or extra text.
- Use double quotes for all JSON keys and strings.
- Do not call tools.
"""

def _package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def build_workflow(config: SemanticConfig, client: SemanticClient, checkpoint: CheckpointStore):
    def saved(fn: Callable[[SemanticState], dict[str, Any]]) -> Callable[[SemanticState], dict[str, Any]]:
        def wrapper(state: SemanticState) -> dict[str, Any]:
            update = fn(state)
            merged = dict(state)
            merged.update(update)
            checkpoint.save(merged)
            return update
        return wrapper

    @saved
    def validate_config_node(state: SemanticState) -> dict[str, Any]:
        return {"phase": "config_validated", "status": "running", "error_category": None}

    @saved
    def health_node(state: SemanticState) -> dict[str, Any]:
        health = check_endpoint(client, config)
        okay = health["endpoint_reachable"] and health["authenticated"] and health["model_loaded"]
        return {
            "phase": "health_checked",
            "health": health,
            "status": "running" if okay else "failed",
            "error_category": None if okay else health["error_category"] or "health",
        }

    @saved
    def prepare_node(state: SemanticState) -> dict[str, Any]:
        return {
            "phase": "request_prepared",
            "request": {"messages": [{"role": "user", "content": PROMPT}], "model": config.model},
        }

    @saved
    def invoke_node(state: SemanticState) -> dict[str, Any]:
        try:
            response = client.invoke(state["request"]["messages"])
            return {"phase": "invoked", "response": response, "attempt_count": response["attempts"]}
        except ClientFailure as exc:
            return {
                "phase": "invoke_failed", "status": "failed", "error_category": exc.category,
                "error_message": exc.safe_message, "attempt_count": exc.attempts,
            }

    @saved
    def validate_response_node(state: SemanticState) -> dict[str, Any]:
        response = state.get("response", {})
        content = response.get("content")
        if not isinstance(content, str) or not content.strip():
            return {"phase": "response_invalid", "status": "failed", "error_category": "invalid_response"}
        try:
            structured = json.loads(content)
        except json.JSONDecodeError:
            return {"phase": "response_invalid", "status": "failed", "error_category": "invalid_model_json"}
        if not isinstance(structured, dict) or structured.get("status") != "ok":
            return {"phase": "response_invalid", "status": "failed", "error_category": "unexpected_model_output"}
        if response.get("model") != config.model:
            return {"phase": "response_invalid", "status": "failed", "error_category": "model_identity_mismatch"}
        health = dict(state["health"])
        health["inference_passed"] = True
        return {"phase": "response_validated", "status": "succeeded", "health": health}

    @saved
    def metrics_node(state: SemanticState) -> dict[str, Any]:
        request = state.get("request", {"model": config.model, "messages": []})
        metrics = call_metrics(
            request, state.get("response"), status=state.get("status", "failed"),
            error=state.get("error_category"), attempts=state.get("attempt_count", 0),
        )
        return {"phase": "metrics_collected", "metrics": metrics, "finished_at_utc": utc_now()}

    @saved
    def persist_node(state: SemanticState) -> dict[str, Any]:
        return {"phase": "ready_to_persist"}

    graph = StateGraph(SemanticState)
    graph.add_node("validate_config", validate_config_node)
    graph.add_node("health", health_node)
    graph.add_node("prepare", prepare_node)
    graph.add_node("invoke", invoke_node)
    graph.add_node("validate_response", validate_response_node)
    graph.add_node("metrics", metrics_node)
    graph.add_node("persist", persist_node)
    graph.add_edge(START, "validate_config")
    graph.add_edge("validate_config", "health")
    graph.add_conditional_edges("health", lambda s: "prepare" if s.get("status") != "failed" else "metrics")
    graph.add_edge("prepare", "invoke")
    graph.add_conditional_edges("invoke", lambda s: "validate_response" if s.get("status") != "failed" else "metrics")
    graph.add_edge("validate_response", "metrics")
    graph.add_edge("metrics", "persist")
    graph.add_edge("persist", END)
    return graph.compile()


def _write_outputs(output_dir: Path, state: dict[str, Any], config: SemanticConfig) -> dict[str, Any]:
    if output_dir.exists():
        raise FileExistsError(f"output directory already exists: {output_dir}")
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{output_dir.name}.", dir=output_dir.parent))
    try:
        finished = datetime.fromisoformat(state["finished_at_utc"])
        started = datetime.fromisoformat(state["started_at_utc"])
        run_row = {
            "run_id": state["run_id"], "schema_version": SCHEMA_VERSION, "status": state["status"],
            "started_at_utc": state["started_at_utc"], "finished_at_utc": state["finished_at_utc"],
            "duration_ms": max(0.0, (finished - started).total_seconds() * 1000),
            "mock": state["mock"], "resumed": state.get("resumed", False), "model": config.model,
            "error_category": state.get("error_category"), "attempt_count": state.get("attempt_count", 0),
            "trace_status": state.get("trace_status", "disabled"),
        }
        call = state["metrics"]
        call_row = {
            "call_id": f"call-{state['run_id']}", "run_id": state["run_id"],
            "model_requested": config.model, **call,
        }
        health_row = {"run_id": state["run_id"], **state["health"]}
        tables = {
            "workflow_runs.parquet": pa.Table.from_pylist([run_row], schema=WORKFLOW_RUN_SCHEMA),
            "llm_calls.parquet": pa.Table.from_pylist([call_row], schema=LLM_CALL_SCHEMA),
            "endpoint_health.parquet": pa.Table.from_pylist([health_row], schema=ENDPOINT_HEALTH_SCHEMA),
        }
        for name, table in tables.items():
            pq.write_table(table, staging / name, compression="zstd")
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "run_id": state["run_id"],
            "created_at_utc": utc_now(),
            "status": state["status"],
            "immutable": True,
            "response_storage_policy": "hash_and_length_only_no_prompt_or_response_content",
            "configuration": config.public_dict(),
            "runtime": {
                "python": platform.python_version(), "os": platform.platform(),
                "packages": {name: _package_version(name) for name in ("httpx", "langgraph", "langsmith", "pyarrow")},
            },
            "provenance": {
                "workflow": "deterministic_langgraph_stategraph",
                "input_kind": "synthetic_benign_smoke_test",
                "mg2_access": "none",
            },
            "files": {},
        }
        for name in tables:
            manifest["files"][name] = {
                "sha256": sha256_file(staging / name), "bytes": (staging / name).stat().st_size,
                "rows": tables[name].num_rows,
            }
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        validation = validate_run(staging, require_validation_file=False)
        (staging / "run_validation.json").write_text(json.dumps(validation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if validation["status"] != "valid":
            raise ValueError(f"generated run failed validation: {validation['errors']}")
        os.replace(staging, output_dir)
        return {"output_dir": str(output_dir.resolve()), "run_id": state["run_id"], "status": state["status"], "validation": validation}
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def run_smoke_test(
    config: SemanticConfig,
    output_dir: Path,
    *,
    client: SemanticClient | None = None,
    mock_outcome: str = "success",
    run_id: str | None = None,
    checkpoint_path: Path | None = None,
) -> dict[str, Any]:
    identifier = run_id or str(uuid4())
    checkpoint_path = checkpoint_path or output_dir.with_name(output_dir.name + ".checkpoint.sqlite")
    checkpoint = CheckpointStore(checkpoint_path)
    prior = checkpoint.load(identifier)
    if prior and prior.get("phase") == "ready_to_persist":
        state = dict(prior)
        state["resumed"] = True
    else:
        state: dict[str, Any] = {
            "run_id": identifier, "phase": "initialized", "status": "running", "started_at_utc": utc_now(),
            "mock": config.mock, "resumed": prior is not None, "attempt_count": 0, "trace_status": "disabled",
        }
        chosen = client or (MockSemanticClient(config, mock_outcome) if config.mock else OpenAICompatibleClient(config))
        state = dict(build_workflow(config, chosen, checkpoint).invoke(state))
    state["trace_status"] = emit_metadata_trace(config, state)
    checkpoint.save(state)
    return _write_outputs(output_dir, state, config)
