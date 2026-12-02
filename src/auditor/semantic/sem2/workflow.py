"""Fixed LangGraph orchestration and immutable SEM2 artifact publication."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import tempfile
from typing import Any
from uuid import UUID, uuid4

import pyarrow as pa
import pyarrow.parquet as pq
from langgraph.graph import END, START, StateGraph

from ..config import SemanticConfig
from ..llm_client import OpenAICompatibleClient, SemanticClient
from .candidate_linker import link_candidates
from .checkpoint import CHECKPOINT_SCHEMA_VERSION, SegmentKey, Sem2Checkpoint
from .claim_extractor import MockClaimClient, extract_segment, validate_cached_claims
from .contracts import CLAIM_SCHEMA_VERSION, SEM2_SCHEMA_VERSION, SEM3_INTERFACE_VERSION, TABLE_SCHEMAS, TOOL_VERSION
from .evidence_retriever import retrieve_case_evidence
from .loader import SOURCE_DECODING_VERSION, Document, estimate_tokens, load_documents, segment_document
from .prompts.claim_extraction_v5 import PROMPT_CONTENT_SHA256, PROMPT_VERSION, SYSTEM_PROMPT
from .structured_output import (
    probe_expected_payload, probe_json_schema, structured_output_identity,
    structured_output_request,
)
from .state import Sem2State
from .validation import validate_sem2_run


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _version(name: str) -> str | None:
    try: return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError: return None


def _source_fingerprint(root: Path, documents: list[Document]) -> str:
    if root.is_file():
        from auditor.graph.p1_adapter import sha256_file
        return sha256_file(root)
    digest = hashlib.sha256()
    for doc in sorted(documents, key=lambda item: item.case_id):
        digest.update(doc.case_id.encode()); digest.update((doc.document_sha256 or "").encode())
    return digest.hexdigest()


def inference_fingerprint(config: SemanticConfig, *, max_segment_tokens: int) -> str:
    payload = {
        "claim_schema_version": CLAIM_SCHEMA_VERSION,
        "max_output_tokens": config.max_tokens,
        "max_segment_tokens": max_segment_tokens,
        "mock": config.mock,
        "model_id": config.model,
        "prompt_content_sha256": PROMPT_CONTENT_SHA256,
        "prompt_version": PROMPT_VERSION,
        "source_decoding_version": SOURCE_DECODING_VERSION,
        "structured_output": structured_output_identity(config.structured_output_mode),
        "temperature": config.temperature,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _segment_key(workflow_id: str, document: Document, segment: Any, config: SemanticConfig, fingerprint: str) -> SegmentKey:
    return SegmentKey(
        workflow_id=workflow_id, case_id=document.case_id,
        document_sha256=document.document_sha256 or "", start_line=segment.start_line,
        end_line=segment.end_line,
        segment_sha256=hashlib.sha256(segment.text.encode("utf-8")).hexdigest(),
        model_id=config.model, prompt_version=PROMPT_VERSION,
        prompt_sha256=PROMPT_CONTENT_SHA256, claim_schema_version=CLAIM_SCHEMA_VERSION,
        inference_fingerprint=fingerprint,
    )


def _document_rows(documents: list[Document], max_segment_tokens: int) -> list[dict[str, Any]]:
    return [{
        "case_id": doc.case_id, "skill_id": doc.skill_id, "document_path": doc.document_path,
        "original_dataset": doc.original_dataset, "original_folder": doc.original_folder,
        "original_relative_path": doc.original_relative_path,
        "source_kind": doc.source_kind, "load_status": doc.load_status,
        "document_sha256": doc.document_sha256, "size_bytes": doc.size_bytes,
        "character_count": doc.character_count, "line_count": doc.line_count,
        "estimated_tokens": doc.estimated_tokens,
        "segment_count": len(segment_document(doc, max_segment_tokens=max_segment_tokens)),
        "failure_reason": doc.failure_reason,
    } for doc in documents]


def _coverage(case_ids: list[str], document_rows: list[dict[str, Any]], runs: list[dict[str, Any]], claims: list[dict[str, Any]], evidence_counts: dict[str, dict[str, Any]], links: list[dict[str, Any]]) -> list[dict[str, Any]]:
    documents = {row["case_id"]: row for row in document_rows}
    statuses = {row["case_id"]: row["status"] for row in runs}
    output = []
    for case_id in case_ids:
        counts = evidence_counts.get(case_id, {})
        case_links = [row for row in links if row["case_id"] == case_id]
        output.append({
            "case_id": case_id, "document_status": documents[case_id]["load_status"],
            "extraction_status": statuses.get(case_id, "NOT_ATTEMPTED"),
            "claim_count": sum(row["case_id"] == case_id for row in claims),
            "operation_count": int(counts.get("operation_count", 0)), "flow_count": int(counts.get("flow_count", 0)),
            "flow_evidence_count": int(counts.get("flow_evidence_count", 0)), "link_count": len(case_links),
            "no_retrieved_evidence_count": sum(row["evidence_kind"] == "NO_RETRIEVED_EVIDENCE" for row in case_links),
            "policy_coverage_status": str(counts.get("policy_coverage_status", "NOT_RETRIEVED")),
        })
    return output


def _trace_metadata(config: SemanticConfig, state: dict[str, Any]) -> str:
    if not config.tracing_enabled: return "disabled"
    try:
        from langsmith import Client
        client = Client(api_key=config.langsmith_api_key)
        identifier = UUID(state["run_id"])
        client.create_run(name="sem2-evidence-grounding", run_type="chain", id=identifier,
            project_name=config.langsmith_project, inputs={"schema_version": SEM2_SCHEMA_VERSION, "case_count": len(state["case_ids"]), "mode": state["mode"]},
            extra={"metadata": {"content_tracing": False, "model": config.model}})
        client.update_run(identifier, outputs={"claim_count": len(state["claims"]), "candidate_count": len(state["links"])}, project_name=config.langsmith_project)
        return "emitted_metadata_only"
    except Exception: return "failed_nonfatal"


def _publish(output_dir: Path, state: dict[str, Any], config: SemanticConfig, benchmark_root: Path | None) -> dict[str, Any]:
    if output_dir.exists(): raise FileExistsError(f"output directory already exists: {output_dir}")
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{output_dir.name}.", dir=output_dir.parent))
    try:
        values = {
            "document_inventory.parquet": state["document_rows"], "semantic_claims.parquet": state["claims"],
            "evidence_candidates.parquet": state["evidence"], "claim_evidence_candidates.parquet": state["links"],
            "case_coverage.parquet": state["coverage"], "extraction_runs.parquet": state["extraction_runs"],
        }
        tables: dict[str, pa.Table] = {}
        for name, schema in TABLE_SCHEMAS.items():
            table = pa.Table.from_pylist(values[name], schema=schema); tables[name] = table
            pq.write_table(table, staging / name, compression="zstd")
        file_meta = {name: {"sha256": _sha(staging / name), "size_bytes": (staging / name).stat().st_size, "row_count": table.num_rows, "schema_version": SEM2_SCHEMA_VERSION} for name, table in tables.items()}
        sem3 = {
            "interface_version": SEM3_INTERFACE_VERSION, "sem2_schema_version": SEM2_SCHEMA_VERSION,
            "run_id": state["run_id"], "tables": file_meta,
            "join_contracts": [
                "semantic_claims.claim_id -> claim_evidence_candidates.claim_id",
                "document_inventory.case_id -> semantic_claims.case_id",
                "claim_evidence_candidates operation_id/flow_id/evidence_id are case-scoped MG2 references",
            ],
            "interpretation_constraints": [
                "candidate links are retrieval hypotheses, not semantic contradictions",
                "NO_RETRIEVED_EVIDENCE is not evidence of safety",
                "static flow status is not observed runtime behavior",
                "policy unavailable or unevaluated is neither compliant nor violating",
            ],
        }
        (staging / "sem3_input_contract.json").write_text(json.dumps(sem3, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        manifest = {
            "schema_version": SEM2_SCHEMA_VERSION, "tool_version": TOOL_VERSION, "run_id": state["run_id"],
            "created_at_utc": _now(), "mode": state["mode"], "immutable": True,
            "selection": {"case_ids": state["case_ids"], "case_count": len(state["case_ids"])},
            "benchmark": ({"source_kind": "zip" if benchmark_root.is_file() else "directory", "selected_content_fingerprint": _source_fingerprint(benchmark_root, state["documents"])} if benchmark_root is not None else state["benchmark_provenance"]),
            "mg2_provenance": state.get("mg2_provenance", {"status": "not_used"}),
            "model": {"model_id": config.model, "mock": config.mock, "prompt_version": PROMPT_VERSION, "prompt_content_sha256": PROMPT_CONTENT_SHA256, "temperature": config.temperature, "max_tokens": config.max_tokens},
            "structured_output": {**structured_output_identity(config.structured_output_mode), "capability_check": state.get("structured_output_capability")},
            "extraction_fingerprint": state.get("extraction_fingerprint"),
            "completion_status": state.get("completion_status", "COMPLETED"),
            "data_handling": "bounded claim text and source hashes; no full documents, prompts, model responses, endpoint URLs, credentials, or chain-of-thought",
            "trace_status": state.get("trace_status", "disabled"),
            "runtime": {"python": platform.python_version(), "os": platform.platform(), "packages": {name: _version(name) for name in ("langgraph", "langsmith", "httpx", "pyarrow")}},
            "files": file_meta,
        }
        if state.get("batch_context") is not None:
            manifest["batch"] = state["batch_context"]
        manifest.update(state.get("manifest_extra", {}))
        if state.get("batch_context") is not None and state.get("segment_status") is not None:
            segment_status = {
                "checkpoint_schema_version": CHECKPOINT_SCHEMA_VERSION,
                "workflow_id": state["run_id"],
                "summary": state.get("progress", {}),
                "segments": state["segment_status"],
            }
            path = staging / "segment_status.json"
            path.write_text(json.dumps(segment_status, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            manifest["auxiliary_files"] = {
                "segment_status.json": {"sha256": _sha(path), "size_bytes": path.stat().st_size}
            }
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        validation = validate_sem2_run(staging, benchmark_root=benchmark_root, require_validation_file=False)
        (staging / "run_validation.json").write_text(json.dumps(validation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if validation["status"] != "valid": raise ValueError(f"generated SEM2 run failed validation: {validation['errors']}")
        os.replace(staging, output_dir)
        return {
            "status": state.get("completion_status", "COMPLETED"),
            "run_id": state["run_id"], "output_dir": str(output_dir.resolve()),
            "validation": validation, "progress": state.get("progress", {}),
        }
    except Exception:
        shutil.rmtree(staging, ignore_errors=True); raise


def _sha(path: Path) -> str:
    from auditor.graph.p1_adapter import sha256_file
    return sha256_file(path)


def run_sem2(*, benchmark_root: Path, case_ids: list[str], output_dir: Path, config: SemanticConfig,
             mg2_integration_dir: Path | None = None, client: SemanticClient | None = None,
             mode: str = "full", top_k: int = 10, max_bytes: int = 131072,
             max_characters: int = 100000, max_document_tokens: int = 24000,
             max_segment_tokens: int = 5000, run_id: str | None = None,
             checkpoint_path: Path | None = None, fixture_mode: bool = False,
             resume: bool = True, retry_failed: bool = True,
             stop_after_cases: int | None = None,
             batch_context: dict[str, Any] | None = None,
             incomplete_output_dir: Path | None = None,
             progress_callback: Any | None = None) -> dict[str, Any]:
    if mode not in {"full", "claims_only"}: raise ValueError("unsupported SEM2 mode")
    if mode == "full" and mg2_integration_dir is None: raise ValueError("MG2 integration directory is required for full SEM2")
    identifier = run_id or str(uuid4())
    checkpoint = Sem2Checkpoint(checkpoint_path or output_dir.with_name(output_dir.name + ".checkpoint.sqlite"))
    chosen = client or (MockClaimClient(config) if config.mock else OpenAICompatibleClient(config))
    fingerprint = inference_fingerprint(config, max_segment_tokens=max_segment_tokens)
    context_tokens = estimate_tokens(SYSTEM_PROMPT) + max_segment_tokens + config.max_tokens + 512
    if context_tokens > 32768:
        raise ValueError(f"conservative context budget exceeds 32768 tokens: {context_tokens}")
    if stop_after_cases is not None and stop_after_cases < 1:
        raise ValueError("stop_after_cases must be >= 1")

    def validate_inputs(state: Sem2State):
        if output_dir.exists(): raise FileExistsError(f"output directory already exists: {output_dir}")
        return {"phase": "inputs_validated"}

    def verify_structured_output_node(state: Sem2State):
        capability = chosen.verify_structured_output(
            [structured_output_request(config.structured_output_mode)],
            probe_schema=probe_json_schema(), expected_payload=probe_expected_payload(),
        )
        return {"phase": "structured_output_verified", "structured_output_capability": capability}

    def load_node(state: Sem2State):
        docs = load_documents(benchmark_root, state["case_ids"], max_bytes=max_bytes, max_characters=max_characters, max_tokens=max_document_tokens)
        return {"phase": "documents_loaded", "documents": docs, "document_rows": _document_rows(docs, max_segment_tokens)}

    def extract_node(state: Sem2State):
        claims: list[dict[str, Any]] = []; runs: list[dict[str, Any]] = []; segment_rows: list[dict[str, Any]] = []
        totals = Counter(); error_code_counts = Counter()
        consecutive_contract_failures = 0
        systemic_contract_errors = {
            "INVALID_CLAIM_FIELDS", "INVALID_JSON_SCHEMA", "MODEL_ID_MISMATCH",
            "STRUCTURED_OUTPUT_UNSUPPORTED", "OUTPUT_TRUNCATED",
        }
        for case_index, doc in enumerate(state["documents"]):
            if stop_after_cases is not None and case_index >= stop_after_cases:
                raise KeyboardInterrupt("controlled stop_after_cases")
            if doc.load_status != "LOADED":
                status = "LIMIT_EXCEEDED" if doc.load_status == "LIMIT_EXCEEDED" else "SKIPPED_DOCUMENT_ERROR"
                result = {"status": status, "segment_count": 0, "attempt_count": 0, "latency_ms": None, "prompt_tokens": None, "completion_tokens": None, "error_category": doc.failure_reason}
                case_claims: list[dict[str, Any]] = []
            else:
                case_claims = []; segment_results: list[dict[str, Any]] = []
                for segment_index, segment in enumerate(segment_document(doc, max_segment_tokens=max_segment_tokens)):
                    key = _segment_key(identifier, doc, segment, config, fingerprint)
                    cached = checkpoint.load_segment(key) if resume else None
                    cache_reason = checkpoint.rejection_reason(key) if resume else "resume_disabled"
                    if cached is not None and cached["status"] == "SUCCEEDED" and validate_cached_claims(cached["claims"], doc, segment, model_id=config.model):
                        segment_claims = cached["claims"]
                        metrics = dict(cached["metrics"])
                        metrics.update({"attempt_count": 0, "latency_ms": 0.0, "prompt_tokens": 0, "completion_tokens": 0})
                        source = "CACHE"
                        cache_reason = "cache_hit"
                        totals["cached_segments"] += 1
                    elif cached is not None and cached["status"] == "FAILED" and not retry_failed:
                        segment_claims = []
                        metrics = dict(cached["metrics"])
                        metrics.update({"status": "FAILED", "attempt_count": 0, "latency_ms": 0.0, "prompt_tokens": 0, "completion_tokens": 0,
                                        "error_category": cached["error_category"],
                                        "error_code": metrics.get("error_code") or cached["error_category"]})
                        source = "FAILED_NOT_RETRIED"
                        cache_reason = "failed_retry_disabled"
                        totals["failed_not_retried"] += 1
                    else:
                        if cached is not None and cached["status"] == "SUCCEEDED":
                            cache_reason = "cache_rejected:cached_claim_validation"
                        segment_claims, metrics = extract_segment(doc, segment, config, chosen)
                        source = "LLM"
                        totals["new_llm_calls"] += 1
                        checkpoint.save_segment(
                            key, status=metrics["status"], claims=segment_claims,
                            metrics=metrics, error_category=metrics["error_category"],
                        )
                    case_claims.extend(segment_claims)
                    segment_results.append(metrics)
                    if metrics.get("error_code"):
                        error_code_counts[metrics["error_code"]] += 1
                    segment_rows.append({
                        "case_id": doc.case_id, "segment_index": segment_index,
                        "start_line": segment.start_line, "end_line": segment.end_line,
                        "segment_sha256": key.segment_sha256, "status": metrics["status"],
                        "source": source, "cache_reason": cache_reason,
                        "attempt_count": metrics["attempt_count"],
                        "prompt_tokens": metrics["prompt_tokens"],
                        "completion_tokens": metrics["completion_tokens"],
                        "latency_ms": metrics["latency_ms"],
                        "error_category": metrics["error_category"],
                        "error_code": metrics.get("error_code"),
                        "error_metadata": metrics.get("error_metadata"),
                        "finish_reason": metrics.get("finish_reason"),
                    })
                failed = [item for item in segment_results if item["status"] != "SUCCEEDED"]
                if failed:
                    case_claims = []
                else:
                    case_claims = list({row["claim_id"]: row for row in case_claims}.values())
                result = {
                    "status": "FAILED" if failed else "SUCCEEDED",
                    "segment_count": len(segment_results),
                    "attempt_count": sum(item["attempt_count"] for item in segment_results),
                    "latency_ms": sum(item["latency_ms"] for item in segment_results),
                    "prompt_tokens": sum(item["prompt_tokens"] for item in segment_results),
                    "completion_tokens": sum(item["completion_tokens"] for item in segment_results),
                    "error_category": failed[0]["error_category"] if failed else None,
                }
            claims.extend(case_claims)
            runs.append({"run_id": identifier, "case_id": doc.case_id, "mode": "mock" if config.mock else "live", **result})
            totals["completed_cases" if result["status"] == "SUCCEEDED" else "failed_cases"] += 1
            failed_result = next((item for item in segment_results if item["status"] != "SUCCEEDED"), None) if doc.load_status == "LOADED" else None
            error_code = failed_result.get("error_code") if failed_result else None
            consecutive_contract_failures = consecutive_contract_failures + 1 if error_code in systemic_contract_errors else 0
            if progress_callback is not None:
                progress_callback({
                    "case_id": doc.case_id, "case_index": case_index + 1,
                    "selected_cases": len(state["documents"]), "status": result["status"],
                    "cached_segments": totals["cached_segments"],
                    "new_llm_calls": totals["new_llm_calls"],
                    "error_code": failed_result.get("error_code") if failed_result else None,
                    "error_metadata": failed_result.get("error_metadata") if failed_result else None,
                })
            if not config.mock and consecutive_contract_failures >= 2:
                raise ValueError(
                    f"systemic structured-output failure gate: {error_code} repeated "
                    f"{consecutive_contract_failures} consecutive cases; checkpoint preserved"
                )
        totals["selected_cases"] = len(state["documents"])
        totals["completed_segments"] = sum(row["status"] == "SUCCEEDED" for row in segment_rows)
        totals["failed_segments"] = sum(row["status"] == "FAILED" for row in segment_rows)
        totals["pending_segments"] = 0
        totals["pending_cases"] = len(state["documents"]) - len(runs)
        totals["prompt_tokens"] = sum((row.get("prompt_tokens") or 0) for row in runs)
        totals["completion_tokens"] = sum((row.get("completion_tokens") or 0) for row in runs)
        totals["latency_ms"] = sum((row.get("latency_ms") or 0) for row in runs)
        totals["retries"] = sum(max(0, (row.get("attempt_count") or 0) - row.get("segment_count", 0)) for row in runs)
        for name in ("cached_segments", "new_llm_calls", "failed_not_retried", "completed_cases", "failed_cases"):
            totals[name] += 0
        progress = dict(totals); progress["error_code_counts"] = dict(sorted(error_code_counts.items()))
        completion = "COMPLETED" if totals["completed_cases"] == len(state["documents"]) else ("PARTIAL" if totals["completed_cases"] else "FAILED")
        return {"phase": "claims_extracted", "claims": sorted(claims, key=lambda row: row["claim_id"]), "extraction_runs": runs,
                "segment_status": segment_rows, "progress": progress, "completion_status": completion}

    def validate_claims_node(state: Sem2State):
        ids = [row["claim_id"] for row in state["claims"]]
        if len(ids) != len(set(ids)): raise ValueError("duplicate validated claim IDs")
        return {"phase": "claims_validated"}

    def retrieve_node(state: Sem2State):
        if mode == "claims_only": return {"phase": "evidence_not_requested", "evidence": [], "mg2_provenance": {"status": "not_used"}, "_evidence_counts": {}}
        evidence, provenance, counts = retrieve_case_evidence(mg2_integration_dir, state["case_ids"], require_upstream=True, fixture_mode=fixture_mode)
        return {"phase": "evidence_retrieved", "evidence": evidence, "mg2_provenance": provenance, "_evidence_counts": counts}

    def link_node(state: Sem2State):
        links = link_candidates(state["claims"], state["evidence"], top_k=top_k) if mode == "full" else []
        coverage = _coverage(state["case_ids"], state["document_rows"], state["extraction_runs"], state["claims"], state.get("_evidence_counts", {}), links)
        return {"phase": "candidates_linked", "links": links, "coverage": coverage}

    def validate_outputs_node(state: Sem2State):
        claim_cases = {row["claim_id"]: row["case_id"] for row in state["claims"]}
        if any(claim_cases.get(row["claim_id"]) != row["case_id"] for row in state["links"]): raise ValueError("cross-case claim link")
        return {"phase": "outputs_validated"}

    def persist_node(state: Sem2State): return {"phase": "ready_to_persist"}

    graph = StateGraph(Sem2State)
    for name, function in (("validate_inputs", validate_inputs), ("verify_structured_output", verify_structured_output_node), ("load_documents", load_node), ("extract_claims", extract_node),
                           ("validate_claims", validate_claims_node), ("retrieve_mg2_evidence", retrieve_node),
                           ("link_candidates", link_node), ("validate_outputs", validate_outputs_node), ("persist", persist_node)):
        graph.add_node(name, function)
    graph.add_edge(START, "validate_inputs")
    sequence = ["validate_inputs", "verify_structured_output", "load_documents", "extract_claims", "validate_claims", "retrieve_mg2_evidence", "link_candidates", "validate_outputs", "persist"]
    for left, right in zip(sequence, sequence[1:]): graph.add_edge(left, right)
    graph.add_edge("persist", END)
    initial: Sem2State = {"run_id": identifier, "phase": "initialized", "mode": mode, "case_ids": sorted(case_ids), "trace_status": "disabled",
                          "extraction_fingerprint": fingerprint, "batch_context": batch_context}
    state = dict(graph.compile().invoke(initial))
    if batch_context is not None and batch_context.get("executed_case_count") != batch_context.get("planned_case_count"):
        state["completion_status"] = "PARTIAL"
    state["trace_status"] = _trace_metadata(config, state)
    target = output_dir
    if state.get("completion_status") != "COMPLETED" and incomplete_output_dir is not None:
        target = incomplete_output_dir
    return _publish(target, state, config, benchmark_root.expanduser().resolve())


def retrieve_from_claims(*, claims_dir: Path, mg2_integration_dir: Path, output_dir: Path,
                         config: SemanticConfig, top_k: int = 10, fixture_mode: bool = False) -> dict[str, Any]:
    source = claims_dir.expanduser().resolve()
    validation = validate_sem2_run(source)
    if validation["status"] != "valid": raise ValueError(f"claims bundle is invalid: {validation['errors']}")
    manifest = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
    document_rows = pq.read_table(source / "document_inventory.parquet").to_pylist()
    claims = pq.read_table(source / "semantic_claims.parquet").to_pylist()
    runs = pq.read_table(source / "extraction_runs.parquet").to_pylist()
    case_ids = sorted(row["case_id"] for row in document_rows)
    evidence, provenance, counts = retrieve_case_evidence(mg2_integration_dir, case_ids, require_upstream=True, fixture_mode=fixture_mode)
    links = link_candidates(claims, evidence, top_k=top_k)
    state = {
        "run_id": str(uuid4()), "mode": "retrieval_from_claims", "case_ids": case_ids,
        "documents": [], "document_rows": document_rows, "claims": claims, "evidence": evidence,
        "links": links, "coverage": _coverage(case_ids, document_rows, runs, claims, counts, links),
        "extraction_runs": runs, "mg2_provenance": provenance,
        "benchmark_provenance": manifest["benchmark"], "trace_status": "disabled",
    }
    return _publish(output_dir, state, config, None)
