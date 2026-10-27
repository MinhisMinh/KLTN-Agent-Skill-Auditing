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
from .checkpoint import Sem2Checkpoint
from .claim_extractor import MockClaimClient, extract_document
from .contracts import SEM2_SCHEMA_VERSION, SEM3_INTERFACE_VERSION, TABLE_SCHEMAS, TOOL_VERSION
from .evidence_retriever import retrieve_case_evidence
from .loader import Document, load_documents, segment_document
from .prompts.claim_extraction_v1 import PROMPT_VERSION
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


def _document_rows(documents: list[Document], max_segment_tokens: int) -> list[dict[str, Any]]:
    return [{
        "case_id": doc.case_id, "skill_id": doc.skill_id, "document_path": doc.document_path,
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
            "model": {"model_id": config.model, "mock": config.mock, "prompt_version": PROMPT_VERSION, "temperature": config.temperature, "max_tokens": config.max_tokens},
            "data_handling": "bounded claim text and source hashes; no full documents, prompts, model responses, endpoint URLs, credentials, or chain-of-thought",
            "trace_status": state.get("trace_status", "disabled"),
            "runtime": {"python": platform.python_version(), "os": platform.platform(), "packages": {name: _version(name) for name in ("langgraph", "langsmith", "httpx", "pyarrow")}},
            "files": file_meta,
        }
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        validation = validate_sem2_run(staging, benchmark_root=benchmark_root, require_validation_file=False)
        (staging / "run_validation.json").write_text(json.dumps(validation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if validation["status"] != "valid": raise ValueError(f"generated SEM2 run failed validation: {validation['errors']}")
        os.replace(staging, output_dir)
        return {"status": "succeeded", "run_id": state["run_id"], "output_dir": str(output_dir.resolve()), "validation": validation}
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
             checkpoint_path: Path | None = None, fixture_mode: bool = False) -> dict[str, Any]:
    if mode not in {"full", "claims_only"}: raise ValueError("unsupported SEM2 mode")
    if mode == "full" and mg2_integration_dir is None: raise ValueError("MG2 integration directory is required for full SEM2")
    identifier = run_id or str(uuid4())
    checkpoint = Sem2Checkpoint(checkpoint_path or output_dir.with_name(output_dir.name + ".checkpoint.sqlite"))
    chosen = client or (MockClaimClient(config) if config.mock else OpenAICompatibleClient(config))

    def validate_inputs(state: Sem2State):
        if output_dir.exists(): raise FileExistsError(f"output directory already exists: {output_dir}")
        return {"phase": "inputs_validated"}

    def load_node(state: Sem2State):
        docs = load_documents(benchmark_root, state["case_ids"], max_bytes=max_bytes, max_characters=max_characters, max_tokens=max_document_tokens)
        return {"phase": "documents_loaded", "documents": docs, "document_rows": _document_rows(docs, max_segment_tokens)}

    def extract_node(state: Sem2State):
        claims: list[dict[str, Any]] = []; runs: list[dict[str, Any]] = []
        for doc in state["documents"]:
            if doc.load_status != "LOADED":
                result = {"status": "SKIPPED_DOCUMENT_ERROR", "segment_count": 0, "attempt_count": 0, "latency_ms": None, "prompt_tokens": None, "completion_tokens": None, "error_category": doc.failure_reason}
                case_claims: list[dict[str, Any]] = []
            elif (saved := checkpoint.load_case(identifier, doc.case_id)) is not None:
                case_claims, result = saved; result = dict(result); result["status"] = "RESUMED_" + result["status"].removeprefix("RESUMED_")
            else:
                case_claims, result = extract_document(doc, config, chosen, max_segment_tokens=max_segment_tokens)
                checkpoint.save_case(identifier, doc.case_id, case_claims, result)
            claims.extend(case_claims)
            runs.append({"run_id": identifier, "case_id": doc.case_id, "mode": "mock" if config.mock else "live", **result})
        return {"phase": "claims_extracted", "claims": sorted(claims, key=lambda row: row["claim_id"]), "extraction_runs": runs}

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
    for name, function in (("validate_inputs", validate_inputs), ("load_documents", load_node), ("extract_claims", extract_node),
                           ("validate_claims", validate_claims_node), ("retrieve_mg2_evidence", retrieve_node),
                           ("link_candidates", link_node), ("validate_outputs", validate_outputs_node), ("persist", persist_node)):
        graph.add_node(name, function)
    graph.add_edge(START, "validate_inputs")
    sequence = ["validate_inputs", "load_documents", "extract_claims", "validate_claims", "retrieve_mg2_evidence", "link_candidates", "validate_outputs", "persist"]
    for left, right in zip(sequence, sequence[1:]): graph.add_edge(left, right)
    graph.add_edge("persist", END)
    initial: Sem2State = {"run_id": identifier, "phase": "initialized", "mode": mode, "case_ids": sorted(case_ids), "trace_status": "disabled"}
    state = dict(graph.compile().invoke(initial))
    state["trace_status"] = _trace_metadata(config, state)
    return _publish(output_dir, state, config, benchmark_root.expanduser().resolve())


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
