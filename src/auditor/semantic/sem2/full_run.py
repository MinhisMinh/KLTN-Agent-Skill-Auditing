"""Deterministic SEM2 batch planning, execution, validation, and offline merge."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tempfile
from typing import Any, Callable
from uuid import NAMESPACE_URL, uuid4, uuid5
import zipfile

import pyarrow.parquet as pq

from auditor.graph.p1_adapter import sha256_file
from ..config import DEFAULT_STRUCTURED_OUTPUT_MODE, SemanticConfig, STRUCTURED_OUTPUT_MODES
from ..llm_client import SemanticClient
from .contracts import CLAIM_SCHEMA_VERSION, SEM2_SCHEMA_VERSION
from .checkpoint import Sem2Checkpoint
from .loader import (
    CASE_ID_RE, SOURCE_DECODING_VERSION, load_case_ids, load_documents, rsa_dataset_tree_sha256,
    rsa_skill_sources, segment_document,
)
from .prompts.claim_extraction_v5 import PROMPT_CONTENT_SHA256, PROMPT_VERSION
from .structured_output import structured_output_identity
from .validation import validate_sem2_run
from .workflow import _publish, _segment_key, inference_fingerprint, run_sem2

PLAN_SCHEMA_VERSION = "sem2_batch_plan_v5"


def _json_hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _available_cases(root: Path) -> tuple[set[str], set[str]]:
    available: set[str] = set()
    duplicates: set[str] = set()
    if root.is_file() and zipfile.is_zipfile(root):
        with zipfile.ZipFile(root) as archive:
            for info in archive.infolist():
                path = PurePosixPath(info.filename.replace("\\", "/"))
                mode = info.external_attr >> 16
                if path.is_absolute() or ".." in path.parts or stat.S_ISLNK(mode):
                    continue
                if path.name == "SKILL.md" and len(path.parts) >= 2:
                    case_id = path.parts[-2]
                    if CASE_ID_RE.fullmatch(case_id):
                        if case_id in available:
                            duplicates.add(case_id)
                        available.add(case_id)
    elif root.is_dir():
        rsa_sources = rsa_skill_sources(root)
        if rsa_sources is not None:
            for case_id, (_, path) in rsa_sources.items():
                if path.is_file() and not path.is_symlink():
                    available.add(case_id)
        else:
            for child in root.iterdir():
                if child.is_dir() and CASE_ID_RE.fullmatch(child.name) and (child / "SKILL.md").is_file():
                    available.add(child.name)
    else:
        raise FileNotFoundError(f"benchmark root is not a directory or ZIP: {root}")
    return available, duplicates


def _dataset_fingerprint(root: Path, selected: list[str]) -> str:
    if root.is_file():
        return sha256_file(root)
    rsa_tree_hash = rsa_dataset_tree_sha256(root)
    if rsa_tree_hash is not None:
        return rsa_tree_hash
    digest = hashlib.sha256()
    for case_id in selected:
        path = (root / case_id / "SKILL.md").resolve(strict=True)
        path.relative_to(root.resolve())
        digest.update(case_id.encode()); digest.update(sha256_file(path).encode())
    return digest.hexdigest()


def _plan_config(model_id: str, mode: str, temperature: float, max_tokens: int,
                 structured_output_mode: str = DEFAULT_STRUCTURED_OUTPUT_MODE) -> SemanticConfig:
    return SemanticConfig(
        base_url="https://plan.invalid/v1", api_key="", model=model_id,
        temperature=temperature, max_tokens=max_tokens, mock=mode == "mock",
        structured_output_mode=structured_output_mode,
    )


def plan_sem2_batches(
    *, benchmark_root: Path, case_ids_file: Path, batch_size: int, plan_dir: Path,
    model_id: str, mode: str, temperature: float = 0.0, max_tokens: int = 1024,
    max_segment_tokens: int = 5000,
    structured_output_mode: str = DEFAULT_STRUCTURED_OUTPUT_MODE,
) -> dict[str, Any]:
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    if mode not in {"mock", "live"}:
        raise ValueError("plan mode must be mock or live")
    if structured_output_mode not in STRUCTURED_OUTPUT_MODES:
        raise ValueError("unsupported structured-output mode")
    selected = list(load_case_ids(case_ids_file))
    root = benchmark_root.expanduser().resolve()
    available, duplicates = _available_cases(root)
    missing = sorted(set(selected) - available)
    duplicated = sorted(set(selected) & duplicates)
    if missing:
        raise ValueError(f"selected cases missing SKILL.md: {missing[:10]}")
    if duplicated:
        raise ValueError(f"selected cases have duplicate SKILL.md entries: {duplicated[:10]}")
    config = _plan_config(model_id, mode, temperature, max_tokens, structured_output_mode)
    extraction = inference_fingerprint(config, max_segment_tokens=max_segment_tokens)
    dataset = _dataset_fingerprint(root, selected)
    identity = {
        "case_ids_sha256": hashlib.sha256(("\n".join(selected) + "\n").encode()).hexdigest(),
        "dataset_fingerprint": dataset, "extraction_fingerprint": extraction,
        "batch_size": batch_size,
    }
    plan_id = "sem2plan_" + _json_hash(identity)[:24]
    if plan_dir.exists():
        validation = validate_batch_plan(plan_dir, benchmark_root=root)
        if validation["status"] == "valid" and validation.get("plan_id") == plan_id:
            return {"status": "ALREADY_EXISTS", **validation}
        raise FileExistsError(f"plan directory already exists and does not match: {plan_dir}")
    plan_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{plan_dir.name}.", dir=plan_dir.parent))
    try:
        selected_name = "selected_case_ids.txt"
        (staging / selected_name).write_text("\n".join(selected) + "\n", encoding="utf-8")
        batches = []
        for index, offset in enumerate(range(0, len(selected), batch_size), 1):
            case_ids = selected[offset:offset + batch_size]
            batch_id = f"batch_{index:04d}"
            filename = f"{batch_id}.txt"
            (staging / filename).write_text("\n".join(case_ids) + "\n", encoding="utf-8")
            batches.append({
                "batch_id": batch_id, "case_ids_file": filename,
                "case_count": len(case_ids), "sha256": sha256_file(staging / filename),
            })
        manifest = {
            "schema_version": PLAN_SCHEMA_VERSION, "plan_id": plan_id,
            "created_at_utc": datetime.now(timezone.utc).isoformat(), "immutable": True,
            "benchmark": {"path": str(root), "source_kind": "zip" if root.is_file() else ("rsa_directory" if rsa_skill_sources(root) is not None else "directory"), "fingerprint": dataset},
            "selection": {"case_count": len(selected), "case_ids_file": selected_name, "case_ids_sha256": sha256_file(staging / selected_name)},
            "model": {"model_id": model_id, "mode": mode, "temperature": temperature, "max_tokens": max_tokens},
            "prompt": {"version": PROMPT_VERSION, "content_sha256": PROMPT_CONTENT_SHA256},
            "claim_schema_version": CLAIM_SCHEMA_VERSION,
            "source_decoding_version": SOURCE_DECODING_VERSION,
            "structured_output": structured_output_identity(structured_output_mode),
            "max_segment_tokens": max_segment_tokens,
            "extraction_fingerprint": extraction, "batch_size": batch_size,
            "batch_count": len(batches), "batches": batches,
        }
        _write_json(staging / "plan_manifest.json", manifest)
        os.replace(staging, plan_dir)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return validate_batch_plan(plan_dir, benchmark_root=root)


def validate_batch_plan(plan_dir: Path, *, benchmark_root: Path | None = None) -> dict[str, Any]:
    root = plan_dir.expanduser().resolve()
    errors: list[str] = []
    try:
        manifest = json.loads((root / "plan_manifest.json").read_text(encoding="utf-8"))
    except Exception:
        return {"status": "invalid", "errors": ["invalid_plan_manifest"]}
    if manifest.get("schema_version") != PLAN_SCHEMA_VERSION:
        errors.append("plan_schema_version_mismatch")
    try:
        model = manifest["model"]
        structured = manifest["structured_output"]
        expected_extraction = inference_fingerprint(
            _plan_config(model["model_id"], model["mode"], model["temperature"], model["max_tokens"], structured["transport_mode"]),
            max_segment_tokens=manifest["max_segment_tokens"],
        )
        if manifest.get("prompt") != {"version": PROMPT_VERSION, "content_sha256": PROMPT_CONTENT_SHA256}:
            errors.append("plan_prompt_mismatch")
        if manifest.get("claim_schema_version") != CLAIM_SCHEMA_VERSION:
            errors.append("plan_claim_schema_mismatch")
        if manifest.get("source_decoding_version") != SOURCE_DECODING_VERSION:
            errors.append("plan_source_decoding_mismatch")
        if structured != structured_output_identity(structured["transport_mode"]):
            errors.append("plan_structured_output_mismatch")
        if manifest.get("extraction_fingerprint") != expected_extraction:
            errors.append("plan_extraction_fingerprint_mismatch")
    except Exception:
        errors.append("invalid_plan_extraction_identity")
    try:
        selected = list(load_case_ids(root / manifest["selection"]["case_ids_file"]))
        if sha256_file(root / manifest["selection"]["case_ids_file"]) != manifest["selection"]["case_ids_sha256"]:
            errors.append("selected_case_file_hash_mismatch")
    except Exception:
        selected = []
        errors.append("invalid_selected_case_file")
    assigned: list[str] = []
    seen_batches: set[str] = set()
    for batch in manifest.get("batches", []):
        batch_id = batch.get("batch_id")
        if batch_id in seen_batches:
            errors.append("duplicate_batch_id")
        seen_batches.add(batch_id)
        try:
            path = root / batch["case_ids_file"]
            ids = list(load_case_ids(path))
            if path.parent != root or sha256_file(path) != batch["sha256"]:
                errors.append(f"batch_hash_or_path_mismatch:{batch_id}")
            if len(ids) != batch["case_count"]:
                errors.append(f"batch_count_mismatch:{batch_id}")
            assigned.extend(ids)
        except Exception:
            errors.append(f"invalid_batch:{batch_id}")
    counts = Counter(assigned)
    if any(value != 1 for value in counts.values()):
        errors.append("duplicate_case_assignment")
    if set(assigned) != set(selected) or len(assigned) != len(selected):
        errors.append("batch_union_mismatch")
    if len(selected) != manifest.get("selection", {}).get("case_count"):
        errors.append("selection_count_mismatch")
    if len(seen_batches) != manifest.get("batch_count"):
        errors.append("batch_manifest_count_mismatch")
    source_root = benchmark_root.expanduser().resolve() if benchmark_root is not None else Path(manifest.get("benchmark", {}).get("path", ""))
    if benchmark_root is not None:
        try:
            if _dataset_fingerprint(source_root, selected) != manifest["benchmark"]["fingerprint"]:
                errors.append("dataset_fingerprint_mismatch")
        except Exception:
            errors.append("dataset_validation_failed")
    return {
        "status": "valid" if not errors else "invalid", "errors": sorted(set(errors)),
        "schema_version": PLAN_SCHEMA_VERSION, "plan_id": manifest.get("plan_id"),
        "case_count": len(selected), "batch_count": len(seen_batches),
    }


def _load_plan(plan_dir: Path) -> dict[str, Any]:
    validation = validate_batch_plan(plan_dir)
    if validation["status"] != "valid":
        raise ValueError(f"invalid SEM2 batch plan: {validation['errors']}")
    return json.loads((plan_dir / "plan_manifest.json").read_text(encoding="utf-8"))


def validate_sem2_batch(*, plan_dir: Path, batch_id: str, run_dir: Path) -> dict[str, Any]:
    plan_dir = plan_dir.expanduser().resolve()
    plan = _load_plan(plan_dir)
    batch = next((item for item in plan["batches"] if item["batch_id"] == batch_id), None)
    if batch is None:
        return {"status": "invalid", "errors": ["unknown_batch_id"], "batch_id": batch_id}
    validation = validate_sem2_run(run_dir, benchmark_root=Path(plan["benchmark"]["path"]))
    errors = list(validation["errors"])
    try:
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        expected_cases = list(load_case_ids(plan_dir / batch["case_ids_file"]))
        if manifest.get("batch", {}).get("plan_id") != plan["plan_id"] or manifest.get("batch", {}).get("batch_id") != batch_id:
            errors.append("batch_plan_identity_mismatch")
        if manifest.get("extraction_fingerprint") != plan["extraction_fingerprint"]:
            errors.append("batch_extraction_fingerprint_mismatch")
        if manifest.get("selection", {}).get("case_ids") != expected_cases:
            errors.append("batch_case_selection_mismatch")
        if manifest.get("completion_status") == "COMPLETED" and manifest.get("batch", {}).get("executed_case_count") != batch["case_count"]:
            errors.append("false_complete_batch_count")
    except Exception:
        errors.append("invalid_batch_manifest")
    validation["errors"] = sorted(set(errors))
    validation["status"] = "valid" if not validation["errors"] else "invalid"
    validation["batch_id"] = batch_id
    validation["plan_id"] = plan["plan_id"]
    return validation


def run_sem2_batch(
    *, plan_dir: Path, batch_id: str, output_root: Path, checkpoint_root: Path,
    config: SemanticConfig, client: SemanticClient | None = None, resume: bool = False,
    retry_failed: bool = False, run_id: str | None = None,
    max_cases: int | None = None, stop_after_cases: int | None = None,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    plan_dir = plan_dir.expanduser().resolve()
    plan = _load_plan(plan_dir)
    expected = plan["extraction_fingerprint"]
    observed = inference_fingerprint(config, max_segment_tokens=plan["max_segment_tokens"])
    if observed != expected:
        raise ValueError("runtime model/prompt/schema/inference configuration does not match batch plan")
    batch = next((item for item in plan["batches"] if item["batch_id"] == batch_id), None)
    if batch is None:
        raise ValueError(f"unknown batch ID: {batch_id}")
    case_ids = list(load_case_ids(plan_dir / batch["case_ids_file"]))
    if max_cases is not None:
        if max_cases < 1:
            raise ValueError("max_cases must be >= 1")
        case_ids = case_ids[:max_cases]
    final = output_root / batch_id
    if final.exists():
        validation = validate_sem2_batch(plan_dir=plan_dir, batch_id=batch_id, run_dir=final)
        manifest = json.loads((final / "manifest.json").read_text(encoding="utf-8")) if validation["status"] == "valid" else {}
        if (validation["status"] == "valid" and manifest.get("completion_status") == "COMPLETED"
                and manifest.get("extraction_fingerprint") == expected
                and manifest.get("batch", {}).get("batch_id") == batch_id):
            return {"status": "ALREADY_COMPLETED", "new_llm_calls": 0, "output_dir": str(final.resolve()), "validation": validation}
        raise FileExistsError(f"batch output already exists but is not a matching completed batch: {final}")
    workflow_id = run_id or str(uuid5(NAMESPACE_URL, f"{plan['plan_id']}:{batch_id}"))
    checkpoint_root.mkdir(parents=True, exist_ok=True)
    checkpoint = checkpoint_root / f"{plan['plan_id']}.sqlite"
    partial = output_root / "_partial" / batch_id / str(uuid4())
    context = {
        "plan_id": plan["plan_id"], "batch_id": batch_id,
        "planned_case_count": batch["case_count"], "executed_case_count": len(case_ids),
        "plan_extraction_fingerprint": expected,
    }
    result = run_sem2(
        benchmark_root=Path(plan["benchmark"]["path"]), case_ids=case_ids,
        output_dir=final, config=config, mode="claims_only", client=client,
        max_segment_tokens=plan["max_segment_tokens"], run_id=workflow_id,
        checkpoint_path=checkpoint, resume=resume, retry_failed=retry_failed,
        stop_after_cases=stop_after_cases, batch_context=context,
        incomplete_output_dir=partial, progress_callback=progress_callback,
    )
    result["checkpoint"] = str(checkpoint.resolve())
    result["extraction_fingerprint"] = observed
    return result


def inspect_sem2_progress(
    *, plan_dir: Path, batch_id: str, checkpoint_root: Path,
    run_id: str | None = None,
) -> dict[str, Any]:
    plan_dir = plan_dir.expanduser().resolve()
    plan = _load_plan(plan_dir)
    batch = next((item for item in plan["batches"] if item["batch_id"] == batch_id), None)
    if batch is None:
        raise ValueError(f"unknown batch ID: {batch_id}")
    case_ids = list(load_case_ids(plan_dir / batch["case_ids_file"]))
    workflow_id = run_id or str(uuid5(NAMESPACE_URL, f"{plan['plan_id']}:{batch_id}"))
    checkpoint_path = checkpoint_root / f"{plan['plan_id']}.sqlite"
    checkpoint = Sem2Checkpoint(checkpoint_path) if checkpoint_path.is_file() else None
    model = plan["model"]
    config = _plan_config(
        model["model_id"], model["mode"], model["temperature"], model["max_tokens"],
        plan["structured_output"]["transport_mode"],
    )
    documents = load_documents(Path(plan["benchmark"]["path"]), case_ids)
    counts = Counter(); error_counts = Counter(); case_status: dict[str, str] = {}
    for document in documents:
        if document.load_status != "LOADED":
            case_status[document.case_id] = "LIMIT_EXCEEDED" if document.load_status == "LIMIT_EXCEEDED" else "SKIPPED_DOCUMENT_ERROR"
            counts[case_status[document.case_id]] += 1
            continue
        statuses = []
        for segment in segment_document(document, max_segment_tokens=plan["max_segment_tokens"]):
            cached = checkpoint.load_segment(_segment_key(workflow_id, document, segment, config, plan["extraction_fingerprint"])) if checkpoint is not None else None
            status = cached["status"] if cached is not None else "PENDING"
            statuses.append(status); counts[status] += 1
            if cached is not None and cached["metrics"].get("error_code"):
                error_counts[cached["metrics"]["error_code"]] += 1
        case_status[document.case_id] = "COMPLETED" if statuses and all(item == "SUCCEEDED" for item in statuses) else ("FAILED" if "FAILED" in statuses else "PENDING")
    return {
        "status": "OK", "plan_id": plan["plan_id"], "batch_id": batch_id,
        "workflow_id": workflow_id, "checkpoint": str(checkpoint_path.resolve()),
        "selected_cases": len(case_ids), "segment_status_counts": dict(sorted(counts.items())),
        "error_code_counts": dict(sorted(error_counts.items())),
        "case_status_counts": dict(sorted(Counter(case_status.values()).items())),
    }


def merge_sem2_claims(
    *, plan_dir: Path, batches_root: Path, output_dir: Path,
    allow_partial: bool = False,
) -> dict[str, Any]:
    plan_dir = plan_dir.expanduser().resolve()
    plan = _load_plan(plan_dir)
    expected_cases = list(load_case_ids(plan_dir / plan["selection"]["case_ids_file"]))
    if output_dir.exists():
        validation = validate_sem2_run(output_dir, benchmark_root=Path(plan["benchmark"]["path"]))
        manifest = json.loads((output_dir / "manifest.json").read_text(encoding="utf-8")) if validation["status"] == "valid" else {}
        if validation["status"] == "valid" and manifest.get("merge", {}).get("plan_id") == plan["plan_id"]:
            status = "ALREADY_COMPLETED" if manifest.get("completion_status") == "COMPLETED" else "ALREADY_PARTIAL"
            return {"status": status, "output_dir": str(output_dir.resolve()), "validation": validation}
        raise FileExistsError(f"merge output already exists and does not match: {output_dir}")
    table_names = (
        "document_inventory.parquet", "semantic_claims.parquet",
        "case_coverage.parquet", "extraction_runs.parquet",
    )
    combined = {name: [] for name in table_names}
    observed_cases: list[str] = []
    missing_batches: list[str] = []
    modes: set[bool] = set(); fingerprints: set[str] = set(); models: set[str] = set()
    for batch in plan["batches"]:
        root = batches_root / batch["batch_id"]
        if not root.is_dir():
            missing_batches.append(batch["batch_id"])
            continue
        validation = validate_sem2_batch(plan_dir=plan_dir, batch_id=batch["batch_id"], run_dir=root)
        if validation["status"] != "valid":
            raise ValueError(f"invalid batch {batch['batch_id']}: {validation['errors']}")
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("batch", {}).get("plan_id") != plan["plan_id"] or manifest.get("batch", {}).get("batch_id") != batch["batch_id"]:
            raise ValueError(f"batch plan identity mismatch: {batch['batch_id']}")
        if manifest.get("completion_status") != "COMPLETED" and not allow_partial:
            raise ValueError(f"batch is not complete: {batch['batch_id']}")
        fingerprints.add(manifest.get("extraction_fingerprint")); modes.add(bool(manifest.get("model", {}).get("mock"))); models.add(manifest.get("model", {}).get("model_id"))
        for name in table_names:
            combined[name].extend(pq.read_table(root / name).to_pylist())
        observed_cases.extend(manifest["selection"]["case_ids"])
    counts = Counter(observed_cases)
    overlaps = sorted(case for case, count in counts.items() if count > 1)
    unexpected = sorted(set(observed_cases) - set(expected_cases))
    missing_cases = sorted(set(expected_cases) - set(observed_cases))
    if overlaps:
        raise ValueError(f"overlapping cases across batches: {overlaps[:10]}")
    if unexpected:
        raise ValueError(f"unexpected cases across batches: {unexpected[:10]}")
    if (missing_batches or missing_cases) and not allow_partial:
        raise ValueError(f"incomplete merge: missing_batches={missing_batches}, missing_cases={missing_cases[:10]}")
    if fingerprints != {plan["extraction_fingerprint"]}:
        raise ValueError("batch extraction fingerprint mismatch")
    expected_mock = plan["model"]["mode"] == "mock"
    if modes != {expected_mock}:
        raise ValueError("mock/live batch outputs cannot be mixed")
    if models != {plan["model"]["model_id"]}:
        raise ValueError("batch model identity mismatch")
    claim_ids = [row["claim_id"] for row in combined["semantic_claims.parquet"]]
    if len(claim_ids) != len(set(claim_ids)):
        raise ValueError("duplicate or conflicting claim IDs across batches")
    merged_run_id = str(uuid5(NAMESPACE_URL, f"{plan['plan_id']}:merged"))
    for row in combined["extraction_runs.parquet"]:
        row["run_id"] = merged_run_id
    selected = sorted(set(observed_cases))
    completion = "COMPLETED" if not missing_batches and not missing_cases and all(row["status"] == "SUCCEEDED" for row in combined["extraction_runs.parquet"]) else "PARTIAL"
    if completion != "COMPLETED" and not allow_partial:
        raise ValueError("merge contains failed or skipped cases")
    config = _plan_config(
        plan["model"]["model_id"], plan["model"]["mode"],
        plan["model"]["temperature"], plan["model"]["max_tokens"],
        plan["structured_output"]["transport_mode"],
    )
    merge_metadata = {
        "plan_id": plan["plan_id"], "batch_count": len(plan["batches"]) - len(missing_batches),
        "expected_batch_count": len(plan["batches"]), "missing_batches": missing_batches,
        "expected_case_count": len(expected_cases), "merged_case_count": len(selected),
        "partial_merge": completion != "COMPLETED", "llm_requests": 0,
    }
    state = {
        "run_id": merged_run_id, "mode": "claims_only_merged", "case_ids": selected,
        "documents": [], "document_rows": sorted(combined["document_inventory.parquet"], key=lambda row: row["case_id"]),
        "claims": sorted(combined["semantic_claims.parquet"], key=lambda row: row["claim_id"]),
        "evidence": [], "links": [],
        "coverage": sorted(combined["case_coverage.parquet"], key=lambda row: row["case_id"]),
        "extraction_runs": sorted(combined["extraction_runs.parquet"], key=lambda row: row["case_id"]),
        "benchmark_provenance": plan["benchmark"], "mg2_provenance": {"status": "not_used"},
        "trace_status": "disabled", "extraction_fingerprint": plan["extraction_fingerprint"],
        "completion_status": completion, "manifest_extra": {"merge": merge_metadata},
    }
    result = _publish(output_dir, state, config, None)
    validation = validate_sem2_run(output_dir, benchmark_root=Path(plan["benchmark"]["path"]))
    if validation["status"] != "valid":
        raise ValueError(f"merged output failed independent validation: {validation['errors']}")
    result["validation"] = validation
    result["merge"] = merge_metadata
    return result
