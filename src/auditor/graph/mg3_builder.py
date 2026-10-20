"""Build compact MG3 evidence-grounded risk-edge candidate artifacts."""
from __future__ import annotations

import csv
import json
import platform
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import _check_output_path
from .mg2_integration import MG3_INPUT_INTERFACE_VERSION, validate_mg2_integration
from .mg3_candidates import build_candidate_coverage, generate_candidates
from .mg3_contracts import (
    CANDIDATE_COVERAGE_COLUMNS,
    CANDIDATE_EVIDENCE_SCHEMA,
    CANDIDATE_SCHEMA,
    MG3_SCHEMA_VERSION,
    MG3_TOOL_VERSION,
)
from .mg3_validation import _load_mg2_tables, validate_candidate_rows
from .p1_adapter import sha256_file


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return value


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _load_upstream_coverage(path: Path) -> dict[str, dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    result = {str(row["case_id"]): row for row in rows}
    if len(result) != len(rows):
        raise ValueError("MG2 integration coverage contains duplicate cases")
    return result


def build_mg3_candidates(
    *, mg2_integration_dir: Path, output_dir: Path, limit_cases: int | None = None,
    policy_file: Path | None = None, protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    if limit_cases is not None and limit_cases <= 0:
        raise ValueError("limit_cases must be positive")
    started = time.perf_counter()
    mg2_integration_dir = mg2_integration_dir.expanduser().resolve()
    protected = (protected_dataset_root or (Path.cwd() / "Project" / "Dataset")).resolve()
    output_dir = _check_output_path(output_dir, protected, mg2_integration_dir)
    validate_mg2_integration(mg2_integration_dir, policy_file=policy_file)
    contract_path = mg2_integration_dir / "mg3_input_contract.json"
    contract = _load_json(contract_path)
    if contract.get("interface_version") != MG3_INPUT_INTERFACE_VERSION:
        raise ValueError("MG3 requires mg3_input_interface_v1")
    operations, flows, assessments = _load_mg2_tables(contract)
    upstream = _load_upstream_coverage(mg2_integration_dir / "mg2_coverage_summary.csv")
    tracemalloc.start()
    all_cases = tuple(sorted(upstream))
    selected_cases = all_cases[:limit_cases] if limit_cases is not None else all_cases
    selected_set = set(selected_cases)
    operations = [row for row in operations if row["case_id"] in selected_set]
    flows = [row for row in flows if row["case_id"] in selected_set]
    assessments = [row for row in assessments if row["case_id"] in selected_set]

    candidates, evidence, counters = generate_candidates(operations, flows, assessments)
    coverage = build_candidate_coverage(selected_cases, counters, upstream)
    validation = validate_candidate_rows(candidates, evidence, operations, flows, assessments)
    if validation["status"] != "valid":
        raise ValueError("MG3 construction failed validation: " + "; ".join(validation["errors"]))

    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(
        pa.Table.from_pylist(candidates, schema=CANDIDATE_SCHEMA),
        output_dir / "risk_edge_candidates.parquet", compression="zstd",
    )
    pq.write_table(
        pa.Table.from_pylist(evidence, schema=CANDIDATE_EVIDENCE_SCHEMA),
        output_dir / "candidate_evidence.parquet", compression="zstd",
    )
    with (output_dir / "candidate_coverage.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(CANDIDATE_COVERAGE_COLUMNS))
        writer.writeheader()
        writer.writerows(coverage)
    _write_json(output_dir / "candidate_validation.json", validation)
    output_names = (
        "risk_edge_candidates.parquet", "candidate_evidence.parquet", "candidate_coverage.csv"
    )
    output_artifacts = {
        name: {
            "sha256": sha256_file(output_dir / name),
            "size_bytes": (output_dir / name).stat().st_size,
        }
        for name in output_names
    }
    current_memory, peak_memory = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    candidate_count = len(candidates)
    manifest = {
        "schema_version": MG3_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg3", "version": MG3_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_interface_version": MG3_INPUT_INTERFACE_VERSION,
        "input_directories": {"mg2_integration": str(mg2_integration_dir)},
        "source_artifacts": {
            "mg2_integration_manifest": {
                "sha256": sha256_file(mg2_integration_dir / "mg2_integration_manifest.json")
            },
            "mg3_input_contract": {"sha256": sha256_file(contract_path)},
            "mg2_integration_validation": {
                "sha256": sha256_file(mg2_integration_dir / "mg2_integration_validation.json")
            },
        },
        "source_tables": {
            name: {
                "sha256": contract["tables"][name]["sha256"],
                "row_count": contract["tables"][name]["row_count"],
            }
            for name in ("operations", "dataflow_candidates", "policy_assessments")
        },
        "policy_binding": contract["policy_binding"],
        "output_artifacts": output_artifacts,
        "run_options": {
            "case_selection": "sorted_mg2_case_id_prefix" if limit_cases is not None else "all_mg2_cases",
            "limit_cases": limit_cases,
            "selected_case_count": len(selected_cases),
            "selected_case_ids": list(selected_cases),
            "candidate_generation": "transparent_rule_based",
        },
        "artifact_counts": {
            "candidates": candidate_count,
            "candidate_evidence_rows": len(evidence),
            "candidate_types": validation["candidate_type_counts"],
            "analysis_statuses": validation["analysis_status_counts"],
        },
        "coverage_summary": {
            "complete_endpoint_fraction": (
                validation["complete_endpoint_candidate_count"] / candidate_count if candidate_count else None
            ),
            "complete_source_sink_span_fraction": (
                validation["complete_span_candidate_count"] / candidate_count if candidate_count else None
            ),
            "requires_human_review_fraction": (
                validation["requires_human_review_count"] / candidate_count if candidate_count else None
            ),
            "missing_flow_endpoint_count": sum(row["missing_flow_endpoint_count"] for row in coverage),
            "missing_assessment_operation_count": sum(row["missing_assessment_operation_count"] for row in coverage),
            "unsupported_flow_status_count": sum(row["unsupported_flow_status_count"] for row in coverage),
            "upstream_unsupported_construct_count": sum(row["upstream_unsupported_construct_count"] for row in coverage),
        },
        "performance": {
            "runtime_seconds": round(time.perf_counter() - started, 6),
            "python_tracemalloc_current_bytes": current_memory,
            "python_tracemalloc_peak_bytes": peak_memory,
            "memory_measurement_limitation": "Python allocator only; excludes some native PyArrow allocations.",
        },
        "environment": {
            "python": platform.python_version(), "platform": platform.platform(), "pyarrow": pa.__version__,
        },
        "validation_status": validation["status"],
        "contains_candidate_relationships": bool(candidates),
        "contains_human_confirmed_labels": False,
        "contains_ground_truth_risk_edges": False,
        "contains_runtime_behavior": False,
        "uses_probability_scores": False,
        "policy_conflict_implies_malicious_intent": False,
        "cooccurrence_implies_dataflow": False,
    }
    _write_json(output_dir / "candidate_manifest.json", manifest)
    return {
        "output_dir": str(output_dir), "selected_case_count": len(selected_cases),
        "candidate_count": candidate_count,
        "candidate_type_counts": validation["candidate_type_counts"],
        "analysis_status_counts": validation["analysis_status_counts"],
        "validation_status": validation["status"],
    }
