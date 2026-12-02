"""Build the deterministic, provenance-preserving MG2 multilingual v2 integration."""
from __future__ import annotations

import csv
import ctypes
import json
import os
import platform
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import _check_output_path, _is_within
from .contracts import EDGE_SCHEMA, NODE_SCHEMA, EdgeType, ProvenanceLevel, versioned_stable_id
from .mg1_multilang_contracts import MG1_MULTILANG_GRAPH_SCHEMA_VERSION
from .mg2_contracts import MG2A_SCHEMA_VERSION
from .mg2a_multilang_contracts import MG2A_MULTILANG_SCHEMA_VERSION
from .mg2b_contracts import MG2B_SCHEMA_VERSION
from .mg2b_multilang_contracts import MG2B_MULTILANG_SCHEMA_VERSION
from .mg2c_contracts import MG2C_SCHEMA_VERSION
from .mg2_integration_multilang_contracts import (
    LANGUAGE_COVERAGE_COLUMNS,
    LIMITATION_COLUMNS,
    MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION,
    MG2_INTEGRATION_MULTILANG_TOOL_VERSION,
    MG3_MULTILANG_INPUT_INTERFACE_VERSION,
    ORIGIN_MULTILANG_V2,
    ORIGIN_POLICY_V1,
    ORIGIN_PYTHON_V1,
    PYTHON_AST_MAPPING_SCHEMA,
    REVIEW_COLUMNS,
    UNCERTAINTY_COLUMNS,
    UNIFIED_EVIDENCE_SCHEMA,
    UNIFIED_FLOW_SCHEMA,
    UNIFIED_OPERATION_SCHEMA,
    UNIFIED_POLICY_SCHEMA,
)
from .p1_adapter import sha256_file


OUTPUT_TABLES = (
    "graph_nodes.parquet", "graph_edges.parquet", "python_ast_id_mapping.parquet",
    "unified_operations.parquet", "unified_flows.parquet",
    "unified_flow_evidence.parquet", "unified_policy_annotations.parquet",
)
OUTPUT_REPORTS = (
    "merge_accounting.json", "language_coverage.csv", "uncertainty_distribution.csv",
    "integration_limitations.csv", "integration_review_queue.csv",
    "mg3_multilang_input_contract.json", "scientific_integration_report.md",
)


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return value


def _dump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _artifact(path: Path, row_count: int | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "path": str(path.resolve()), "sha256": sha256_file(path), "size_bytes": path.stat().st_size,
    }
    if row_count is not None:
        result["row_count"] = row_count
    return result


def _write_table(path: Path, rows: list[dict[str, Any]], schema: pa.Schema) -> None:
    pq.write_table(pa.Table.from_pylist(rows, schema=schema), path, compression="zstd")


def _write_csv(path: Path, columns: tuple[str, ...], rows: Iterable[dict[str, Any]]) -> None:
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows({name: row.get(name, "") for name in columns} for row in rows)


def _git_state() -> dict[str, Any]:
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
        ).stdout.strip()
        dirty = bool(subprocess.run(
            ["git", "status", "--porcelain"], capture_output=True, text=True, check=True,
        ).stdout.strip())
        return {"commit": commit, "dirty": dirty}
    except (OSError, subprocess.CalledProcessError):
        return {"commit": None, "dirty": None}


def _peak_working_set_bytes() -> int | None:
    """Return the process peak working set on Windows without adding a dependency."""
    if os.name != "nt":
        return None
    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
            ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
        ]
    counters = ProcessMemoryCounters(); counters.cb = ctypes.sizeof(counters)
    handle = ctypes.windll.kernel32.GetCurrentProcess()
    if not ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
        return None
    return int(counters.PeakWorkingSetSize)


def _manifest_input_dir(manifest: dict[str, Any], key: str) -> Path:
    return Path(str(manifest["input_directories"][key])).expanduser().resolve()


def validate_source_chain(
    *, mg1_multilang_dir: Path, mg2a_multilang_dir: Path, mg2b_multilang_dir: Path,
    mg2a_v1_dir: Path, mg2b_v1_dir: Path, mg2c_v1_dir: Path | None,
) -> dict[str, Any]:
    """Independently validate every stage and its exact parent bindings."""
    a2_manifest = _json(mg2a_multilang_dir / "operation_manifest.json")
    b2_manifest = _json(mg2b_multilang_dir / "flow_manifest.json")
    a1_manifest = _json(mg2a_v1_dir / "operation_manifest.json")
    mg1_v1_dir = _manifest_input_dir(a1_manifest, "mg1_graph")
    def isolated(command: list[str]) -> dict[str, Any]:
        completed = subprocess.run(
            [sys.executable, "-m", "auditor.graph", *command], capture_output=True, text=True,
        )
        if completed.returncode:
            detail = completed.stderr.strip() or completed.stdout.strip()
            raise ValueError(f"source validator failed ({command[0]}): {detail[-2000:]}")
        try:
            value = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError(f"source validator returned invalid JSON ({command[0]})") from exc
        if not isinstance(value, dict) or value.get("status") != "valid":
            raise ValueError(f"source validator did not report valid ({command[0]})")
        return value

    # The multilingual MG2B validator recursively validates exact MG1 v2.1,
    # MG2A v2, MG2A Python v1, and MG2B Python v1 parents. Running it in an
    # isolated process releases the legacy validators' large temporary lists
    # before integration-specific scans begin.
    b2_report = isolated([
        "validate-mg2b-multilang", "--mg2b-dir", str(mg2b_multilang_dir),
        "--mg1-multilang-dir", str(mg1_multilang_dir),
        "--mg2a-multilang-dir", str(mg2a_multilang_dir),
    ])
    reports: dict[str, Any] = {
        "mg1_multilang": {"status": b2_report.get("mg1_input_validation_status")},
        "mg2a_python_v1": {"status": b2_report.get("mg2a_input_validation_status")},
        "mg2b_python_v1": {"status": b2_report.get("mg2b_v1_validation_status")},
        "mg2a_multilang": {"status": b2_report.get("mg2a_input_validation_status")},
        "mg2b_multilang": b2_report,
    }
    if any(report.get("status") != "valid" for report in reports.values()):
        raise ValueError("recursive multilingual source validation did not validate every parent")
    if mg2c_v1_dir is not None:
        reports["mg2c_python_v1"] = isolated([
            "validate-mg2c", "--mg2c-dir", str(mg2c_v1_dir), "--mg2a-dir", str(mg2a_v1_dir),
        ])
    expected = {
        "mg2a_multilang.mg1": (_manifest_input_dir(a2_manifest, "mg1_multilang"), mg1_multilang_dir),
        "mg2a_multilang.mg2a_v1": (_manifest_input_dir(a2_manifest, "mg2a_python_v1"), mg2a_v1_dir),
        "mg2b_multilang.mg1": (_manifest_input_dir(b2_manifest, "mg1_multilang"), mg1_multilang_dir),
        "mg2b_multilang.mg2a": (_manifest_input_dir(b2_manifest, "mg2a_multilang"), mg2a_multilang_dir),
        "mg2b_multilang.mg2b_v1": (_manifest_input_dir(b2_manifest, "mg2b_python_v1"), mg2b_v1_dir),
    }
    mismatches = [name for name, (observed, wanted) in expected.items() if observed != wanted]
    if mismatches:
        raise ValueError("source manifest path mismatch: " + ", ".join(mismatches))
    archive_hashes = {
        str(_json(path)["source_artifacts"]["canonical_archive"]["sha256"])
        for path in (mg1_multilang_dir / "graph_manifest.json", mg2a_v1_dir / "operation_manifest.json",
                     mg2b_v1_dir / "dataflow_manifest.json", mg2b_multilang_dir / "flow_manifest.json")
    }
    if len(archive_hashes) != 1:
        raise ValueError("source artifacts do not share one canonical dataset hash")
    return {"reports": reports, "dataset_sha256": next(iter(archive_hashes)), "mg1_v1_dir": str(mg1_v1_dir)}


def _mapping_key(row: dict[str, Any]) -> tuple[Any, ...]:
    return (
        row["case_id"], row["relative_path"], row["line_start"], row["line_end"],
        row["column_start"], row["column_end"], row["evidence_ref"],
    )


def _python_ast_mapping(
    operations: list[dict[str, Any]], callsites_path: Path,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    wanted: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for operation in operations:
        wanted[_mapping_key(operation)].append(operation)
    matches: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    columns = [
        "callsite_id", "case_id", "relative_path", "ast_entity_id", "language_id",
        "line_start", "line_end", "column_start", "column_end", "evidence_ref",
    ]
    for batch in pq.ParquetFile(callsites_path).iter_batches(batch_size=4096, columns=columns):
        for row in batch.to_pylist():
            if row["language_id"] != "python":
                continue
            key = _mapping_key(row)
            if key in wanted:
                matches[key].append(row)
    missing = [key for key in wanted if len(matches.get(key, [])) == 0]
    ambiguous = [key for key, rows in matches.items() if len(rows) != 1]
    if missing or ambiguous:
        raise ValueError(
            f"Python v1 to MG1 v2.1 AST mapping is not exact: missing={len(missing)}, ambiguous={len(ambiguous)}"
        )
    mapping_rows: list[dict[str, Any]] = []
    by_operation: dict[str, dict[str, Any]] = {}
    for key in sorted(wanted, key=lambda item: tuple("" if value is None else str(value) for value in item)):
        callsite = matches[key][0]
        for operation in sorted(wanted[key], key=lambda row: str(row["operation_id"])):
            row = {
                "operation_id": operation["operation_id"], "case_id": operation["case_id"],
                "relative_path": operation["relative_path"],
                "source_ast_entity_id": operation["ast_entity_id"],
                "mapped_ast_entity_id": callsite["ast_entity_id"], "callsite_id": callsite["callsite_id"],
                "line_start": operation["line_start"], "line_end": operation["line_end"],
                "column_start": operation["column_start"], "column_end": operation["column_end"],
                "evidence_ref": operation["evidence_ref"],
                "mapping_method": "exact_case_path_span_and_evidence_ref_v1",
            }
            mapping_rows.append(row)
            by_operation[str(operation["operation_id"])] = row
    return sorted(mapping_rows, key=lambda row: str(row["operation_id"])), by_operation


def _representative_cases(
    python_flows: list[dict[str, Any]], multilingual_flows: list[dict[str, Any]],
    multilingual_operations: list[dict[str, Any]],
) -> list[str]:
    chosen: set[str] = set()
    def first(rows: list[dict[str, Any]], language: str, status: str | None = None) -> None:
        candidates = [r for r in rows if (r.get("language_id", language) == language and (status is None or r["flow_status"] == status))]
        if candidates:
            chosen.add(str(sorted(candidates, key=lambda r: (str(r["case_id"]), str(r["flow_id"])))[0]["case_id"]))
    for status in ("STATICALLY_SUPPORTED", "POSSIBLE_BUT_UNRESOLVED"):
        first(python_flows, "python", status)
        first(multilingual_flows, "shell", status)
        first(multilingual_flows, "javascript", status)
    first(multilingual_flows, "javascript")
    ts = sorted((r for r in multilingual_operations if r["language_id"] == "typescript"), key=lambda r: (str(r["case_id"]), str(r["operation_id"])))
    if ts:
        chosen.add(str(ts[0]["case_id"]))
    if not chosen:
        raise ValueError("representative trial selection found no qualifying cases")
    return sorted(chosen)


def _canonical_operations(
    python_rows: list[dict[str, Any]], multilingual_rows: list[dict[str, Any]],
    mapping: dict[str, dict[str, Any]], selected: set[str] | None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], dict[str, int]]:
    result: list[dict[str, Any]] = []
    for row in python_rows:
        if selected is not None and row["case_id"] not in selected:
            continue
        mapped = mapping[str(row["operation_id"])]
        result.append({
            "operation_id": row["operation_id"], "case_id": row["case_id"],
            "relative_path": row["relative_path"], "language_id": "python",
            "ast_entity_id": mapped["mapped_ast_entity_id"], "source_ast_entity_id": row["ast_entity_id"],
            "callsite_id": mapped["callsite_id"], "operation_type": row["operation_type"],
            "callee_symbol": row["callee_symbol"], "resolved_api_symbol": row["resolved_api_symbol"],
            "resolution_status": row["resolution_status"], "analysis_status": row["analysis_status"],
            "argument_summary": row["argument_summary"], "catalog_rule_id": None,
            "catalog_version": row["catalog_version"], "line_start": row["line_start"],
            "line_end": row["line_end"], "column_start": row["column_start"],
            "column_end": row["column_end"], "evidence_ref": row["evidence_ref"],
            "uncertainty_flags": [], "source_graph_schema_version": "mg1_graph_v1",
            "source_parser": "python_ast", "origin_artifact": ORIGIN_PYTHON_V1,
            "origin_schema_version": MG2A_SCHEMA_VERSION,
        })
    for row in multilingual_rows:
        if selected is not None and row["case_id"] not in selected:
            continue
        result.append({
            **{name: row.get(name) for name in UNIFIED_OPERATION_SCHEMA.names if name not in {"source_ast_entity_id", "argument_summary", "origin_artifact", "origin_schema_version"}},
            "source_ast_entity_id": row["ast_entity_id"], "argument_summary": None,
            "origin_artifact": ORIGIN_MULTILANG_V2, "origin_schema_version": MG2A_MULTILANG_SCHEMA_VERSION,
        })
    result.sort(key=lambda row: (0 if row["origin_artifact"] == ORIGIN_PYTHON_V1 else 1, str(row["operation_id"])))
    seen: dict[str, str] = {}
    exact = conflicts = 0
    deduped: list[dict[str, Any]] = []
    for row in result:
        identifier = str(row["operation_id"]); semantic = _dump(row)
        if identifier in seen:
            if seen[identifier] == semantic: exact += 1
            else: conflicts += 1
            continue
        seen[identifier] = semantic; deduped.append(row)
    if conflicts:
        raise ValueError(f"conflicting operation IDs across sources: {conflicts}")
    return deduped, {str(row["operation_id"]): row for row in deduped}, {"exact": exact, "conflicting": conflicts}


def _canonical_flows(
    python_rows: list[dict[str, Any]], multilingual_rows: list[dict[str, Any]],
    multilingual_evidence: list[dict[str, Any]], operations: dict[str, dict[str, Any]],
    selected: set[str] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    result: list[dict[str, Any]] = []; evidence: list[dict[str, Any]] = []
    for row in python_rows:
        if selected is not None and row["case_id"] not in selected: continue
        source = operations.get(str(row["source_operation_id"])); sink = operations.get(str(row["sink_operation_id"]))
        if source is None or sink is None:
            raise ValueError(f"Python flow has a missing operation endpoint: {row['flow_id']}")
        refs = json.loads(str(row["supporting_evidence_refs"]))
        evidence_ids: list[str] = []
        for index, ref in enumerate(refs):
            evidence_id = versioned_stable_id(
                MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION, "python_v1_flow_evidence",
                flow_id=row["flow_id"], step_index=index, evidence_ref=ref,
            )
            evidence_ids.append(evidence_id)
            evidence.append({
                "evidence_id": evidence_id, "source_evidence_id": None, "flow_id": row["flow_id"],
                "case_id": row["case_id"], "relative_path": source["relative_path"], "language_id": "python",
                "step_index": index, "step_kind": "PYTHON_V1_SUPPORTING_EVIDENCE", "symbol": None,
                "line_start": None, "line_end": None, "column_start": None, "column_end": None,
                "evidence_ref": ref, "uncertain": row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED",
                "origin_artifact": ORIGIN_PYTHON_V1, "origin_schema_version": MG2B_SCHEMA_VERSION,
            })
        result.append({
            "flow_id": row["flow_id"], "case_id": row["case_id"], "relative_path": source["relative_path"],
            "language_id": "python", "source_operation_id": row["source_operation_id"],
            "sink_operation_id": row["sink_operation_id"], "source_ast_entity_id": source["ast_entity_id"],
            "sink_ast_entity_id": sink["ast_entity_id"], "source_operation_type": source["operation_type"],
            "sink_operation_type": sink["operation_type"], "source_analysis_status": source["analysis_status"],
            "sink_analysis_status": sink["analysis_status"], "source_resolution_status": source["resolution_status"],
            "sink_resolution_status": sink["resolution_status"], "flow_analysis_status": row["flow_status"],
            "flow_kind": row["flow_kind"], "source_span": row["source_span"], "sink_span": row["sink_span"],
            "ordered_evidence_ids": _dump(evidence_ids),
            "propagation_steps": row["supporting_ast_entity_ids"], "limitations": row["limitations"],
            "analysis_method": row["analysis_method"], "rule_version": MG2B_SCHEMA_VERSION,
            "origin_artifact": ORIGIN_PYTHON_V1, "origin_schema_version": MG2B_SCHEMA_VERSION,
        })
    evidence_by_flow: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in multilingual_evidence:
        if selected is None or row["case_id"] in selected:
            evidence_by_flow[str(row["flow_id"])].append(row)
    for row in multilingual_rows:
        if selected is not None and row["case_id"] not in selected: continue
        source = operations.get(str(row["source_operation_id"])); sink = operations.get(str(row["sink_operation_id"]))
        if source is None or sink is None:
            raise ValueError(f"multilingual flow has a missing operation endpoint: {row['flow_id']}")
        source_evidence = sorted(evidence_by_flow[str(row["flow_id"])], key=lambda item: int(item["step_index"]))
        evidence_ids: list[str] = []
        for item in source_evidence:
            evidence_ids.append(str(item["evidence_id"]))
            evidence.append({
                "evidence_id": item["evidence_id"], "source_evidence_id": item["evidence_id"],
                "flow_id": item["flow_id"], "case_id": item["case_id"], "relative_path": item["relative_path"],
                "language_id": item["language_id"], "step_index": item["step_index"],
                "step_kind": item["step_kind"], "symbol": item["symbol"], "line_start": item["line_start"],
                "line_end": item["line_end"], "column_start": item["column_start"], "column_end": item["column_end"],
                "evidence_ref": item["evidence_ref"], "uncertain": item["uncertain"],
                "origin_artifact": ORIGIN_MULTILANG_V2, "origin_schema_version": MG2B_MULTILANG_SCHEMA_VERSION,
            })
        result.append({
            "flow_id": row["flow_id"], "case_id": row["case_id"], "relative_path": row["relative_path"],
            "language_id": row["language_id"], "source_operation_id": row["source_operation_id"],
            "sink_operation_id": row["sink_operation_id"], "source_ast_entity_id": row["source_ast_entity_id"],
            "sink_ast_entity_id": row["sink_ast_entity_id"], "source_operation_type": row["source_operation_type"],
            "sink_operation_type": row["sink_operation_type"], "source_analysis_status": row["source_analysis_status"],
            "sink_analysis_status": row["sink_analysis_status"], "source_resolution_status": row["source_resolution_status"],
            "sink_resolution_status": row["sink_resolution_status"], "flow_analysis_status": row["flow_status"],
            "flow_kind": row["flow_kind"], "source_span": row["source_span"], "sink_span": row["sink_span"],
            "ordered_evidence_ids": _dump(evidence_ids), "propagation_steps": row["propagation_steps"],
            "limitations": row["limitations"], "analysis_method": row["analysis_method"],
            "rule_version": row["rule_version"], "origin_artifact": ORIGIN_MULTILANG_V2,
            "origin_schema_version": MG2B_MULTILANG_SCHEMA_VERSION,
        })
    result.sort(key=lambda row: (0 if row["origin_artifact"] == ORIGIN_PYTHON_V1 else 1, str(row["flow_id"])))
    evidence.sort(key=lambda row: (str(row["flow_id"]), int(row["step_index"]), str(row["evidence_id"])))
    seen: dict[str, str] = {}; exact = conflicts = 0; deduped: list[dict[str, Any]] = []
    for row in result:
        identifier = str(row["flow_id"]); semantic = _dump(row)
        if identifier in seen:
            if seen[identifier] == semantic: exact += 1
            else: conflicts += 1
            continue
        seen[identifier] = semantic; deduped.append(row)
    if conflicts: raise ValueError(f"conflicting flow IDs across sources: {conflicts}")
    return deduped, evidence, {"exact": exact, "conflicting": conflicts}


def _policy_rows(
    mg2c_dir: Path | None, operations: dict[str, dict[str, Any]], selected: set[str] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if mg2c_dir is None:
        return [], {"mode": "unavailable_no_input", "source_record_count": 0, "evaluated_operation_count": 0}
    manifest = _json(mg2c_dir / "policy_manifest.json")
    binding = manifest.get("policy_binding", {})
    result: list[dict[str, Any]] = []
    for row in pq.read_table(mg2c_dir / "policy_assessments.parquet").to_pylist():
        if selected is not None and row["case_id"] not in selected: continue
        operation = operations.get(str(row["operation_id"]))
        if operation is None:
            raise ValueError(f"MG2C assessment has an unmatched operation: {row['assessment_id']}")
        coverage = "EVALUATED" if binding.get("status") == "trusted_policy_loaded" else "UNAVAILABLE_NO_POLICY"
        result.append({
            "assessment_id": row["assessment_id"], "case_id": row["case_id"],
            "operation_id": row["operation_id"], "language_id": operation["language_id"],
            "relative_path": operation["relative_path"], "task_id": row["task_id"], "policy_id": row["policy_id"],
            "policy_version": row["policy_version"], "policy_assessment_status": row["assessment_state"],
            "operation_type": row["operation_type"], "normalized_target": row["normalized_target"],
            "target_status": row["target_status"], "matched_rule_refs": row["matched_rule_refs"],
            "decision_reason": row["decision_reason"], "evidence_refs": row["evidence_refs"],
            "analysis_method": row["analysis_method"], "limitations": row["limitations"],
            "policy_coverage_status": coverage, "origin_artifact": ORIGIN_POLICY_V1,
            "origin_schema_version": MG2C_SCHEMA_VERSION,
        })
    result.sort(key=lambda row: str(row["assessment_id"]))
    evaluated = sum(row["policy_coverage_status"] == "EVALUATED" for row in result)
    return result, {
        "mode": "trusted_policy_loaded" if binding.get("status") == "trusted_policy_loaded" else "unavailable_no_policy",
        "source_record_count": len(result), "evaluated_operation_count": evaluated,
        "binding": binding,
    }


def _filtered_rows(path: Path, id_field: str, selected: set[str] | None) -> list[dict[str, Any]]:
    rows = pq.read_table(path).to_pylist()
    if selected is not None: rows = [row for row in rows if row["case_id"] in selected]
    return sorted(rows, key=lambda row: str(row[id_field]))


def _graph_delta(
    *, mg2a_v1_dir: Path, mg2a_multilang_dir: Path, mg2b_v1_dir: Path,
    mg2b_multilang_dir: Path, mg2c_v1_dir: Path | None, mapping: dict[str, dict[str, Any]],
    selected: set[str] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    nodes = _filtered_rows(mg2a_v1_dir / "operation_nodes.parquet", "node_id", selected)
    nodes += _filtered_rows(mg2a_multilang_dir / "operation_nodes.parquet", "node_id", selected)
    if mg2c_v1_dir is not None:
        nodes += _filtered_rows(mg2c_v1_dir / "policy_assessment_nodes.parquet", "node_id", selected)
    nodes.sort(key=lambda row: str(row["node_id"]))
    edges: list[dict[str, Any]] = []
    for old in _filtered_rows(mg2a_v1_dir / "operation_edges.parquet", "edge_id", selected):
        mapped = mapping[str(old["target_node_id"])]
        attributes = json.loads(str(old["attributes_json"])); attributes.update({
            "attribute_schema_version": MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION,
            "origin_edge_id": old["edge_id"], "origin_artifact": ORIGIN_PYTHON_V1,
            "source_ast_entity_id_v1": old["source_node_id"], "mapping_method": mapped["mapping_method"],
        })
        source = mapped["mapped_ast_entity_id"]
        edges.append({
            "edge_id": versioned_stable_id(
                MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION, "python_ast_operation_edge",
                case_id=old["case_id"], source_node_id=source, target_node_id=old["target_node_id"],
            ),
            "case_id": old["case_id"], "source_node_id": source, "target_node_id": old["target_node_id"],
            "edge_type": EdgeType.AST_REPRESENTS_OPERATION.value, "evidence_ref": old["evidence_ref"],
            "provenance_level": ProvenanceLevel.STATIC_OPERATION.value, "attributes_json": _dump(attributes),
        })
    edges += _filtered_rows(mg2a_multilang_dir / "operation_edges.parquet", "edge_id", selected)
    edges += _filtered_rows(mg2b_v1_dir / "dataflow_edges.parquet", "edge_id", selected)
    edges += _filtered_rows(mg2b_multilang_dir / "flow_edges.parquet", "edge_id", selected)
    if mg2c_v1_dir is not None:
        edges += _filtered_rows(mg2c_v1_dir / "policy_assessment_edges.parquet", "edge_id", selected)
    edges.sort(key=lambda row: str(row["edge_id"]))
    return nodes, edges


def _base_counts(mg1_dir: Path, selected: set[str] | None) -> tuple[Counter[str], Counter[str], int, int]:
    node_counts: Counter[str] = Counter(); edge_counts: Counter[str] = Counter(); files = cases = 0
    for batch in pq.ParquetFile(mg1_dir / "graph_nodes.parquet").iter_batches(batch_size=65536, columns=["case_id", "node_type"]):
        for row in batch.to_pylist():
            if selected is not None and row["case_id"] not in selected: continue
            node_counts[str(row["node_type"])] += 1
            files += row["node_type"] == "File"; cases += row["node_type"] == "Skill"
    for batch in pq.ParquetFile(mg1_dir / "graph_edges.parquet").iter_batches(batch_size=65536, columns=["case_id", "edge_type"]):
        for row in batch.to_pylist():
            if selected is None or row["case_id"] in selected: edge_counts[str(row["edge_type"])] += 1
    return node_counts, edge_counts, cases, files


def build_mg2_integration_multilang(
    *, mg1_multilang_dir: Path, mg2a_multilang_dir: Path, mg2b_multilang_dir: Path,
    mg2a_v1_dir: Path, mg2b_v1_dir: Path, output_dir: Path,
    mg2c_v1_dir: Path | None = None, representative_trial: bool = False,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    paths = [mg1_multilang_dir, mg2a_multilang_dir, mg2b_multilang_dir, mg2a_v1_dir, mg2b_v1_dir]
    mg1_multilang_dir, mg2a_multilang_dir, mg2b_multilang_dir, mg2a_v1_dir, mg2b_v1_dir = [p.expanduser().resolve() for p in paths]
    mg2c_v1_dir = mg2c_v1_dir.expanduser().resolve() if mg2c_v1_dir is not None else None
    protected = (protected_dataset_root or (Path.cwd() / "Project" / "Dataset")).resolve()
    output_dir = _check_output_path(output_dir, protected, mg1_multilang_dir)
    for source in (*paths, *(() if mg2c_v1_dir is None else (mg2c_v1_dir,))):
        if _is_within(output_dir, Path(source).resolve()):
            raise ValueError(f"refusing output inside immutable source directory: {source}")
    source_validation = validate_source_chain(
        mg1_multilang_dir=mg1_multilang_dir, mg2a_multilang_dir=mg2a_multilang_dir,
        mg2b_multilang_dir=mg2b_multilang_dir, mg2a_v1_dir=mg2a_v1_dir,
        mg2b_v1_dir=mg2b_v1_dir, mg2c_v1_dir=mg2c_v1_dir,
    )
    python_operations = pq.read_table(mg2a_v1_dir / "operations.parquet").to_pylist()
    multilingual_operations = pq.read_table(mg2a_multilang_dir / "operations.parquet").to_pylist()
    python_flows = pq.read_table(mg2b_v1_dir / "dataflow_candidates.parquet").to_pylist()
    multilingual_flows = pq.read_table(mg2b_multilang_dir / "flow_candidates.parquet").to_pylist()
    selected_cases = _representative_cases(python_flows, multilingual_flows, multilingual_operations) if representative_trial else None
    selected = set(selected_cases) if selected_cases is not None else None
    mapping_rows, mapping = _python_ast_mapping(python_operations, mg1_multilang_dir / "callsites.parquet")
    if selected is not None: mapping_rows = [row for row in mapping_rows if row["case_id"] in selected]
    operations, operation_by_id, operation_dups = _canonical_operations(
        python_operations, multilingual_operations, mapping, selected,
    )
    multilang_evidence = pq.read_table(mg2b_multilang_dir / "flow_evidence.parquet").to_pylist()
    flows, evidence, flow_dups = _canonical_flows(
        python_flows, multilingual_flows, multilang_evidence, operation_by_id, selected,
    )
    policies, policy_summary = _policy_rows(mg2c_v1_dir, operation_by_id, selected)
    graph_nodes, graph_edges = _graph_delta(
        mg2a_v1_dir=mg2a_v1_dir, mg2a_multilang_dir=mg2a_multilang_dir,
        mg2b_v1_dir=mg2b_v1_dir, mg2b_multilang_dir=mg2b_multilang_dir,
        mg2c_v1_dir=mg2c_v1_dir, mapping=mapping, selected=selected,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    tables = {
        "graph_nodes.parquet": (graph_nodes, NODE_SCHEMA), "graph_edges.parquet": (graph_edges, EDGE_SCHEMA),
        "python_ast_id_mapping.parquet": (mapping_rows, PYTHON_AST_MAPPING_SCHEMA),
        "unified_operations.parquet": (operations, UNIFIED_OPERATION_SCHEMA),
        "unified_flows.parquet": (flows, UNIFIED_FLOW_SCHEMA),
        "unified_flow_evidence.parquet": (evidence, UNIFIED_EVIDENCE_SCHEMA),
        "unified_policy_annotations.parquet": (policies, UNIFIED_POLICY_SCHEMA),
    }
    for name, (rows, schema) in tables.items(): _write_table(output_dir / name, rows, schema)

    op_origin = Counter(str(row["origin_artifact"]) for row in operations)
    flow_origin = Counter(str(row["origin_artifact"]) for row in flows)
    accounting = {
        "python_v1_operation_count": op_origin[ORIGIN_PYTHON_V1],
        "non_python_v2_operation_count": op_origin[ORIGIN_MULTILANG_V2],
        "unified_operation_count": len(operations),
        "python_v1_flow_count": flow_origin[ORIGIN_PYTHON_V1],
        "non_python_v2_flow_count": flow_origin[ORIGIN_MULTILANG_V2],
        "unified_flow_count": len(flows),
        "exact_duplicate_operation_count": operation_dups["exact"],
        "conflicting_duplicate_operation_count": operation_dups["conflicting"],
        "exact_duplicate_flow_count": flow_dups["exact"],
        "conflicting_duplicate_flow_count": flow_dups["conflicting"],
        "rejected_record_count": 0, "quarantined_record_count": 0,
    }
    _write_json(output_dir / "merge_accounting.json", accounting)
    languages = sorted({str(row["language_id"]) for row in operations})
    coverage_rows = []
    for language in languages:
        language_ops = [row for row in operations if row["language_id"] == language]
        language_flows = [row for row in flows if row["language_id"] == language]
        assessed = {str(row["operation_id"]) for row in policies if row["language_id"] == language and row["policy_coverage_status"] == "EVALUATED"}
        coverage_rows.append({
            "language_id": language, "operation_count": len(language_ops), "flow_count": len(language_flows),
            "statically_supported_flow_count": sum(row["flow_analysis_status"] == "STATICALLY_SUPPORTED" for row in language_flows),
            "possible_but_unresolved_flow_count": sum(row["flow_analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in language_flows),
            "policy_assessment_record_count": sum(row["language_id"] == language for row in policies),
            "policy_evaluated_operation_count": len(assessed),
            "policy_unavailable_operation_count": len(language_ops) - len(assessed),
        })
    _write_csv(output_dir / "language_coverage.csv", LANGUAGE_COVERAGE_COLUMNS, coverage_rows)
    uncertainty_rows = [
        {"dimension": "flow_analysis_status", "value": key, "count": value}
        for key, value in sorted(Counter(str(row["flow_analysis_status"]) for row in flows).items())
    ] + [
        {"dimension": "policy_assessment_status", "value": key, "count": value}
        for key, value in sorted(Counter(str(row["policy_assessment_status"]) for row in policies).items())
    ] + [
        {"dimension": "policy_coverage_status", "value": key, "count": value}
        for key, value in sorted(Counter(str(row["policy_coverage_status"]) for row in policies).items())
    ]
    _write_csv(output_dir / "uncertainty_distribution.csv", UNCERTAINTY_COLUMNS, uncertainty_rows)
    limitation_counts: Counter[tuple[str, str, str]] = Counter()
    for row in flows:
        for limitation in json.loads(str(row["limitations"])):
            limitation_counts[("flow", str(row["language_id"]), str(limitation))] += 1
    limitation_counts[("integration", "typescript", "no_full_corpus_flow_candidates_emitted")] += int(not any(row["language_id"] == "typescript" for row in flows))
    limitation_counts[("policy", "non_python", "mg2c_v1_has_no_multilingual_policy_coverage")] += sum(row["language_id"] != "python" for row in operations)
    _write_csv(output_dir / "integration_limitations.csv", LIMITATION_COLUMNS, [
        {"scope": scope, "language_id": language, "limitation": limitation, "count": count}
        for (scope, language, limitation), count in sorted(limitation_counts.items()) if count
    ])
    review_rows = []
    for row in sorted((r for r in flows if r["flow_analysis_status"] == "POSSIBLE_BUT_UNRESOLVED"), key=lambda r: (r["language_id"], r["flow_id"]))[:200]:
        review_rows.append({
            "record_type": "flow", "record_id": row["flow_id"], "case_id": row["case_id"],
            "relative_path": row["relative_path"], "language_id": row["language_id"],
            "status": row["flow_analysis_status"], "origin_artifact": row["origin_artifact"],
            "evidence_refs": row["ordered_evidence_ids"], "human_verdict": "", "reviewer_id": "", "review_notes": "",
        })
    _write_csv(output_dir / "integration_review_queue.csv", REVIEW_COLUMNS, review_rows)

    base_node_counts, base_edge_counts, case_count, file_count = _base_counts(mg1_multilang_dir, selected)
    delta_node_counts = Counter(str(row["node_type"]) for row in graph_nodes)
    delta_edge_counts = Counter(str(row["edge_type"]) for row in graph_edges)
    logical_node_counts = base_node_counts + delta_node_counts; logical_edge_counts = base_edge_counts + delta_edge_counts
    input_dirs = {
        "mg1_multilang": str(mg1_multilang_dir), "mg2a_multilang": str(mg2a_multilang_dir),
        "mg2b_multilang": str(mg2b_multilang_dir), "mg2a_python_v1": str(mg2a_v1_dir),
        "mg2b_python_v1": str(mg2b_v1_dir), "mg2c_python_v1": str(mg2c_v1_dir) if mg2c_v1_dir else None,
    }
    contract = {
        "interface_version": MG3_MULTILANG_INPUT_INTERFACE_VERSION,
        "integration_schema_version": MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION,
        "selected_cases": selected_cases, "selection_mode": "representative_trial" if representative_trial else "all_cases",
        "base_graph": {
            "nodes": _artifact(mg1_multilang_dir / "graph_nodes.parquet", pq.ParquetFile(mg1_multilang_dir / "graph_nodes.parquet").metadata.num_rows),
            "edges": _artifact(mg1_multilang_dir / "graph_edges.parquet", pq.ParquetFile(mg1_multilang_dir / "graph_edges.parquet").metadata.num_rows),
            "referenced_not_copied": True,
        },
        "tables": {name.removesuffix(".parquet"): _artifact(output_dir / name, len(rows)) for name, (rows, _) in tables.items()},
        "authoritative_tables": {
            "operations": "unified_operations", "flows": "unified_flows",
            "ordered_flow_evidence": "unified_flow_evidence", "policy": "unified_policy_annotations",
            "integration_delta_nodes": "graph_nodes", "integration_delta_edges": "graph_edges",
        },
        "join_contracts": [
            {"from": "unified_operations.ast_entity_id", "to": "base_graph.nodes.node_id", "cardinality": "many-to-one"},
            {"from": "unified_flows.source_operation_id", "to": "unified_operations.operation_id", "cardinality": "many-to-one"},
            {"from": "unified_flows.sink_operation_id", "to": "unified_operations.operation_id", "cardinality": "many-to-one"},
            {"from": "unified_flow_evidence.flow_id", "to": "unified_flows.flow_id", "cardinality": "many-to-one_ordered_by_step_index"},
            {"from": "unified_policy_annotations.operation_id", "to": "unified_operations.operation_id", "cardinality": "zero_or_one_to_one"},
        ],
        "policy_semantics": {
            **policy_summary,
            "missing_annotation_means": "not_evaluated_not_safe",
            "non_python_automatic_inheritance": False,
        },
        "interpretation_constraints": [
            "STATICALLY_SUPPORTED is static-analysis support, not maliciousness.",
            "POSSIBLE_BUT_UNRESOLVED must not be upgraded or used as a confirmed label.",
            "Missing flow evidence is not proof of safety.",
            "Missing policy coverage is unevaluated, not compliant.",
            "No field in this interface is a human-confirmed edge label or model prediction.",
        ],
    }
    _write_json(output_dir / "mg3_multilang_input_contract.json", contract)
    report = (
        "# MG2 Integration v2 Scientific Report\n\n"
        "This bundle is a deterministic static-evidence integration, not a risk detector. "
        "The MG1 structural graph is hash-referenced rather than duplicated.\n\n"
        f"- Operations: {len(operations):,}\n- Flows: {len(flows):,}\n- Evidence records: {len(evidence):,}\n"
        f"- Policy mode: {policy_summary['mode']}\n- TypeScript flows: {sum(r['language_id'] == 'typescript' for r in flows):,}\n\n"
        "Shell results remain dominated by conservative unresolved candidates. Missing TypeScript flows and missing policy "
        "coverage are coverage limitations, never negative evidence.\n"
    )
    (output_dir / "scientific_integration_report.md").write_text(report, encoding="utf-8")
    manifest_path = output_dir / "integration_manifest.json"
    runtime = round(time.perf_counter() - started, 6)
    manifest = {
        "schema_version": MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg2-integration-multilang", "version": MG2_INTEGRATION_MULTILANG_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(), "input_directories": input_dirs,
        "input_schema_versions": {
            "mg1_multilang": MG1_MULTILANG_GRAPH_SCHEMA_VERSION, "mg2a_python_v1": MG2A_SCHEMA_VERSION,
            "mg2b_python_v1": MG2B_SCHEMA_VERSION, "mg2a_multilang": MG2A_MULTILANG_SCHEMA_VERSION,
            "mg2b_multilang": MG2B_MULTILANG_SCHEMA_VERSION,
            "mg2c_python_v1": MG2C_SCHEMA_VERSION if mg2c_v1_dir else None,
        },
        "dataset_sha256": source_validation["dataset_sha256"],
        "input_manifests": {
            "mg1_multilang": _artifact(mg1_multilang_dir / "graph_manifest.json"),
            "mg2a_python_v1": _artifact(mg2a_v1_dir / "operation_manifest.json"),
            "mg2b_python_v1": _artifact(mg2b_v1_dir / "dataflow_manifest.json"),
            "mg2a_multilang": _artifact(mg2a_multilang_dir / "operation_manifest.json"),
            "mg2b_multilang": _artifact(mg2b_multilang_dir / "flow_manifest.json"),
            **({"mg2c_python_v1": _artifact(mg2c_v1_dir / "policy_manifest.json")} if mg2c_v1_dir else {}),
        },
        "input_tables": {
            "mg1_nodes": _artifact(mg1_multilang_dir / "graph_nodes.parquet"),
            "mg1_edges": _artifact(mg1_multilang_dir / "graph_edges.parquet"),
            "mg1_callsites": _artifact(mg1_multilang_dir / "callsites.parquet"),
            "mg2a_python_operations": _artifact(mg2a_v1_dir / "operations.parquet"),
            "mg2b_python_flows": _artifact(mg2b_v1_dir / "dataflow_candidates.parquet"),
            "mg2a_multilang_operations": _artifact(mg2a_multilang_dir / "operations.parquet"),
            "mg2b_multilang_flows": _artifact(mg2b_multilang_dir / "flow_candidates.parquet"),
            "mg2b_multilang_evidence": _artifact(mg2b_multilang_dir / "flow_evidence.parquet"),
            **({"mg2c_policy_assessments": _artifact(mg2c_v1_dir / "policy_assessments.parquet")} if mg2c_v1_dir else {}),
        },
        "output_artifacts": {
            name: _artifact(output_dir / name, len(tables[name][0]) if name in tables else None)
            for name in (*OUTPUT_TABLES, *OUTPUT_REPORTS)
        },
        "selection": {"mode": contract["selection_mode"], "case_ids": selected_cases, "case_count": case_count, "file_count": file_count},
        "logical_graph": {
            "base_graph_referenced_not_copied": True,
            "node_count": sum(logical_node_counts.values()), "edge_count": sum(logical_edge_counts.values()),
            "node_counts_by_type": dict(sorted(logical_node_counts.items())),
            "edge_counts_by_type": dict(sorted(logical_edge_counts.items())),
            "integration_delta_node_count": len(graph_nodes), "integration_delta_edge_count": len(graph_edges),
        },
        "operation_counts_by_language": dict(sorted(Counter(str(r["language_id"]) for r in operations).items())),
        "flow_counts_by_language": dict(sorted(Counter(str(r["language_id"]) for r in flows).items())),
        "flow_status_distribution": dict(sorted(Counter(str(r["flow_analysis_status"]) for r in flows).items())),
        "flow_status_distribution_by_origin": {
            origin: dict(sorted(Counter(
                str(row["flow_analysis_status"]) for row in flows if row["origin_artifact"] == origin
            ).items()))
            for origin in (ORIGIN_PYTHON_V1, ORIGIN_MULTILANG_V2)
        },
        "policy_coverage": {**policy_summary, "unavailable_operation_count": len(operations) - policy_summary["evaluated_operation_count"]},
        "merge_accounting": accounting,
        "catalog_and_rule_versions": sorted({str(r["catalog_version"]) for r in operations} | {str(r["rule_version"]) for r in flows}),
        "git": _git_state(),
        "environment": {"python": platform.python_version(), "platform": platform.platform(), "pyarrow": pa.__version__},
        "runtime": {
            "seconds": runtime, "peak_memory_bytes": _peak_working_set_bytes(),
            "peak_memory_note": "process peak includes recursive legacy source validators; integration base scans use 65,536-row batches",
        },
        "known_limitations": [
            "Python v1 operations require an explicit exact-span/evidence mapping to MG1 v2.1 AST IDs.",
            "MG2C v1 is Python-only; the available Full artifact has no trusted policy loaded.",
            "No TypeScript Full flow candidates were emitted; this is not evidence of no TypeScript flow.",
            "Shell flow candidates are conservative and predominantly POSSIBLE_BUT_UNRESOLVED.",
        ],
        "contains_runtime_behavior": False, "contains_malicious_labels": False,
        "contains_predicted_risk_edges": False, "validation_status": "pending",
    }
    _write_json(manifest_path, manifest)
    from .mg2_integration_multilang_validation import validate_mg2_integration_multilang
    validation = validate_mg2_integration_multilang(
        output_dir, revalidate_sources=False, require_stored_validation=False,
    )
    manifest["validation_status"] = validation["status"]
    # Manifest is intentionally excluded from its own output hash inventory.
    _write_json(manifest_path, manifest)
    _write_json(output_dir / "integration_validation.json", validation)
    return {
        "output_dir": str(output_dir), "status": validation["status"], "case_count": case_count,
        "operation_count": len(operations), "flow_count": len(flows), "evidence_count": len(evidence),
        "policy_record_count": len(policies), "runtime_seconds": runtime,
    }
