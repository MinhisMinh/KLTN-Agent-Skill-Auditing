"""Build RSA Full MG2B conservative static-dataflow artifacts.

All RSA package content is treated as inert data.  The adapter reuses the
existing Python and multilingual MG2B analyzers and never imports or executes
code from a skill.
"""
from __future__ import annotations

import argparse
import csv
import json
import platform
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import pyarrow as pa
import pyarrow.parquet as pq

from auditor.graph.contracts import canonical_json, versioned_stable_id
from auditor.graph.mg2_dataflow import (
    AnalysisBudgetExceeded,
    SINK_TYPES,
    SOURCE_TYPES,
    analyze_source_dataflow,
)
from auditor.graph.mg2b_multilang_dataflow import (
    MultilangAnalysisBudgetExceeded,
    analyze_multilang_dataflow,
)
from auditor.graph.rsa_adapter import validate_mg1_rsa
try:
    from scripts.build_rsa_mg2a_statistics import (
        OPERATION_SCHEMA,
        SCHEMA_VERSION as MG2A_RSA_SCHEMA_VERSION,
        sha256_file,
        validate_statistics as validate_mg2a_statistics,
    )
except ModuleNotFoundError:  # Direct `python scripts/...` execution.
    from build_rsa_mg2a_statistics import (
        OPERATION_SCHEMA,
        SCHEMA_VERSION as MG2A_RSA_SCHEMA_VERSION,
        sha256_file,
        validate_statistics as validate_mg2a_statistics,
    )


SCHEMA_VERSION = "rsa_mg2b_flows_v1"
RULE_VERSION = "rsa_mg2b_rules_v1"
TOOL_VERSION = "0.1.0"
SUPPORTED_LANGUAGES = {"python", "shell", "javascript", "typescript"}
FLOW_STATUSES = {"STATICALLY_SUPPORTED", "POSSIBLE_BUT_UNRESOLVED"}
FLOW_KINDS = {"LOCAL_DEF_USE", "SHELL_PIPELINE", "SHELL_REDIRECTION"}

FLOW_SCHEMA = pa.schema(
    [
        pa.field("flow_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("language_id", pa.string(), nullable=False),
        pa.field("source_operation_id", pa.string(), nullable=False),
        pa.field("sink_operation_id", pa.string(), nullable=False),
        pa.field("source_operation_type", pa.string(), nullable=False),
        pa.field("sink_operation_type", pa.string(), nullable=False),
        pa.field("source_ast_entity_id", pa.string(), nullable=False),
        pa.field("sink_ast_entity_id", pa.string(), nullable=False),
        pa.field("source_analysis_status", pa.string(), nullable=False),
        pa.field("sink_analysis_status", pa.string(), nullable=False),
        pa.field("source_resolution_status", pa.string(), nullable=False),
        pa.field("sink_resolution_status", pa.string(), nullable=False),
        pa.field("source_span", pa.string(), nullable=False),
        pa.field("sink_span", pa.string(), nullable=False),
        pa.field("flow_kind", pa.string(), nullable=False),
        pa.field("flow_status", pa.string(), nullable=False),
        pa.field("propagation_steps", pa.string(), nullable=False),
        pa.field("evidence_refs", pa.string(), nullable=False),
        pa.field("analysis_method", pa.string(), nullable=False),
        pa.field("limitations", pa.string(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)

EVIDENCE_SCHEMA = pa.schema(
    [
        pa.field("evidence_id", pa.string(), nullable=False),
        pa.field("flow_id", pa.string(), nullable=False),
        pa.field("case_id", pa.string(), nullable=False),
        pa.field("relative_path", pa.string(), nullable=False),
        pa.field("language_id", pa.string(), nullable=False),
        pa.field("step_index", pa.int64(), nullable=False),
        pa.field("step_kind", pa.string(), nullable=False),
        pa.field("symbol", pa.string()),
        pa.field("line_start", pa.int64(), nullable=False),
        pa.field("line_end", pa.int64(), nullable=False),
        pa.field("column_start", pa.int64()),
        pa.field("column_end", pa.int64()),
        pa.field("evidence_ref", pa.string(), nullable=False),
        pa.field("uncertain", pa.bool_(), nullable=False),
        pa.field("schema_version", pa.string(), nullable=False),
    ]
)

FILE_COLUMNS = (
    "case_id", "relative_path", "language_id", "parse_status", "operation_count",
    "source_operation_count", "sink_operation_count", "analysis_status",
    "statement_count", "ast_node_count", "unsupported_construct_count",
    "flow_candidate_count", "statically_supported_flow_count",
    "possible_but_unresolved_flow_count", "limitation_count",
)


def write_csv(path: Path, rows: list[dict[str, Any]], columns: Sequence[str]) -> None:
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows(rows)


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def new_output(path: Path, *protected: Path) -> Path:
    output = path.expanduser().resolve()
    if output.exists():
        raise FileExistsError(f"refusing to overwrite output: {output}")
    for item in protected:
        root = item.expanduser().resolve()
        if output == root or root in output.parents:
            raise ValueError(f"output must not be inside protected input: {root}")
    output.mkdir(parents=True)
    return output


def _adapt_operation(row: dict[str, Any]) -> dict[str, Any]:
    return {
        **row,
        "language_id": row["language"],
        "ast_entity_id": row["source_ast_entity_id"],
    }


def _span(operation: dict[str, Any]) -> dict[str, Any]:
    return {
        "relative_path": operation["relative_path"],
        "line_start": operation["line_start"],
        "line_end": operation["line_end"],
        "column_start": operation["column_start"],
        "column_end": operation["column_end"],
    }


def _flow_id(row: dict[str, Any]) -> str:
    return versioned_stable_id(
        SCHEMA_VERSION,
        "flow",
        case_id=row["case_id"],
        relative_path=row["relative_path"],
        language_id=row["language_id"],
        source_operation_id=row["source_operation_id"],
        sink_operation_id=row["sink_operation_id"],
        flow_kind=row["flow_kind"],
    )


_LINE_REF = re.compile(r":L(?P<start>[0-9]+)-L(?P<end>[0-9]+)$")


def _python_steps(
    source: dict[str, Any], sink: dict[str, Any], old_flow: dict[str, Any]
) -> list[dict[str, Any]]:
    source_id = str(source["operation_id"])
    steps: list[dict[str, Any]] = [
        {
            "step_kind": "SOURCE_OPERATION", "symbol": source["operation_type"],
            "line_start": source["line_start"], "line_end": source["line_end"],
            "column_start": source["column_start"], "column_end": source["column_end"],
            "uncertain": source["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED",
            "source_operation_ids": [source_id],
        }
    ]
    endpoint_refs = {str(source["evidence_ref"]), str(sink["evidence_ref"])}
    for ref in sorted(set(json.loads(str(old_flow["supporting_evidence_refs"]))) - endpoint_refs):
        match = _LINE_REF.search(ref)
        if match is None:
            continue
        steps.append(
            {
                "step_kind": "PROPAGATION_EVIDENCE", "symbol": None,
                "line_start": int(match.group("start")), "line_end": int(match.group("end")),
                "column_start": None, "column_end": None,
                "uncertain": old_flow["flow_status"] == "POSSIBLE_BUT_UNRESOLVED",
                "source_operation_ids": [source_id],
            }
        )
    steps.append(
        {
            "step_kind": "SINK_OPERATION", "symbol": sink["operation_type"],
            "line_start": sink["line_start"], "line_end": sink["line_end"],
            "column_start": sink["column_start"], "column_end": sink["column_end"],
            "uncertain": old_flow["flow_status"] == "POSSIBLE_BUT_UNRESOLVED",
            "source_operation_ids": [source_id],
        }
    )
    return steps


def _convert_python_flows(
    old_flows: list[dict[str, Any]], operations: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    by_id = {str(row["operation_id"]): row for row in operations}
    output: list[dict[str, Any]] = []
    for old in old_flows:
        source = by_id[str(old["source_operation_id"])]
        sink = by_id[str(old["sink_operation_id"])]
        limitations = set(json.loads(str(old["limitations"])))
        limitations.add("python_v1_intermediate_evidence_order_not_exported")
        status = str(old["flow_status"])
        if source["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" or sink["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED":
            status = "POSSIBLE_BUT_UNRESOLVED"
            limitations.add("operation_resolution_uncertain")
        steps = _python_steps(source, sink, old)
        row = {
            "case_id": source["case_id"], "relative_path": source["relative_path"],
            "language_id": "python", "source_operation_id": source["operation_id"],
            "sink_operation_id": sink["operation_id"],
            "source_operation_type": source["operation_type"],
            "sink_operation_type": sink["operation_type"],
            "source_ast_entity_id": source["ast_entity_id"],
            "sink_ast_entity_id": sink["ast_entity_id"],
            "source_analysis_status": source["analysis_status"],
            "sink_analysis_status": sink["analysis_status"],
            "source_resolution_status": source["resolution_status"],
            "sink_resolution_status": sink["resolution_status"],
            "source_span": canonical_json(_span(source)), "sink_span": canonical_json(_span(sink)),
            "flow_kind": old["flow_kind"], "flow_status": status,
            "propagation_steps": canonical_json(steps),
            "evidence_refs": canonical_json(sorted(set(json.loads(str(old["supporting_evidence_refs"]))))),
            "analysis_method": old["analysis_method"],
            "limitations": canonical_json(sorted(limitations)), "schema_version": SCHEMA_VERSION,
        }
        row["flow_id"] = _flow_id(row)
        output.append(row)
    return output


def _convert_multilang_flows(old_flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for old in old_flows:
        row = {name: old[name] for name in FLOW_SCHEMA.names if name not in {"flow_id", "schema_version"}}
        row["schema_version"] = SCHEMA_VERSION
        row["flow_id"] = _flow_id(row)
        output.append(row)
    return output


def _evidence_rows(flows: list[dict[str, Any]], file_hashes: dict[tuple[str, str], str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for flow in flows:
        file_hash = file_hashes[(str(flow["case_id"]), str(flow["relative_path"]))]
        for index, step in enumerate(json.loads(str(flow["propagation_steps"]))):
            evidence_ref = (
                f"rsa-mg2b:file-sha256:{file_hash}:{step['step_kind']}:"
                f"L{step['line_start']}-L{step['line_end']}"
            )
            row = {
                "flow_id": flow["flow_id"], "case_id": flow["case_id"],
                "relative_path": flow["relative_path"], "language_id": flow["language_id"],
                "step_index": index, "step_kind": step["step_kind"], "symbol": step.get("symbol"),
                "line_start": step["line_start"], "line_end": step["line_end"],
                "column_start": step.get("column_start"), "column_end": step.get("column_end"),
                "evidence_ref": evidence_ref, "uncertain": bool(step.get("uncertain")),
                "schema_version": SCHEMA_VERSION,
            }
            row["evidence_id"] = versioned_stable_id(
                SCHEMA_VERSION, "evidence", flow_id=flow["flow_id"], step_index=index, step=step
            )
            rows.append(row)
    return rows


def _coverage_status(
    *, language: str | None, parse_status: str, source_count: int, sink_count: int,
    analyzed_status: str | None, flow_count: int,
) -> str:
    if parse_status == "parse_error":
        return "PARSE_ERROR"
    if language not in SUPPORTED_LANGUAGES:
        return "UNSUPPORTED_LANGUAGE_OR_FILE"
    if parse_status == "partial" or parse_status.endswith("_limit_exceeded"):
        return analyzed_status or "PARTIALLY_ANALYZED"
    if not source_count or not sink_count:
        return "NO_ELIGIBLE_SOURCE_SINK_PAIR"
    if analyzed_status and analyzed_status.startswith("BUDGET_EXCEEDED"):
        return analyzed_status
    if analyzed_status and analyzed_status.startswith("ANALYSIS_ERROR"):
        return analyzed_status
    return "ANALYZED_WITH_FLOW" if flow_count else "ANALYZED_NO_FLOW_FOUND"


def _review_queue(flows: list[dict[str, Any]], per_stratum: int = 20) -> list[dict[str, Any]]:
    columns = (
        "flow_id", "language_id", "case_id", "relative_path", "flow_status", "flow_kind",
        "source_operation_type", "sink_operation_type", "source_span", "sink_span",
        "propagation_steps", "evidence_refs", "limitations", "human_verdict", "reviewer_id", "review_notes",
    )
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in flows:
        groups[(row["language_id"], row["flow_status"], f"{row['source_operation_type']}->{row['sink_operation_type']}")].append(row)
    selected = [row for key in sorted(groups) for row in sorted(groups[key], key=lambda item: item["flow_id"])[:per_stratum]]
    return [
        {name: "" if name in {"human_verdict", "reviewer_id", "review_notes"} else row[name] for name in columns}
        for row in sorted(selected, key=lambda item: (item["language_id"], item["flow_id"]))
    ]


def build_statistics(
    *, inventory_dir: Path, mg1_dir: Path, mg2a_dir: Path, output_dir: Path,
    max_source_bytes: int = 16_777_216, max_statements: int = 10_000,
    max_ast_nodes: int = 100_000, max_propagation_depth: int = 256,
    max_candidate_pairs: int = 10_000,
) -> dict[str, Any]:
    started = time.perf_counter()
    inventory_dir = inventory_dir.expanduser().resolve()
    mg1_dir = mg1_dir.expanduser().resolve()
    mg2a_dir = mg2a_dir.expanduser().resolve()
    inventory_manifest = json.loads((inventory_dir / "inventory_manifest.json").read_text(encoding="utf-8"))
    dataset_root = Path(str(inventory_manifest["dataset_root"])).expanduser().resolve()
    output = new_output(output_dir, inventory_dir, mg1_dir, mg2a_dir, dataset_root)
    if validate_mg1_rsa(mg1_dir, inventory_dir).get("status") != "valid":
        raise ValueError("MG1 RSA input is invalid")
    if validate_mg2a_statistics(output_dir=mg2a_dir, inventory_dir=inventory_dir, mg1_dir=mg1_dir).get("status") != "valid":
        raise ValueError("MG2A RSA input is invalid")
    mg2a_manifest = json.loads((mg2a_dir / "rsa_mg2a_manifest.json").read_text(encoding="utf-8"))
    if mg2a_manifest.get("schema_version") != MG2A_RSA_SCHEMA_VERSION:
        raise ValueError("unsupported MG2A RSA schema")
    if pq.ParquetFile(mg2a_dir / "rsa_mg2a_operation_candidates.parquet").schema_arrow != OPERATION_SCHEMA:
        raise ValueError("MG2A RSA operation schema mismatch")

    inventory = pq.read_table(inventory_dir / "files.parquet").to_pylist()
    evaluation = pq.read_table(inventory_dir / "evaluation_metadata.parquet").to_pylist()
    mg1_coverage = pq.read_table(mg1_dir / "file_coverage.parquet").to_pylist()
    operations = [_adapt_operation(row) for row in pq.read_table(mg2a_dir / "rsa_mg2a_operation_candidates.parquet").to_pylist()]
    inventory_by_key = {(str(row["case_id"]), str(row["relative_path"])): row for row in inventory}
    coverage_by_key = {(str(row["case_id"]), str(row["relative_path"])): row for row in mg1_coverage}
    operations_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in operations:
        operations_by_file[(str(row["case_id"]), str(row["relative_path"]))].append(row)

    flows: list[dict[str, Any]] = []
    file_stats: dict[tuple[str, str], dict[str, Any]] = {}
    file_hashes: dict[tuple[str, str], str] = {}
    for key in sorted(inventory_by_key):
        item = inventory_by_key[key]
        cover = coverage_by_key[key]
        language = cover.get("language_id")
        file_ops = operations_by_file[key]
        source_count = sum(row["operation_type"] in SOURCE_TYPES for row in file_ops)
        sink_count = sum(row["operation_type"] in SINK_TYPES for row in file_ops)
        stats = {"analysis_status": None, "statement_count": 0, "ast_node_count": 0, "unsupported_construct_count": 0}
        file_stats[key] = stats
        if language not in SUPPORTED_LANGUAGES or cover["parse_status"] == "parse_error" or not source_count or not sink_count:
            continue
        path = (dataset_root / str(item["dataset_relative_path"])).resolve()
        if path.is_symlink() or not path.is_file() or dataset_root not in path.parents:
            raise ValueError(f"source isolation failure: {key}")
        if path.stat().st_size > max_source_bytes:
            stats["analysis_status"] = "BUDGET_EXCEEDED:max_source_bytes"
            continue
        if sha256_file(path) != str(item["file_sha256"]):
            raise ValueError(f"source hash mismatch: {key}")
        data = path.read_bytes()
        file_hashes[key] = str(item["file_sha256"])
        try:
            if language == "python":
                old, analyzer_stats = analyze_source_dataflow(
                    case_id=key[0], relative_path=key[1], file_sha256=str(item["file_sha256"]),
                    text=data.decode("utf-8"), operations=file_ops,
                    max_statements_per_scope=max_statements, max_flows_per_file=max_candidate_pairs,
                )
                converted = _convert_python_flows(old, file_ops)
                stats.update({"statement_count": 0, "ast_node_count": 0, **analyzer_stats})
            else:
                old, analyzer_stats = analyze_multilang_dataflow(
                    case_id=key[0], relative_path=key[1], language_id=str(language),
                    file_sha256=str(item["file_sha256"]), data=data, operations=file_ops,
                    max_statements=max_statements, max_ast_nodes=max_ast_nodes,
                    max_propagation_depth=max_propagation_depth, max_candidate_pairs=max_candidate_pairs,
                )
                converted = _convert_multilang_flows(old)
                stats.update(analyzer_stats)
            stats["analysis_status"] = "ANALYZED"
            flows.extend(converted)
        except (AnalysisBudgetExceeded, MultilangAnalysisBudgetExceeded) as exc:
            stats["analysis_status"] = f"BUDGET_EXCEEDED:{exc}"
        except (UnicodeDecodeError, SyntaxError, ImportError, ModuleNotFoundError, MemoryError, RecursionError, ValueError) as exc:
            stats["analysis_status"] = f"ANALYSIS_ERROR:{type(exc).__name__}"

    flows.sort(key=lambda row: (row["case_id"], row["relative_path"], row["flow_id"]))
    # Every flow is from an analyzed source file, so its file hash is available.
    evidence = _evidence_rows(flows, file_hashes)
    flows_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in flows:
        flows_by_file[(row["case_id"], row["relative_path"])].append(row)

    file_rows: list[dict[str, Any]] = []
    limitations: Counter[tuple[str, str]] = Counter()
    for key in sorted(inventory_by_key):
        cover = coverage_by_key[key]
        file_ops = operations_by_file[key]
        file_flows = flows_by_file[key]
        stats = file_stats[key]
        for flow in file_flows:
            for limitation in json.loads(flow["limitations"]):
                limitations[(str(cover.get("language_id") or "unsupported"), str(limitation))] += 1
        source_count = sum(row["operation_type"] in SOURCE_TYPES for row in file_ops)
        sink_count = sum(row["operation_type"] in SINK_TYPES for row in file_ops)
        file_rows.append({
            "case_id": key[0], "relative_path": key[1],
            "language_id": str(cover.get("language_id") or "unsupported"),
            "parse_status": cover["parse_status"], "operation_count": len(file_ops),
            "source_operation_count": source_count, "sink_operation_count": sink_count,
            "analysis_status": _coverage_status(
                language=cover.get("language_id"), parse_status=str(cover["parse_status"]),
                source_count=source_count, sink_count=sink_count,
                analyzed_status=stats["analysis_status"], flow_count=len(file_flows),
            ),
            "statement_count": stats["statement_count"], "ast_node_count": stats["ast_node_count"],
            "unsupported_construct_count": stats["unsupported_construct_count"],
            "flow_candidate_count": len(file_flows),
            "statically_supported_flow_count": sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in file_flows),
            "possible_but_unresolved_flow_count": sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in file_flows),
            "limitation_count": sum(len(json.loads(row["limitations"])) for row in file_flows),
        })

    pq.write_table(pa.Table.from_pylist(flows, schema=FLOW_SCHEMA), output / "rsa_mg2b_flow_candidates.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(evidence, schema=EVIDENCE_SCHEMA), output / "rsa_mg2b_flow_evidence.parquet", compression="zstd")
    write_csv(output / "rsa_mg2b_flows_by_file.csv", file_rows, FILE_COLUMNS)

    skill_rows = []
    file_count_by_case = Counter(row["case_id"] for row in inventory)
    for case_id in sorted(str(row["case_id"]) for row in evaluation):
        case_files = [row for row in file_rows if row["case_id"] == case_id]
        case_flows = [row for row in flows if row["case_id"] == case_id]
        skill_rows.append({
            "case_id": case_id, "file_count": file_count_by_case[case_id],
            "files_with_eligible_pair": sum(int(row["source_operation_count"]) > 0 and int(row["sink_operation_count"]) > 0 for row in case_files),
            "files_with_flow": len({row["relative_path"] for row in case_flows}),
            "source_operation_count": sum(int(row["source_operation_count"]) for row in case_files),
            "sink_operation_count": sum(int(row["sink_operation_count"]) for row in case_files),
            "flow_candidate_count": len(case_flows),
            "statically_supported_flow_count": sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in case_flows),
            "possible_but_unresolved_flow_count": sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in case_flows),
        })
    skill_columns = ("case_id", "file_count", "files_with_eligible_pair", "files_with_flow", "source_operation_count", "sink_operation_count", "flow_candidate_count", "statically_supported_flow_count", "possible_but_unresolved_flow_count")
    write_csv(output / "rsa_mg2b_flows_by_skill.csv", skill_rows, skill_columns)

    language_rows = []
    for language in sorted({row["language_id"] for row in file_rows}):
        files = [row for row in file_rows if row["language_id"] == language]
        language_flows = [row for row in flows if row["language_id"] == language]
        language_rows.append({
            "language_id": language, "file_count": len(files),
            "eligible_pair_file_count": sum(int(row["source_operation_count"]) > 0 and int(row["sink_operation_count"]) > 0 for row in files),
            "analyzed_file_count": sum(str(row["analysis_status"]).startswith("ANALYZED") for row in files),
            "flow_file_count": len({(row["case_id"], row["relative_path"]) for row in language_flows}),
            "flow_skill_count": len({row["case_id"] for row in language_flows}),
            "source_operation_count": sum(int(row["source_operation_count"]) for row in files),
            "sink_operation_count": sum(int(row["sink_operation_count"]) for row in files),
            "flow_candidate_count": len(language_flows),
            "statically_supported_flow_count": sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in language_flows),
            "possible_but_unresolved_flow_count": sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in language_flows),
        })
    language_columns = ("language_id", "file_count", "eligible_pair_file_count", "analyzed_file_count", "flow_file_count", "flow_skill_count", "source_operation_count", "sink_operation_count", "flow_candidate_count", "statically_supported_flow_count", "possible_but_unresolved_flow_count")
    write_csv(output / "rsa_mg2b_flows_by_language.csv", language_rows, language_columns)

    pair_counts = Counter((row["source_operation_type"], row["sink_operation_type"], row["flow_status"], row["flow_kind"], row["language_id"]) for row in flows)
    pair_rows = [{"source_operation_type": key[0], "sink_operation_type": key[1], "flow_status": key[2], "flow_kind": key[3], "language_id": key[4], "count": count} for key, count in sorted(pair_counts.items())]
    write_csv(output / "rsa_mg2b_source_sink_distribution.csv", pair_rows, ("source_operation_type", "sink_operation_type", "flow_status", "flow_kind", "language_id", "count"))
    status_counts = Counter(row["flow_status"] for row in flows)
    write_csv(output / "rsa_mg2b_status_distribution.csv", [{"flow_status": key, "count": count} for key, count in sorted(status_counts.items())], ("flow_status", "count"))
    limitation_rows = [{"language_id": key[0], "limitation": key[1], "count": count} for key, count in sorted(limitations.items())]
    write_csv(output / "rsa_mg2b_analysis_limitations.csv", limitation_rows, ("language_id", "limitation", "count"))
    review_columns = ("flow_id", "language_id", "case_id", "relative_path", "flow_status", "flow_kind", "source_operation_type", "sink_operation_type", "source_span", "sink_span", "propagation_steps", "evidence_refs", "limitations", "human_verdict", "reviewer_id", "review_notes")
    review = _review_queue(flows)
    write_csv(output / "rsa_mg2b_review_queue.csv", review, review_columns)

    labels = {str(row["case_id"]): str(row["dataset_class"]) for row in evaluation}
    label_rows = []
    for label in sorted(set(labels.values())):
        cases = {case for case, value in labels.items() if value == label}
        selected = [row for row in flows if row["case_id"] in cases]
        for pair in sorted({f"{row['source_operation_type']}->{row['sink_operation_type']}" for row in flows}):
            pair_flows = [row for row in selected if f"{row['source_operation_type']}->{row['sink_operation_type']}" == pair]
            label_rows.append({"dataset_class": label, "source_sink_pair": pair, "skill_denominator": len(cases), "flow_count": len(pair_flows), "skills_with_flow": len({row["case_id"] for row in pair_flows}), "files_with_flow": len({(row["case_id"], row["relative_path"]) for row in pair_flows})})
    write_csv(output / "rsa_mg2b_label_descriptive_eda.csv", label_rows, ("dataset_class", "source_sink_pair", "skill_denominator", "flow_count", "skills_with_flow", "files_with_flow"))

    source_operations = sum(row["operation_type"] in SOURCE_TYPES for row in operations)
    sink_operations = sum(row["operation_type"] in SINK_TYPES for row in operations)
    eligible_files = sum(int(row["source_operation_count"]) > 0 and int(row["sink_operation_count"]) > 0 for row in file_rows)
    operation_by_id = {str(row["operation_id"]): row for row in operations}
    aggregate_pairs = Counter(f"{row['source_operation_type']}->{row['sink_operation_type']}" for row in flows)
    kind_counts = Counter(row["flow_kind"] for row in flows)
    reason_counts = Counter(row["analysis_status"] for row in file_rows)
    unresolved_expansion_flows = sum(
        operation_by_id[str(row["source_operation_id"])]["catalog_rule_id"] == "SHELL_VARIABLE_EXPANSION"
        for row in flows
    )
    network_send_flows = sum(row["sink_operation_type"] == "NETWORK_SEND" for row in flows)
    receive_exec_flows = sum(
        row["source_operation_type"] == "NETWORK_RECEIVE" and row["sink_operation_type"] == "PROCESS_EXEC"
        for row in flows
    )
    report = [
        "# RSA Full MG2B Conservative Static Dataflow", "",
        "**Status:** OBSERVED for the input hashes in `rsa_mg2b_manifest.json`.", "",
        "Flow candidates are conservative static relationships, not confirmed execution, exfiltration, remote-code execution, maliciousness, or safety judgments.", "",
        "## Coverage", "",
        f"- Skills: {len(skill_rows)}", f"- Files: {len(file_rows)}",
        f"- Eligible source operations: {source_operations}", f"- Eligible sink operations: {sink_operations}",
        f"- Files containing both a source and sink: {eligible_files}", f"- Flow candidates: {len(flows)}",
        f"- STATICALLY_SUPPORTED: {status_counts['STATICALLY_SUPPORTED']}",
        f"- POSSIBLE_BUT_UNRESOLVED: {status_counts['POSSIBLE_BUT_UNRESOLVED']}", "",
        "## Source-to-sink pairs", "",
        *[f"- `{name}`: {count}" for name, count in aggregate_pairs.most_common()], "",
        "## Flow kinds", "",
        *[f"- `{name}`: {count}" for name, count in kind_counts.most_common()], "",
        "## Coverage outcomes", "",
        *[f"- `{name}`: {count} files" for name, count in reason_counts.most_common()], "",
        "## Evidence quality and hypotheses", "",
        f"- {unresolved_expansion_flows} flows depend on an unresolved `SHELL_VARIABLE_EXPANSION` source; these do not establish environment-secret access.",
        f"- {network_send_flows} flows end at `NETWORK_SEND`; none establishes successful transfer or exfiltration.",
        f"- `NETWORK_RECEIVE->PROCESS_EXEC` supported propagation paths: {receive_exec_flows}; co-occurrence is not counted.",
        "- The supported redirection flows establish a bounded syntactic propagation relation only; endpoint execution and transfer success remain unevaluated.", "",
        "## Highest-frequency limitations", "",
        *[f"- `{name}`: {count}" for (_language, name), count in limitations.most_common(10)], "",
        "## Interpretation boundaries", "",
        "- Co-occurrence alone never creates a flow.",
        "- Unresolved MG2A endpoints cannot produce a STATICALLY_SUPPORTED flow.",
        "- Shell variable expansion remains uncertain and is not a confirmed secret/environment access.",
        "- NETWORK_SEND is not confirmed exfiltration; NETWORK_RECEIVE to PROCESS_EXEC is not automatically remote-code execution.",
        "- Missing flows and unsupported files do not establish safety.",
        "- Labels are joined only in a separate descriptive EDA artifact after extraction.", "",
        "## Remaining gaps", "",
        "- No interprocedural, cross-file, promise/callback, whole-program, runtime, policy, taxonomy, or Risk Auditor inference is performed.",
        "- Precision, recall, F1, candidate recall, and vulnerability prevalence are NOT EVALUATED without independently reviewed flow ground truth.", "",
    ]
    (output / "rsa_mg2b_report.md").write_text("\n".join(report), encoding="utf-8")

    deterministic_names = (
        "rsa_mg2b_flow_candidates.parquet", "rsa_mg2b_flow_evidence.parquet",
        "rsa_mg2b_flows_by_file.csv", "rsa_mg2b_flows_by_skill.csv",
        "rsa_mg2b_flows_by_language.csv", "rsa_mg2b_source_sink_distribution.csv",
        "rsa_mg2b_status_distribution.csv", "rsa_mg2b_analysis_limitations.csv",
        "rsa_mg2b_review_queue.csv", "rsa_mg2b_label_descriptive_eda.csv", "rsa_mg2b_report.md",
    )
    manifest = {
        "schema_version": SCHEMA_VERSION, "rule_version": RULE_VERSION, "tool_version": TOOL_VERSION,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_tree_sha256": inventory_manifest["dataset_tree_sha256"],
        "input_directories": {"inventory": str(inventory_dir), "mg1": str(mg1_dir), "mg2a": str(mg2a_dir)},
        "input_hashes": {
            "inventory_manifest.json": sha256_file(inventory_dir / "inventory_manifest.json"),
            "inventory_files.parquet": sha256_file(inventory_dir / "files.parquet"),
            "mg1_manifest.json": sha256_file(mg1_dir / "manifest.json"),
            "mg1_file_coverage.parquet": sha256_file(mg1_dir / "file_coverage.parquet"),
            "mg2a_manifest.json": sha256_file(mg2a_dir / "rsa_mg2a_manifest.json"),
            "mg2a_operations.parquet": sha256_file(mg2a_dir / "rsa_mg2a_operation_candidates.parquet"),
        },
        "analysis_budgets": {"max_source_bytes": max_source_bytes, "max_statements": max_statements, "max_ast_nodes": max_ast_nodes, "max_propagation_depth": max_propagation_depth, "max_candidate_pairs": max_candidate_pairs},
        "counts": {"skills": len(skill_rows), "files": len(file_rows), "operations": len(operations), "source_operations": source_operations, "sink_operations": sink_operations, "eligible_pair_files": eligible_files, "flows": len(flows), "evidence": len(evidence), "by_status": dict(sorted(status_counts.items())), "by_language": dict(sorted(Counter(row["language_id"] for row in flows).items()))},
        "runtime_seconds": time.perf_counter() - started, "peak_memory_bytes": None,
        "environment": {"python": platform.python_version(), "os": platform.platform(), "pyarrow": pa.__version__},
        "label_fields_used_for_extraction": False, "rsa_skill_code_executed": False,
        "contains_confirmed_exfiltration": False, "contains_confirmed_remote_execution": False,
        "semantic_boundary": "static intraprocedural per-file candidate relationships only",
        "outputs": {name: sha256_file(output / name) for name in deterministic_names},
    }
    write_json(output / "rsa_mg2b_manifest.json", manifest)
    validation = validate_statistics(output_dir=output, inventory_dir=inventory_dir, mg1_dir=mg1_dir, mg2a_dir=mg2a_dir)
    write_json(output / "rsa_mg2b_validation.json", validation)
    return manifest | {"validation": validation}


def validate_statistics(*, output_dir: Path, inventory_dir: Path, mg1_dir: Path, mg2a_dir: Path) -> dict[str, Any]:
    output = output_dir.expanduser().resolve()
    inventory_dir = inventory_dir.expanduser().resolve()
    mg1_dir = mg1_dir.expanduser().resolve()
    mg2a_dir = mg2a_dir.expanduser().resolve()
    if validate_mg1_rsa(mg1_dir, inventory_dir).get("status") != "valid":
        raise ValueError("MG1 RSA input is invalid")
    if validate_mg2a_statistics(output_dir=mg2a_dir, inventory_dir=inventory_dir, mg1_dir=mg1_dir).get("status") != "valid":
        raise ValueError("MG2A RSA input is invalid")
    manifest = json.loads((output / "rsa_mg2b_manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != SCHEMA_VERSION or manifest.get("rule_version") != RULE_VERSION:
        raise ValueError("unsupported RSA MG2B schema/rule version")
    if pq.ParquetFile(output / "rsa_mg2b_flow_candidates.parquet").schema_arrow != FLOW_SCHEMA:
        raise ValueError("flow schema mismatch")
    if pq.ParquetFile(output / "rsa_mg2b_flow_evidence.parquet").schema_arrow != EVIDENCE_SCHEMA:
        raise ValueError("evidence schema mismatch")
    for name, expected in manifest.get("outputs", {}).items():
        if sha256_file(output / name) != expected:
            raise ValueError(f"output artifact hash mismatch: {name}")
    expected_inputs = {
        "inventory_manifest.json": sha256_file(inventory_dir / "inventory_manifest.json"),
        "inventory_files.parquet": sha256_file(inventory_dir / "files.parquet"),
        "mg1_manifest.json": sha256_file(mg1_dir / "manifest.json"),
        "mg1_file_coverage.parquet": sha256_file(mg1_dir / "file_coverage.parquet"),
        "mg2a_manifest.json": sha256_file(mg2a_dir / "rsa_mg2a_manifest.json"),
        "mg2a_operations.parquet": sha256_file(mg2a_dir / "rsa_mg2a_operation_candidates.parquet"),
    }
    errors: list[str] = []
    if manifest.get("input_hashes") != expected_inputs:
        errors.append("input artifact hash mismatch")
    inventory_manifest = json.loads((inventory_dir / "inventory_manifest.json").read_text(encoding="utf-8"))
    if manifest.get("dataset_tree_sha256") != inventory_manifest.get("dataset_tree_sha256"):
        errors.append("dataset provenance mismatch")
    inventory = pq.read_table(inventory_dir / "files.parquet").to_pylist()
    operations = pq.read_table(mg2a_dir / "rsa_mg2a_operation_candidates.parquet").to_pylist()
    flows = pq.read_table(output / "rsa_mg2b_flow_candidates.parquet").to_pylist()
    evidence = pq.read_table(output / "rsa_mg2b_flow_evidence.parquet").to_pylist()
    operation_by_id = {str(row["operation_id"]): row for row in operations}
    flow_ids = [str(row["flow_id"]) for row in flows]
    evidence_ids = [str(row["evidence_id"]) for row in evidence]
    if len(flow_ids) != len(set(flow_ids)):
        errors.append("duplicate flow IDs")
    if len(evidence_ids) != len(set(evidence_ids)):
        errors.append("duplicate evidence IDs")
    cross_case = orphan = invalid_span = invalid_flow = 0
    for row in flows:
        source = operation_by_id.get(str(row["source_operation_id"]))
        sink = operation_by_id.get(str(row["sink_operation_id"]))
        if source is None or sink is None:
            orphan += 1
            continue
        if not (source["case_id"] == sink["case_id"] == row["case_id"]):
            cross_case += 1
        if not (source["relative_path"] == sink["relative_path"] == row["relative_path"]):
            invalid_flow += 1
        if row["flow_id"] != _flow_id(row) or row["schema_version"] != SCHEMA_VERSION:
            invalid_flow += 1
        if source["operation_type"] not in SOURCE_TYPES or sink["operation_type"] not in SINK_TYPES:
            invalid_flow += 1
        if source["source_ast_entity_id"] != row["source_ast_entity_id"] or sink["source_ast_entity_id"] != row["sink_ast_entity_id"]:
            invalid_flow += 1
        if row["flow_status"] not in FLOW_STATUSES or row["flow_kind"] not in FLOW_KINDS:
            invalid_flow += 1
        if (source["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" or sink["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED") and row["flow_status"] != "POSSIBLE_BUT_UNRESOLVED":
            invalid_flow += 1
        try:
            source_span = json.loads(row["source_span"])
            sink_span = json.loads(row["sink_span"])
            steps = json.loads(row["propagation_steps"])
            refs = json.loads(row["evidence_refs"])
            limits = json.loads(row["limitations"])
        except (TypeError, ValueError, json.JSONDecodeError):
            invalid_flow += 1
            continue
        if source_span != _span(source) or sink_span != _span(sink):
            invalid_span += 1
        if not isinstance(steps, list) or not steps or steps[0].get("step_kind") != "SOURCE_OPERATION" or steps[-1].get("step_kind") != "SINK_OPERATION":
            invalid_flow += 1
        if not isinstance(refs, list) or not isinstance(limits, list):
            invalid_flow += 1
        if row["flow_status"] == "STATICALLY_SUPPORTED" and any(bool(step.get("uncertain")) for step in steps):
            invalid_flow += 1
    evidence_by_flow = Counter(str(row["flow_id"]) for row in evidence)
    flow_by_id = {str(row["flow_id"]): row for row in flows}
    for row in evidence:
        flow = flow_by_id.get(str(row["flow_id"]))
        if flow is None:
            invalid_flow += 1
            continue
        steps = json.loads(flow["propagation_steps"])
        index = int(row["step_index"])
        if index < 0 or index >= len(steps):
            invalid_flow += 1
            continue
        step = steps[index]
        expected_id = versioned_stable_id(SCHEMA_VERSION, "evidence", flow_id=flow["flow_id"], step_index=index, step=step)
        if row["evidence_id"] != expected_id or row["case_id"] != flow["case_id"] or row["relative_path"] != flow["relative_path"]:
            invalid_flow += 1
        if int(row["line_start"]) < 1 or int(row["line_end"]) < int(row["line_start"]):
            invalid_span += 1
    for flow in flows:
        if evidence_by_flow[str(flow["flow_id"])] != len(json.loads(flow["propagation_steps"])):
            invalid_flow += 1
    with (output / "rsa_mg2b_flows_by_file.csv").open(encoding="utf-8", newline="") as handle:
        file_rows = list(csv.DictReader(handle))
    inventory_keys = {(str(row["case_id"]), str(row["relative_path"])) for row in inventory}
    if len(file_rows) != len(inventory) or {(row["case_id"], row["relative_path"]) for row in file_rows} != inventory_keys:
        errors.append("file coverage mismatch")
    with (output / "rsa_mg2b_flows_by_skill.csv").open(encoding="utf-8", newline="") as handle:
        skill_rows = list(csv.DictReader(handle))
    expected_skill_count = pq.ParquetFile(inventory_dir / "evaluation_metadata.parquet").metadata.num_rows
    if len(skill_rows) != expected_skill_count or len({row["case_id"] for row in skill_rows}) != expected_skill_count:
        errors.append("skill coverage mismatch")
    if sum(int(row["flow_candidate_count"]) for row in file_rows) != len(flows):
        errors.append("file flow total mismatch")
    if sum(int(row["flow_candidate_count"]) for row in skill_rows) != len(flows):
        errors.append("skill flow total mismatch")
    for value, label in ((cross_case, "cross-case flows"), (orphan, "orphan endpoints"), (invalid_span, "invalid spans"), (invalid_flow, "invalid flow/evidence rows")):
        if value:
            errors.append(f"{label}: {value}")
    if manifest.get("label_fields_used_for_extraction") is not False or manifest.get("rsa_skill_code_executed") is not False:
        errors.append("safety declaration failure")
    if errors:
        raise ValueError("RSA MG2B validation failed: " + "; ".join(sorted(set(errors))))
    return {
        "status": "valid", "schema_version": SCHEMA_VERSION,
        "skill_count": len(skill_rows), "file_count": len(file_rows),
        "flow_count": len(flows), "evidence_count": len(evidence),
        "duplicate_flow_id_count": 0, "duplicate_evidence_id_count": 0,
        "foreign_key_error_count": 0, "cross_case_flow_count": 0,
        "invalid_source_span_count": 0,
        "flow_status_counts": dict(sorted(Counter(row["flow_status"] for row in flows).items())),
        "flow_counts_by_language": dict(sorted(Counter(row["language_id"] for row in flows).items())),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build RSA Full MG2B conservative static-dataflow statistics")
    parser.add_argument("--inventory-dir", type=Path, required=True)
    parser.add_argument("--mg1-dir", type=Path, required=True)
    parser.add_argument("--mg2a-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-source-bytes", type=int, default=16_777_216)
    parser.add_argument("--max-statements", type=int, default=10_000)
    parser.add_argument("--max-ast-nodes", type=int, default=100_000)
    parser.add_argument("--max-propagation-depth", type=int, default=256)
    parser.add_argument("--max-candidate-pairs", type=int, default=10_000)
    parser.add_argument("--validate-only", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.validate_only:
        result = validate_statistics(output_dir=args.output_dir, inventory_dir=args.inventory_dir, mg1_dir=args.mg1_dir, mg2a_dir=args.mg2a_dir)
    else:
        result = build_statistics(
            inventory_dir=args.inventory_dir, mg1_dir=args.mg1_dir, mg2a_dir=args.mg2a_dir,
            output_dir=args.output_dir, max_source_bytes=args.max_source_bytes,
            max_statements=args.max_statements, max_ast_nodes=args.max_ast_nodes,
            max_propagation_depth=args.max_propagation_depth,
            max_candidate_pairs=args.max_candidate_pairs,
        )
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
