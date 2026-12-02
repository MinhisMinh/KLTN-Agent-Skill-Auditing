"""Comprehensive deterministic evaluation of existing RSA MG1/MG2A/MG2B artifacts.

This script evaluates already-produced static evidence.  It never imports,
executes, or contacts code/endpoints from an RSA skill and never exports raw
argument/target values.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import platform
import re
import statistics
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

import pyarrow as pa
import pyarrow.parquet as pq

from auditor.graph.rsa_adapter import validate_mg1_rsa

try:
    from scripts.build_rsa_mg2a_statistics import validate_statistics as validate_mg2a
    from scripts.build_rsa_mg2b_statistics import validate_statistics as validate_mg2b
except ModuleNotFoundError:  # Direct `python scripts/...` execution.
    from build_rsa_mg2a_statistics import validate_statistics as validate_mg2a
    from build_rsa_mg2b_statistics import validate_statistics as validate_mg2b


ANALYSIS_VERSION = "rsa_static_evaluation_full_v1"
OPERATION_TYPES = (
    "ENV_READ", "FILE_READ", "FILE_WRITE", "PROCESS_EXEC",
    "NETWORK_SEND", "NETWORK_RECEIVE", "DYNAMIC_EXEC",
)
SOURCE_TYPES = {"ENV_READ", "FILE_READ", "NETWORK_RECEIVE"}
SINK_TYPES = {"FILE_WRITE", "PROCESS_EXEC", "NETWORK_SEND", "DYNAMIC_EXEC"}
SCRIPT_EXTENSIONS = {".py", ".sh", ".bash", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_csv(path: Path, rows: list[dict[str, Any]], columns: Sequence[str] | None = None) -> None:
    if columns is None:
        columns = tuple(rows[0]) if rows else ()
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows(rows)


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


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


def quantile(values: Sequence[float | int], probability: float) -> float | None:
    if not values:
        return None
    ordered = sorted(float(value) for value in values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def describe(values: Sequence[int | float]) -> dict[str, Any]:
    if not values:
        return {"n": 0, "minimum": "NOT_AVAILABLE", "median": "NOT_AVAILABLE", "mean": "NOT_AVAILABLE", "p90": "NOT_AVAILABLE", "p95": "NOT_AVAILABLE", "maximum": "NOT_AVAILABLE"}
    numeric = [float(value) for value in values]
    return {
        "n": len(numeric), "minimum": min(numeric), "median": statistics.median(numeric),
        "mean": round(statistics.fmean(numeric), 6), "p90": quantile(numeric, 0.90),
        "p95": quantile(numeric, 0.95), "maximum": max(numeric),
    }


def safe_file_identifier(relative_path: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", relative_path.replace("/", "__")).strip("._") or "file"
    suffix = hashlib.sha256(relative_path.encode("utf-8")).hexdigest()[:10]
    return f"{stem[:100]}__{suffix}.md"


def stable_rank(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def json_list(value: str | list[Any] | None) -> list[Any]:
    if isinstance(value, list):
        return value
    if not value:
        return []
    parsed = json.loads(value)
    return parsed if isinstance(parsed, list) else []


def compact_counter(counter: Counter[str]) -> str:
    return ";".join(f"{key}:{counter[key]}" for key in sorted(counter)) or "NONE"


def pct(numerator: int, denominator: int) -> float | str:
    return round(100.0 * numerator / denominator, 6) if denominator else "NOT_APPLICABLE"


def operation_assessment(operation: dict[str, Any], target_count: int, flow_count: int) -> str:
    op = operation["operation_type"]
    rule = operation["catalog_rule_id"]
    status = operation["analysis_status"]
    if rule == "SHELL_VARIABLE_EXPANSION":
        evidence = "Shell variable expansion observed; variable origin remains unresolved and is not confirmed environment-secret access."
    elif op == "NETWORK_SEND":
        evidence = "Network-send candidate classified from catalogued syntax; no successful outbound transfer or exfiltration is established."
    elif op == "NETWORK_RECEIVE":
        evidence = "Network-receive candidate classified from catalogued syntax; transfer success and received content are not observed."
    elif op in {"FILE_READ", "FILE_WRITE"}:
        evidence = f"{op} candidate classified from a catalogued call, command, or redirection."
    elif op in {"PROCESS_EXEC", "DYNAMIC_EXEC"}:
        evidence = f"{op} candidate classified from static syntax; execution and runtime payload semantics are not observed."
    else:
        evidence = f"{op} static operation candidate observed."
    structure = (
        f"MG1 AST entity {operation['source_ast_entity_id']} and callsite "
        f"{operation['callsite_id']} support the classification; the syntactic symbol is "
        f"{operation.get('callee_symbol') or 'UNKNOWN'} and the resolved API symbol is "
        f"{operation.get('resolved_api_symbol') or 'UNKNOWN'}."
    )
    target = "No target fact is linked to this callsite." if not target_count else f"{target_count} sanitized target fact(s) are linked."
    flow = "No emitted MG2B flow references this action." if not flow_count else f"Referenced by {flow_count} emitted MG2B flow(s)."
    return f"{evidence} {structure} Analysis status is {status}. {target} {flow}"


def file_assessment(row: dict[str, Any]) -> str:
    if row["mg1_parse_status"] in {"unsupported", "excluded_evaluation_metadata"}:
        return "Coverage-limited file: MG1 structural parsing is unavailable or intentionally excluded; absence of operations is not a safety conclusion."
    if row["mg1_parse_status"] == "parse_error":
        return "Parser error recorded; operation and flow absence cannot be interpreted as a safe negative. Human review should inspect syntax compatibility."
    parts = [f"MG1 status {row['mg1_parse_status']}; {row['total_operations']} operation candidate(s) and {row['total_flow_candidates']} flow candidate(s)."]
    if int(row["unresolved_operations"]):
        parts.append(f"{row['unresolved_operations']} operation(s) remain unresolved.")
    if int(row["unresolved_flows"]):
        parts.append(f"{row['unresolved_flows']} flow(s) retain uncertainty; inspect limitations and propagation steps.")
    elif int(row["statically_supported_flows"]):
        parts.append("Static dependency evidence exists, but runtime execution and maliciousness remain unobserved.")
    else:
        parts.append("No emitted dependency was found; this does not prove absence of runtime behavior.")
    return " ".join(parts)


def _table(rows: list[dict[str, Any]], columns: Sequence[str]) -> str:
    if not rows:
        return "_No rows._\n"
    lines = ["| " + " | ".join(columns) + " |", "|" + "|".join("---" for _ in columns) + "|"]
    for row in rows:
        values = [str(row.get(column, "")).replace("|", "\\|").replace("\n", " ") for column in columns]
        lines.append("| " + " | ".join(values) + " |")
    return "\n".join(lines) + "\n"


def analyze(
    *, inventory_dir: Path, mg1_dir: Path, mg2a_dir: Path, mg2b_dir: Path, output_dir: Path
) -> dict[str, Any]:
    started = time.perf_counter()
    inventory_dir = inventory_dir.expanduser().resolve()
    mg1_dir = mg1_dir.expanduser().resolve()
    mg2a_dir = mg2a_dir.expanduser().resolve()
    mg2b_dir = mg2b_dir.expanduser().resolve()
    for directory in (inventory_dir, mg1_dir, mg2a_dir, mg2b_dir):
        if not directory.is_dir():
            raise FileNotFoundError(directory)
    output = new_output(output_dir, inventory_dir, mg1_dir, mg2a_dir, mg2b_dir)

    mg1_validation = validate_mg1_rsa(mg1_dir, inventory_dir)
    mg2a_validation = validate_mg2a(output_dir=mg2a_dir, inventory_dir=inventory_dir, mg1_dir=mg1_dir)
    mg2b_validation = validate_mg2b(output_dir=mg2b_dir, inventory_dir=inventory_dir, mg1_dir=mg1_dir, mg2a_dir=mg2a_dir)
    if any(report.get("status") != "valid" for report in (mg1_validation, mg2a_validation, mg2b_validation)):
        raise ValueError("all MG1/MG2A/MG2B inputs must independently validate")

    inventory_manifest = json.loads((inventory_dir / "inventory_manifest.json").read_text(encoding="utf-8"))
    mg1_manifest = json.loads((mg1_dir / "manifest.json").read_text(encoding="utf-8"))
    mg2a_manifest = json.loads((mg2a_dir / "rsa_mg2a_manifest.json").read_text(encoding="utf-8"))
    mg2b_manifest = json.loads((mg2b_dir / "rsa_mg2b_manifest.json").read_text(encoding="utf-8"))
    dataset_hashes = {str(item.get("dataset_tree_sha256")) for item in (inventory_manifest, mg1_manifest, mg2a_manifest, mg2b_manifest)}
    if len(dataset_hashes) != 1:
        raise ValueError("RSA input artifacts do not share one dataset tree hash")

    inventory = pq.read_table(inventory_dir / "files.parquet").to_pylist()
    evaluation = pq.read_table(inventory_dir / "evaluation_metadata.parquet").to_pylist()
    ast_rows = pq.read_table(mg1_dir / "ast_entities.parquet").to_pylist()
    callsites = pq.read_table(mg1_dir / "callsites.parquet").to_pylist()
    arguments = pq.read_table(mg1_dir / "argument_facts.parquet").to_pylist()
    targets = pq.read_table(mg1_dir / "target_facts.parquet").to_pylist()
    bindings = pq.read_table(mg1_dir / "binding_facts.parquet").to_pylist()
    references = pq.read_table(mg1_dir / "reference_facts.parquet").to_pylist()
    mg1_coverage = pq.read_table(mg1_dir / "file_coverage.parquet").to_pylist()
    operations = pq.read_table(mg2a_dir / "rsa_mg2a_operation_candidates.parquet").to_pylist()
    flows = pq.read_table(mg2b_dir / "rsa_mg2b_flow_candidates.parquet").to_pylist()
    flow_evidence = pq.read_table(mg2b_dir / "rsa_mg2b_flow_evidence.parquet").to_pylist()
    mg2a_files = read_csv(mg2a_dir / "rsa_mg2a_operations_by_file.csv")
    mg2b_files = read_csv(mg2b_dir / "rsa_mg2b_flows_by_file.csv")

    inventory_by_key = {(str(row["case_id"]), str(row["relative_path"])): row for row in inventory}
    labels = {str(row["case_id"]): str(row["dataset_class"]) for row in evaluation}
    coverage_by_key = {(str(row["case_id"]), str(row["relative_path"])): row for row in mg1_coverage}
    mg2a_file_by_key = {(row["case_id"], row["relative_path"]): row for row in mg2a_files}
    mg2b_file_by_key = {(row["case_id"], row["relative_path"]): row for row in mg2b_files}
    callsite_by_id = {str(row["callsite_id"]): row for row in callsites}
    operation_by_id = {str(row["operation_id"]): row for row in operations}
    if len(operation_by_id) != len(operations):
        raise ValueError("duplicate MG2A operation IDs")
    flow_by_id = {str(row["flow_id"]): row for row in flows}
    if len(flow_by_id) != len(flows):
        raise ValueError("duplicate MG2B flow IDs")
    for flow in flows:
        source = operation_by_id.get(str(flow["source_operation_id"]))
        sink = operation_by_id.get(str(flow["sink_operation_id"]))
        if source is None or sink is None:
            raise ValueError("MG2B flow endpoint is absent from MG2A")
        if not (source["case_id"] == sink["case_id"] == flow["case_id"] and source["relative_path"] == sink["relative_path"] == flow["relative_path"]):
            raise ValueError("MG2B cross-case or cross-file endpoint")

    args_by_call: dict[str, list[dict[str, Any]]] = defaultdict(list)
    targets_by_call: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in arguments:
        if row.get("callsite_id"):
            args_by_call[str(row["callsite_id"])].append(row)
    for row in targets:
        if row.get("callsite_id"):
            targets_by_call[str(row["callsite_id"])].append(row)
    flows_by_operation: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for flow in flows:
        flows_by_operation[str(flow["source_operation_id"])].append(flow)
        if flow["sink_operation_id"] != flow["source_operation_id"]:
            flows_by_operation[str(flow["sink_operation_id"])].append(flow)

    # RQ2: one sanitized row per action.
    action_rows: list[dict[str, Any]] = []
    for operation in sorted(operations, key=lambda row: str(row["operation_id"])):
        call_id = str(operation["callsite_id"])
        action_targets = targets_by_call.get(call_id, [])
        action_args = args_by_call.get(call_id, [])
        action_flows = flows_by_operation.get(str(operation["operation_id"]), [])
        target_types = sorted({str(row["target_type"]) for row in action_targets})
        value_summary = Counter(str(row["value_kind"]) for row in action_targets)
        limitations = set(str(item) for item in operation["uncertainty_flags"])
        for flow in action_flows:
            limitations.update(str(item) for item in json_list(flow["limitations"]))
        source_count = sum(flow["source_operation_id"] == operation["operation_id"] for flow in action_flows)
        sink_count = sum(flow["sink_operation_id"] == operation["operation_id"] for flow in action_flows)
        row = {
            "case_id": operation["case_id"], "relative_path": operation["relative_path"],
            "language_id": operation["language"], "operation_id": operation["operation_id"],
            "operation_type": operation["operation_type"], "source_ast_entity_id": operation["source_ast_entity_id"],
            "callsite_id": operation["callsite_id"], "syntactic_symbol": operation.get("callee_symbol") or "UNKNOWN",
            "resolved_api_symbol": operation.get("resolved_api_symbol") or "UNKNOWN",
            "catalog_rule_id": operation["catalog_rule_id"], "resolution_status": operation["resolution_status"],
            "analysis_status": operation["analysis_status"],
            "uncertainty_flags": ";".join(sorted(str(item) for item in operation["uncertainty_flags"])) or "NONE",
            "line_start": operation["line_start"], "line_end": operation["line_end"],
            "column_start": operation["column_start"] if operation["column_start"] is not None else "UNKNOWN",
            "column_end": operation["column_end"] if operation["column_end"] is not None else "UNKNOWN",
            "evidence_ref": operation["evidence_ref"], "argument_count": len(action_args),
            "target_count": len(action_targets), "target_types": ";".join(target_types) or "NONE",
            "value_resolution_summary": compact_counter(value_summary) if action_targets else "NO_TARGET_FACT",
            "associated_flow_count": len({str(flow["flow_id"]) for flow in action_flows}),
            "used_as_source_count": source_count, "used_as_sink_count": sink_count,
            "statically_supported_flow_count": sum(flow["flow_status"] == "STATICALLY_SUPPORTED" for flow in action_flows),
            "unresolved_flow_count": sum(flow["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for flow in action_flows),
            "flow_ids": ";".join(sorted({str(flow["flow_id"]) for flow in action_flows})) or "NONE",
            "analysis_limitations": ";".join(sorted(limitations)) or "NONE",
        }
        row["grounded_assessment"] = operation_assessment(operation, len(action_targets), int(row["associated_flow_count"]))
        row["cannot_conclude"] = "No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established."
        action_rows.append(row)
    action_columns = tuple(action_rows[0])
    write_csv(output / "actions_all.csv", action_rows, action_columns)
    actions_with = [row for row in action_rows if int(row["associated_flow_count"]) > 0]
    actions_without = [row for row in action_rows if int(row["associated_flow_count"]) == 0]
    actions_review = [row for row in action_rows if row["analysis_status"] != "STATICALLY_RESOLVED" or row["analysis_limitations"] != "NONE"]
    write_csv(output / "actions_with_flows.csv", actions_with, action_columns)
    write_csv(output / "actions_without_flows.csv", actions_without, action_columns)
    write_csv(output / "actions_requiring_review.csv", actions_review, action_columns)

    def action_group_rows(group_key: str) -> list[dict[str, Any]]:
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in action_rows:
            grouped[str(row[group_key])].append(row)
        output_rows = []
        for key, rows in sorted(grouped.items()):
            output_rows.append({
                group_key: key, "operation_count": len(rows),
                "file_count": len({(row["case_id"], row["relative_path"]) for row in rows}),
                "skill_count": len({row["case_id"] for row in rows}),
                "statically_resolved_count": sum(row["analysis_status"] == "STATICALLY_RESOLVED" for row in rows),
                "approximate_count": sum(row["analysis_status"] == "APPROXIMATE_CATEGORY" for row in rows),
                "unresolved_count": sum(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in rows),
                "operations_in_flow_count": sum(int(row["associated_flow_count"]) > 0 for row in rows),
            })
        return output_rows

    actions_by_type = action_group_rows("operation_type")
    write_csv(output / "actions_by_type.csv", actions_by_type)
    action_file_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    action_skill_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in action_rows:
        action_file_groups[(row["case_id"], row["relative_path"])].append(row)
        action_skill_groups[row["case_id"]].append(row)
    actions_by_file = [{"case_id": key[0], "relative_path": key[1], "operation_count": len(rows), "operation_types": compact_counter(Counter(row["operation_type"] for row in rows)), "unresolved_count": sum(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in rows), "operations_in_flow_count": sum(int(row["associated_flow_count"]) > 0 for row in rows)} for key, rows in sorted(action_file_groups.items())]
    actions_by_skill = [{"case_id": key, "operation_count": len(rows), "operation_types": compact_counter(Counter(row["operation_type"] for row in rows)), "unresolved_count": sum(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in rows), "operations_in_flow_count": sum(int(row["associated_flow_count"]) > 0 for row in rows)} for key, rows in sorted(action_skill_groups.items())]
    write_csv(output / "actions_by_file.csv", actions_by_file)
    write_csv(output / "actions_by_skill.csv", actions_by_skill)

    # RQ5: flow records and aggregates.
    flow_rows: list[dict[str, Any]] = []
    for flow in sorted(flows, key=lambda row: str(row["flow_id"])):
        source = operation_by_id[str(flow["source_operation_id"])]
        sink = operation_by_id[str(flow["sink_operation_id"])]
        source_targets = targets_by_call.get(str(source["callsite_id"]), [])
        sink_targets = targets_by_call.get(str(sink["callsite_id"]), [])
        steps = json_list(flow["propagation_steps"])
        row = {name: flow[name] for name in (
            "flow_id", "case_id", "relative_path", "language_id", "source_operation_id", "sink_operation_id",
            "source_operation_type", "sink_operation_type", "source_analysis_status", "sink_analysis_status",
            "flow_status", "flow_kind", "analysis_method", "source_span", "sink_span", "limitations",
        )}
        row.update({
            "propagation_step_count": len(steps), "propagation_steps": flow["propagation_steps"],
            "evidence_refs": flow["evidence_refs"],
            "source_target_type": ";".join(sorted({str(item["target_type"]) for item in source_targets})) or "NONE",
            "sink_target_type": ";".join(sorted({str(item["target_type"]) for item in sink_targets})) or "NONE",
            "propagation_shape": "DIRECT" if len(steps) <= 2 else "MULTISTEP",
            "grounded_assessment": f"{flow['source_operation_type']} to {flow['sink_operation_type']} {flow['flow_kind']} candidate with {len(steps)} evidence step(s); status {flow['flow_status']}. No runtime behavior or maliciousness is established.",
        })
        flow_rows.append(row)
    flow_columns = tuple(flow_rows[0]) if flow_rows else ()
    write_csv(output / "flows_all.csv", flow_rows, flow_columns)

    required_pairs = (
        "FILE_READ->NETWORK_SEND", "ENV_READ->NETWORK_SEND", "ENV_READ->FILE_WRITE",
        "ENV_READ->PROCESS_EXEC", "FILE_READ->FILE_WRITE", "NETWORK_RECEIVE->PROCESS_EXEC",
        "NETWORK_RECEIVE->DYNAMIC_EXEC",
    )
    observed_pairs = {f"{row['source_operation_type']}->{row['sink_operation_type']}" for row in flow_rows}
    pair_rows = []
    for pair in sorted(observed_pairs | set(required_pairs)):
        rows = [row for row in flow_rows if f"{row['source_operation_type']}->{row['sink_operation_type']}" == pair]
        pair_rows.append({"source_sink_pair": pair, "flow_count": len(rows), "file_count": len({(row["case_id"], row["relative_path"]) for row in rows}), "skill_count": len({row["case_id"] for row in rows}), "statically_supported_count": sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in rows), "unresolved_count": sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in rows), "analysis_availability": "ANALYZED"})
    write_csv(output / "flows_by_pair.csv", pair_rows)
    write_csv(output / "source_sink_distribution.csv", pair_rows)
    status_rows = [{"flow_status": status, "count": count, "denominator": len(flow_rows), "percentage": pct(count, len(flow_rows))} for status, count in sorted(Counter(row["flow_status"] for row in flow_rows).items())]
    write_csv(output / "flow_status_distribution.csv", status_rows)

    def aggregate_flows(key_names: tuple[str, ...], filename: str) -> list[dict[str, Any]]:
        groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
        for row in flow_rows:
            groups[tuple(str(row[key]) for key in key_names)].append(row)
        rows = []
        for key, values in sorted(groups.items()):
            rows.append({**dict(zip(key_names, key)), "flow_count": len(values), "statically_supported_count": sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in values), "unresolved_count": sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in values), "pairs": compact_counter(Counter(f"{row['source_operation_type']}->{row['sink_operation_type']}" for row in values)), "flow_kinds": compact_counter(Counter(row["flow_kind"] for row in values))})
        write_csv(output / filename, rows)
        return rows

    flows_by_language = aggregate_flows(("language_id",), "flows_by_language.csv")
    flows_by_file = aggregate_flows(("case_id", "relative_path"), "flows_by_file.csv")
    flows_by_skill = aggregate_flows(("case_id",), "flows_by_skill.csv")
    limitation_counts = Counter(str(item) for row in flow_rows for item in json_list(row["limitations"]))
    flow_limitations = [{"limitation": key, "count": count, "flow_denominator": len(flow_rows), "percentage": pct(count, len(flow_rows))} for key, count in sorted(limitation_counts.items(), key=lambda item: (-item[1], item[0]))]
    write_csv(output / "flow_limitations.csv", flow_limitations)
    shutil_review = read_csv(mg2b_dir / "rsa_mg2b_review_queue.csv")
    write_csv(output / "flow_review_queue.csv", shutil_review, tuple(shutil_review[0]) if shutil_review else ())

    # RQ3: all-file table.
    ast_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    refs_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    targets_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in ast_rows:
        ast_by_file[(str(row["case_id"]), str(row["relative_path"]))].append(row)
    for row in references:
        refs_by_file[(str(row["case_id"]), str(row["relative_path"]))].append(row)
    for row in targets:
        targets_by_file[(str(row["case_id"]), str(row["relative_path"]))].append(row)
    flow_file_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in flow_rows:
        flow_file_groups[(row["case_id"], row["relative_path"])].append(row)

    file_rows: list[dict[str, Any]] = []
    for key in sorted(inventory_by_key):
        inv = inventory_by_key[key]
        cover = coverage_by_key[key]
        a_file = mg2a_file_by_key[key]
        b_file = mg2b_file_by_key[key]
        file_ast = ast_by_file.get(key, [])
        file_actions = action_file_groups.get(key, [])
        file_flows = flow_file_groups.get(key, [])
        normalized = Counter(str(row["normalized_kind"]) for row in file_ast)
        op_counts = Counter(str(row["operation_type"]) for row in file_actions)
        pairs = sorted({f"{row['source_operation_type']}->{row['sink_operation_type']}" for row in file_flows})
        flow_limits = sum(len(json_list(row["limitations"])) for row in file_flows)
        parse_status = str(cover["parse_status"])
        coverage_reason = "NONE"
        if parse_status == "parse_error":
            coverage_reason = str(cover.get("error_type") or "PARSER_ERROR")
        elif parse_status in {"unsupported", "excluded_evaluation_metadata"}:
            coverage_reason = parse_status.upper()
        elif str(b_file["analysis_status"]).startswith(("BUDGET_EXCEEDED", "ANALYSIS_ERROR")):
            coverage_reason = str(b_file["analysis_status"])
        row = {
            "case_id": key[0], "relative_path": key[1], "extension": inv["extension"],
            "language_id": cover.get("language_id") or "UNSUPPORTED", "file_size_bytes": inv["size_bytes"],
            "mg1_parse_status": parse_status, "mg2a_analysis_status": a_file["analysis_coverage_status"],
            "mg2b_analysis_status": b_file["analysis_status"], "coverage_limitation_reason": coverage_reason,
            "ast_entity_count": cover["entity_count"], "callsite_count": cover["callsite_count"],
            "function_count": normalized["FUNCTION"], "import_count": normalized["IMPORT"],
            "assignment_count": normalized["ASSIGNMENT"], "command_count": normalized["COMMAND"],
            "argument_fact_count": cover["argument_fact_count"], "binding_fact_count": cover["binding_fact_count"],
            "target_fact_count": cover["target_fact_count"], "reference_fact_count": cover["reference_fact_count"],
            **{f"{name}_count": op_counts[name] for name in OPERATION_TYPES},
            "OTHER_OPERATION_count": sum(value for name, value in op_counts.items() if name not in OPERATION_TYPES),
            "total_operations": len(file_actions),
            "statically_resolved_operations": sum(item["analysis_status"] == "STATICALLY_RESOLVED" for item in file_actions),
            "approximate_operations": sum(item["analysis_status"] == "APPROXIMATE_CATEGORY" for item in file_actions),
            "unresolved_operations": sum(item["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for item in file_actions),
            "source_endpoint_count": int(b_file["source_operation_count"]), "sink_endpoint_count": int(b_file["sink_operation_count"]),
            "total_flow_candidates": len(file_flows),
            "statically_supported_flows": sum(item["flow_status"] == "STATICALLY_SUPPORTED" for item in file_flows),
            "unresolved_flows": sum(item["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for item in file_flows),
            "unique_source_sink_pairs": ";".join(pairs) or "NONE",
            "top_flow_kinds": compact_counter(Counter(item["flow_kind"] for item in file_flows)),
            "flow_limitation_count": flow_limits,
            "target_types": ";".join(sorted({str(item["target_type"]) for item in targets_by_file.get(key, [])})) or "NONE",
            "reference_types": ";".join(sorted({str(item["reference_kind"]) for item in refs_by_file.get(key, [])})) or "NONE",
        }
        row["assessment"] = file_assessment(row)
        file_rows.append(row)
    file_columns = tuple(file_rows[0])
    write_csv(output / "files_all.csv", file_rows, file_columns)
    write_csv(output / "files_with_operations.csv", [row for row in file_rows if int(row["total_operations"]) > 0], file_columns)
    write_csv(output / "files_without_operations.csv", [row for row in file_rows if int(row["total_operations"]) == 0], file_columns)
    write_csv(output / "files_with_flows.csv", [row for row in file_rows if int(row["total_flow_candidates"]) > 0], file_columns)
    write_csv(output / "files_with_unresolved_evidence.csv", [row for row in file_rows if int(row["unresolved_operations"]) > 0 or int(row["unresolved_flows"]) > 0], file_columns)
    write_csv(output / "files_with_analysis_errors.csv", [row for row in file_rows if row["mg1_parse_status"] == "parse_error" or str(row["mg2b_analysis_status"]).startswith(("ANALYSIS_ERROR", "BUDGET_EXCEEDED"))], file_columns)

    # RQ4: all-skill table.
    files_by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in file_rows:
        files_by_case[row["case_id"]].append(row)
    skill_rows: list[dict[str, Any]] = []
    for case_id in sorted(labels):
        case_files = files_by_case[case_id]
        case_actions = action_skill_groups.get(case_id, [])
        case_flows = [row for row in flow_rows if row["case_id"] == case_id]
        op_counts = Counter(row["operation_type"] for row in case_actions)
        flow_pairs = Counter(f"{row['source_operation_type']}->{row['sink_operation_type']}" for row in case_flows)
        limitations = Counter(str(item) for row in case_flows for item in json_list(row["limitations"]))
        hottest = sorted(case_files, key=lambda row: (-int(row["total_operations"]), row["relative_path"]))[:3]
        gaps = sum(row["coverage_limitation_reason"] != "NONE" for row in case_files)
        if gaps:
            next_layer = "MG2A_OR_PARSER_COVERAGE_IMPROVEMENT"
        elif any(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in case_actions):
            next_layer = "MG2A_RESOLUTION_IMPROVEMENT"
        elif any(int(row["source_endpoint_count"]) and int(row["sink_endpoint_count"]) and not int(row["total_flow_candidates"]) for row in case_files):
            next_layer = "MG2B_PROPAGATION_IMPROVEMENT"
        elif case_flows:
            next_layer = "TAXONOMY_MAPPING_AND_SEMANTIC_REVIEW"
        else:
            next_layer = "SEMANTIC_REVIEW_IF_SCOPE_REQUIRES"
        row = {
            "case_id": case_id, "total_files": len(case_files),
            "analyzed_files": sum(row["mg1_parse_status"] in {"parsed", "partial", "parsed_entity_limit_exceeded", "parsed_depth_limit_exceeded"} for row in case_files),
            "unsupported_files": sum(row["mg1_parse_status"] in {"unsupported", "excluded_evaluation_metadata"} for row in case_files),
            "parser_errors": sum(row["mg1_parse_status"] == "parse_error" for row in case_files),
            "ast_entity_count": sum(int(row["ast_entity_count"]) for row in case_files),
            "callsite_count": sum(int(row["callsite_count"]) for row in case_files),
            "total_structural_facts": sum(int(row["argument_fact_count"]) + int(row["binding_fact_count"]) + int(row["target_fact_count"]) + int(row["reference_fact_count"]) for row in case_files),
            "total_operation_candidates": len(case_actions), "operations_by_type": compact_counter(op_counts),
            "statically_resolved_operations": sum(row["analysis_status"] == "STATICALLY_RESOLVED" for row in case_actions),
            "approximate_operations": sum(row["analysis_status"] == "APPROXIMATE_CATEGORY" for row in case_actions),
            "unresolved_operations": sum(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in case_actions),
            "files_with_operations": sum(int(row["total_operations"]) > 0 for row in case_files),
            "total_flow_candidates": len(case_flows),
            "statically_supported_flows": sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in case_flows),
            "unresolved_flows": sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in case_flows),
            "source_sink_distribution": compact_counter(flow_pairs),
            "unique_source_operation_ids": len({row["source_operation_id"] for row in case_flows}),
            "unique_sink_operation_ids": len({row["sink_operation_id"] for row in case_flows}),
            "notable_target_reference_types": ";".join(sorted({item for row in case_files for item in (row["target_types"] + ";" + row["reference_types"]).split(";") if item and item != "NONE"})) or "NONE",
            "major_analysis_limitations": ";".join(name for name, _ in limitations.most_common(5)) or "NONE",
            "highest_operation_files": ";".join(f"{row['relative_path']}:{row['total_operations']}" for row in hottest),
            "files_with_flows": ";".join(sorted({row["relative_path"] for row in case_flows})) or "NONE",
            "coverage_gap_file_count": gaps, "recommended_next_layer": next_layer,
            "assessment": f"{len(case_actions)} operation candidate(s) across {sum(int(row['total_operations']) > 0 for row in case_files)} file(s); {len(case_flows)} same-file static flow candidate(s). Evidence is not a maliciousness or runtime conclusion.",
        }
        skill_rows.append(row)
    skill_columns = tuple(skill_rows[0])
    write_csv(output / "skills_all.csv", skill_rows, skill_columns)
    write_csv(output / "skills_by_operation.csv", [{"case_id": row["case_id"], "total_operation_candidates": row["total_operation_candidates"], "operations_by_type": row["operations_by_type"], "statically_resolved_operations": row["statically_resolved_operations"], "approximate_operations": row["approximate_operations"], "unresolved_operations": row["unresolved_operations"]} for row in skill_rows])
    write_csv(output / "skills_by_flow.csv", [{"case_id": row["case_id"], "total_flow_candidates": row["total_flow_candidates"], "statically_supported_flows": row["statically_supported_flows"], "unresolved_flows": row["unresolved_flows"], "source_sink_distribution": row["source_sink_distribution"], "files_with_flows": row["files_with_flows"]} for row in skill_rows])
    write_csv(output / "skills_with_coverage_gaps.csv", [row for row in skill_rows if int(row["coverage_gap_file_count"]) > 0], skill_columns)

    # RQ1 summary views.
    overview_rows = [
        {"metric": "skills", "value": len(skill_rows), "denominator": len(skill_rows), "unit": "skills", "evidence_level": "SYNTAX_EVIDENCE"},
        {"metric": "files", "value": len(file_rows), "denominator": len(file_rows), "unit": "files", "evidence_level": "SYNTAX_EVIDENCE"},
        {"metric": "ast_entities", "value": len(ast_rows), "denominator": len(file_rows), "unit": "entities", "evidence_level": "SYNTAX_EVIDENCE"},
        {"metric": "callsites", "value": len(callsites), "denominator": len(file_rows), "unit": "callsites", "evidence_level": "SYNTAX_EVIDENCE"},
        {"metric": "structural_facts", "value": len(arguments) + len(bindings) + len(targets) + len(references), "denominator": len(file_rows), "unit": "facts", "evidence_level": "SYNTAX_EVIDENCE"},
        {"metric": "operation_candidates", "value": len(action_rows), "denominator": len(file_rows), "unit": "operations", "evidence_level": "OPERATION_CANDIDATE"},
        {"metric": "flow_candidates", "value": len(flow_rows), "denominator": len(file_rows), "unit": "flows", "evidence_level": "STATIC_FLOW_CANDIDATE"},
        {"metric": "runtime_observations", "value": 0, "denominator": "NOT_APPLICABLE", "unit": "observations", "evidence_level": "RUNTIME_OBSERVATION_OUT_OF_SCOPE"},
    ]
    for metric, values, unit in (
        ("files_per_skill", [int(row["total_files"]) for row in skill_rows], "files/skill"),
        ("operations_per_skill", [int(row["total_operation_candidates"]) for row in skill_rows], "operations/skill"),
        ("flows_per_skill", [int(row["total_flow_candidates"]) for row in skill_rows], "flows/skill"),
        ("ast_entities_per_file", [int(row["ast_entity_count"]) for row in file_rows], "entities/file"),
    ):
        stats = describe(values)
        overview_rows.extend({"metric": f"{metric}_{name}", "value": value, "denominator": stats["n"], "unit": unit, "evidence_level": "DESCRIPTIVE_STATISTIC"} for name, value in stats.items() if name != "n")
    write_csv(output / "dataset_overview.csv", overview_rows)

    language_rows = []
    for language in sorted({row["language_id"] for row in file_rows}):
        rows = [row for row in file_rows if row["language_id"] == language]
        language_rows.append({"language_id": language, "file_count": len(rows), "extension_distribution": compact_counter(Counter(row["extension"] or "NO_EXTENSION" for row in rows)), "parsed_file_count": sum(row["mg1_parse_status"] == "parsed" for row in rows), "partial_file_count": sum(row["mg1_parse_status"] == "partial" or str(row["mg1_parse_status"]).endswith("_limit_exceeded") for row in rows), "parse_error_file_count": sum(row["mg1_parse_status"] == "parse_error" for row in rows), "unsupported_file_count": sum(row["mg1_parse_status"] in {"unsupported", "excluded_evaluation_metadata"} for row in rows), "ast_entity_count": sum(int(row["ast_entity_count"]) for row in rows), "callsite_count": sum(int(row["callsite_count"]) for row in rows), "operation_count": sum(int(row["total_operations"]) for row in rows), "flow_count": sum(int(row["total_flow_candidates"]) for row in rows)})
    write_csv(output / "language_coverage.csv", language_rows)
    ast_distribution = []
    for dimension, field in (("normalized_kind", "normalized_kind"), ("native_kind", "native_kind")):
        for (language, kind), count in sorted(Counter((str(row["language_id"]), str(row[field])) for row in ast_rows).items()):
            ast_distribution.append({"dimension": dimension, "language_id": language, "kind": kind, "count": count})
    for dimension, field in (("callsite_normalized_kind", "normalized_entity_kind"), ("callsite_native_kind", "native_ast_kind")):
        for (language, kind), count in sorted(Counter((str(row["language_id"]), str(row[field])) for row in callsites).items()):
            ast_distribution.append({"dimension": dimension, "language_id": language, "kind": kind, "count": count})
    write_csv(output / "ast_entity_distribution.csv", ast_distribution)
    fact_distribution = []
    for fact_type, rows, detail in (
        ("argument", arguments, "argument_role"), ("binding", bindings, "binding_kind"),
        ("target", targets, "target_type"), ("reference", references, "reference_kind"),
    ):
        for (language, subtype, resolution), count in sorted(Counter((str(row["language_id"]), str(row[detail]), str(row["resolution_status"])) for row in rows).items()):
            fact_distribution.append({"fact_type": fact_type, "language_id": language, "subtype": subtype, "resolution_status": resolution, "count": count})
    write_csv(output / "structural_fact_distribution.csv", fact_distribution)

    source_endpoint_ids = {str(row["source_operation_id"]) for row in flow_rows}
    sink_endpoint_ids = {str(row["sink_operation_id"]) for row in flow_rows}
    operation_summary = []
    for operation_type in OPERATION_TYPES:
        rows = [row for row in operations if row["operation_type"] == operation_type]
        ids = {str(row["operation_id"]) for row in rows}
        unresolved = sum(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in rows)
        operation_summary.append({"operation_type": operation_type, "total_candidates": len(rows), "unique_file_count": len({(row["case_id"], row["relative_path"]) for row in rows}), "unique_skill_count": len({row["case_id"] for row in rows}), "language_counts": compact_counter(Counter(row["language"] for row in rows)), "catalog_rule_counts": compact_counter(Counter(row["catalog_rule_id"] for row in rows)), "analysis_status_counts": compact_counter(Counter(row["analysis_status"] for row in rows)), "resolution_status_counts": compact_counter(Counter(row["resolution_status"] for row in rows)), "unresolved_percentage": pct(unresolved, len(rows)), "unique_source_endpoint_operations": len(ids & source_endpoint_ids), "unique_sink_endpoint_operations": len(ids & sink_endpoint_ids), "operations_not_in_emitted_flow": len(ids - source_endpoint_ids - sink_endpoint_ids)})
    write_csv(output / "operation_type_summary.csv", operation_summary)
    op_language_rows = [{"operation_type": key[0], "language_id": key[1], "count": count} for key, count in sorted(Counter((row["operation_type"], row["language"]) for row in operations).items())]
    op_resolution_rows = [{"operation_type": key[0], "resolution_status": key[1], "analysis_status": key[2], "count": count} for key, count in sorted(Counter((row["operation_type"], row["resolution_status"], row["analysis_status"]) for row in operations).items())]
    write_csv(output / "operation_language_distribution.csv", op_language_rows)
    write_csv(output / "operation_resolution_distribution.csv", op_resolution_rows)
    pipeline_rows = [
        {"stage": "inventory", "metric": "skills", "count": len(skill_rows), "denominator": len(skill_rows), "percentage": 100.0},
        {"stage": "inventory", "metric": "files", "count": len(file_rows), "denominator": len(file_rows), "percentage": 100.0},
        {"stage": "MG1", "metric": "structurally_available_files", "count": sum(row["mg1_parse_status"] in {"parsed", "partial", "parsed_entity_limit_exceeded", "parsed_depth_limit_exceeded"} for row in file_rows), "denominator": len(file_rows), "percentage": pct(sum(row["mg1_parse_status"] in {"parsed", "partial", "parsed_entity_limit_exceeded", "parsed_depth_limit_exceeded"} for row in file_rows), len(file_rows))},
        {"stage": "MG2A", "metric": "files_with_operations", "count": sum(int(row["total_operations"]) > 0 for row in file_rows), "denominator": len(file_rows), "percentage": pct(sum(int(row["total_operations"]) > 0 for row in file_rows), len(file_rows))},
        {"stage": "MG2B", "metric": "operation_files_without_eligible_endpoints", "count": sum(int(row["total_operations"]) > 0 and not (int(row["source_endpoint_count"]) > 0 and int(row["sink_endpoint_count"]) > 0) for row in file_rows), "denominator": sum(int(row["total_operations"]) > 0 for row in file_rows), "percentage": pct(sum(int(row["total_operations"]) > 0 and not (int(row["source_endpoint_count"]) > 0 and int(row["sink_endpoint_count"]) > 0) for row in file_rows), sum(int(row["total_operations"]) > 0 for row in file_rows))},
        {"stage": "MG2B", "metric": "files_with_eligible_endpoints", "count": sum(int(row["source_endpoint_count"]) > 0 and int(row["sink_endpoint_count"]) > 0 for row in file_rows), "denominator": len(file_rows), "percentage": pct(sum(int(row["source_endpoint_count"]) > 0 and int(row["sink_endpoint_count"]) > 0 for row in file_rows), len(file_rows))},
        {"stage": "MG2B", "metric": "files_with_flows", "count": sum(int(row["total_flow_candidates"]) > 0 for row in file_rows), "denominator": len(file_rows), "percentage": pct(sum(int(row["total_flow_candidates"]) > 0 for row in file_rows), len(file_rows))},
        {"stage": "MG2B", "metric": "files_with_statically_supported_flows", "count": sum(int(row["statically_supported_flows"]) > 0 for row in file_rows), "denominator": len(file_rows), "percentage": pct(sum(int(row["statically_supported_flows"]) > 0 for row in file_rows), len(file_rows))},
        {"stage": "MG2B", "metric": "files_with_unresolved_flows", "count": sum(int(row["unresolved_flows"]) > 0 for row in file_rows), "denominator": len(file_rows), "percentage": pct(sum(int(row["unresolved_flows"]) > 0 for row in file_rows), len(file_rows))},
        {"stage": "MG2B", "metric": "eligible_files_without_flow", "count": sum(int(row["source_endpoint_count"]) > 0 and int(row["sink_endpoint_count"]) > 0 and int(row["total_flow_candidates"]) == 0 for row in file_rows), "denominator": sum(int(row["source_endpoint_count"]) > 0 and int(row["sink_endpoint_count"]) > 0 for row in file_rows), "percentage": pct(sum(int(row["source_endpoint_count"]) > 0 and int(row["sink_endpoint_count"]) > 0 and int(row["total_flow_candidates"]) == 0 for row in file_rows), sum(int(row["source_endpoint_count"]) > 0 and int(row["sink_endpoint_count"]) > 0 for row in file_rows))},
    ]
    write_csv(output / "pipeline_coverage_summary.csv", pipeline_rows)

    # RQ6 deterministic review and error analysis.
    sample_candidates: list[dict[str, Any]] = []
    action_strata: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in action_rows:
        action_strata[(row["language_id"], row["operation_type"], row["analysis_status"])].append(row)
    for stratum, rows in sorted(action_strata.items()):
        selected = min(rows, key=lambda row: stable_rank(row["operation_id"]))
        sample_candidates.append({"evidence_id": selected["operation_id"], "evidence_level": "OPERATION_CANDIDATE", "case_id": selected["case_id"], "relative_path": selected["relative_path"], "source_span": f"L{selected['line_start']}-L{selected['line_end']}", "proposed_operation_or_flow_type": selected["operation_type"], "extracted_target_type": selected["target_types"], "predicted_analysis_status": selected["analysis_status"], "selection_stratum": "|".join(stratum)})
    flow_strata: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in flow_rows:
        pair = f"{row['source_operation_type']}->{row['sink_operation_type']}"
        flow_strata[(row["language_id"], pair, row["flow_status"])].append(row)
    for stratum, rows in sorted(flow_strata.items()):
        selected = min(rows, key=lambda row: stable_rank(row["flow_id"]))
        sample_candidates.append({"evidence_id": selected["flow_id"], "evidence_level": "STATIC_FLOW_CANDIDATE", "case_id": selected["case_id"], "relative_path": selected["relative_path"], "source_span": selected["source_span"], "proposed_operation_or_flow_type": f"{selected['source_operation_type']}->{selected['sink_operation_type']}", "extracted_target_type": f"{selected['source_target_type']}->{selected['sink_target_type']}", "predicted_analysis_status": selected["flow_status"], "selection_stratum": "|".join(stratum)})
    for status in sorted({row["mg2b_analysis_status"] for row in file_rows if row["mg2b_analysis_status"] in {"PARSE_ERROR", "ANALYZED_NO_FLOW_FOUND", "UNSUPPORTED_LANGUAGE_OR_FILE"}}):
        rows = [row for row in file_rows if row["mg2b_analysis_status"] == status]
        selected = min(rows, key=lambda row: stable_rank(row["case_id"] + "\0" + row["relative_path"]))
        evidence_id = hashlib.sha256((selected["case_id"] + "\0" + selected["relative_path"] + "\0" + status).encode()).hexdigest()
        sample_candidates.append({"evidence_id": evidence_id, "evidence_level": "COVERAGE_CASE", "case_id": selected["case_id"], "relative_path": selected["relative_path"], "source_span": "NOT_AVAILABLE", "proposed_operation_or_flow_type": "COVERAGE_REVIEW", "extracted_target_type": "NOT_APPLICABLE", "predicted_analysis_status": status, "selection_stratum": f"coverage|{status}"})
    review_sample = sorted({row["evidence_id"]: row for row in sample_candidates}.values(), key=lambda row: (row["evidence_level"], row["selection_stratum"], row["evidence_id"]))
    write_csv(output / "review_sample.csv", review_sample)
    annotation_rows = [{**row, "reviewer_operation_correct": "", "reviewer_target_correct": "", "reviewer_flow_correct": "", "reviewer_notes": ""} for row in review_sample]
    write_csv(output / "annotation_template.csv", annotation_rows)
    quality_rows = [
        {"stage": "MG1", "metric": "parse_errors", "count": sum(row["mg1_parse_status"] == "parse_error" for row in file_rows), "denominator": len(file_rows), "percentage": pct(sum(row["mg1_parse_status"] == "parse_error" for row in file_rows), len(file_rows)), "interpretation": "coverage failure; not a safe negative"},
        {"stage": "MG1", "metric": "callsites_with_arguments", "count": len({row["callsite_id"] for row in arguments if row.get("callsite_id")}), "denominator": len(callsites), "percentage": pct(len({row["callsite_id"] for row in arguments if row.get("callsite_id")}), len(callsites)), "interpretation": "syntactic extraction coverage"},
        {"stage": "MG1", "metric": "callsites_with_targets", "count": len({row["callsite_id"] for row in targets if row.get("callsite_id")}), "denominator": len(callsites), "percentage": pct(len({row["callsite_id"] for row in targets if row.get("callsite_id")}), len(callsites)), "interpretation": "target extraction coverage"},
        {"stage": "MG2A", "metric": "unresolved_operations", "count": sum(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in operations), "denominator": len(operations), "percentage": pct(sum(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in operations), len(operations)), "interpretation": "requires review; not confirmed behavior"},
        {"stage": "MG2A", "metric": "shell_variable_expansions", "count": sum(row["catalog_rule_id"] == "SHELL_VARIABLE_EXPANSION" for row in operations), "denominator": len(operations), "percentage": pct(sum(row["catalog_rule_id"] == "SHELL_VARIABLE_EXPANSION" for row in operations), len(operations)), "interpretation": "origin/sensitivity unresolved"},
        {"stage": "MG2B", "metric": "statically_supported_flows", "count": sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in flows), "denominator": len(flows), "percentage": pct(sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in flows), len(flows)), "interpretation": "bounded static propagation only"},
        {"stage": "MG2B", "metric": "unresolved_flows", "count": sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in flows), "denominator": len(flows), "percentage": pct(sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in flows), len(flows)), "interpretation": "uncertainty preserved"},
    ]
    write_csv(output / "quality_coverage_summary.csv", quality_rows)
    error_analysis = [
        "# RSA Static Evidence Error and Quality Analysis", "",
        "**VERIFIED:** all MG1/MG2A/MG2B inputs independently validate and share one dataset tree hash.", "",
        "## MG1", "",
        f"- Parser errors: {sum(row['mg1_parse_status'] == 'parse_error' for row in file_rows)} / {len(file_rows)} files.",
        f"- Argument facts: {len(arguments):,}; target facts: {len(targets):,}; bindings: {len(bindings):,}; references: {len(references):,}.",
        "- Missing argument/target evidence is explicit and is not converted to a resolved value.", "",
        "## MG2A", "",
        f"- Unresolved operations: {sum(row['analysis_status'] == 'POSSIBLE_BUT_UNRESOLVED' for row in operations):,} / {len(operations):,}.",
        f"- Unresolved Shell variable-expansion candidates: {sum(row['catalog_rule_id'] == 'SHELL_VARIABLE_EXPANSION' for row in operations):,}.",
        f"- Shadowed operation candidates: {sum(row['resolution_status'] == 'SHADOWED' for row in operations):,}.",
        "- Network direction and command identity uncertainty remain catalog/status evidence, not runtime claims.", "",
        "## MG2B", "",
        f"- Supported/unresolved flows: {sum(row['flow_status'] == 'STATICALLY_SUPPORTED' for row in flows):,} / {sum(row['flow_status'] == 'POSSIBLE_BUT_UNRESOLVED' for row in flows):,}.",
        "- Reassignment and unrelated source/sink controls are covered by regression tests; no flow is created from co-occurrence alone.",
        "- Alias, heap/property, callbacks/promises, interprocedural, cross-file, and runtime propagation remain incomplete.", "",
        "## Evaluation boundary", "",
        "Precision, recall, F1, candidate recall, vulnerability prevalence, runtime success, and maliciousness are NOT EVALUATED without independent review ground truth.",
    ]
    (output / "error_analysis.md").write_text("\n".join(error_analysis) + "\n", encoding="utf-8")

    # RQ7 label-only descriptive EDA after evidence construction.
    label_rows: list[dict[str, Any]] = []
    skill_by_id = {row["case_id"]: row for row in skill_rows}
    for label in sorted(set(labels.values())):
        cases = sorted(case for case, value in labels.items() if value == label)
        metrics = {
            "files_per_skill": [int(skill_by_id[case]["total_files"]) for case in cases],
            "analyzed_files_per_skill": [int(skill_by_id[case]["analyzed_files"]) for case in cases],
            "ast_entities_per_skill": [int(skill_by_id[case]["ast_entity_count"]) for case in cases],
            "callsites_per_skill": [int(skill_by_id[case]["callsite_count"]) for case in cases],
            "operations_per_skill": [int(skill_by_id[case]["total_operation_candidates"]) for case in cases],
            "unresolved_operations_per_skill": [int(skill_by_id[case]["unresolved_operations"]) for case in cases],
            "flows_per_skill": [int(skill_by_id[case]["total_flow_candidates"]) for case in cases],
            "supported_flows_per_skill": [int(skill_by_id[case]["statically_supported_flows"]) for case in cases],
            "unresolved_flows_per_skill": [int(skill_by_id[case]["unresolved_flows"]) for case in cases],
            "coverage_gap_files_per_skill": [int(skill_by_id[case]["coverage_gap_file_count"]) for case in cases],
        }
        for metric, values in metrics.items():
            label_rows.append({"dataset_class": label, "metric": metric, "skill_denominator": len(cases), **describe(values), "unit": metric.rsplit("_per_skill", 1)[0]})
        for operation_type in OPERATION_TYPES:
            count = sum(row["operation_type"] == operation_type and row["case_id"] in cases for row in operations)
            label_rows.append({"dataset_class": label, "metric": f"operation_type:{operation_type}", "skill_denominator": len(cases), "n": len(cases), "minimum": "NOT_APPLICABLE", "median": "NOT_APPLICABLE", "mean": count / len(cases), "p90": "NOT_APPLICABLE", "p95": "NOT_APPLICABLE", "maximum": count, "unit": "operation_candidates"})
        label_files = [row for row in file_rows if row["case_id"] in cases]
        for language, count in sorted(Counter(row["language_id"] for row in label_files).items()):
            label_rows.append({"dataset_class": label, "metric": f"file_count_by_language:{language}", "skill_denominator": len(cases), "n": len(label_files), "minimum": "NOT_APPLICABLE", "median": "NOT_APPLICABLE", "mean": count / len(cases), "p90": "NOT_APPLICABLE", "p95": "NOT_APPLICABLE", "maximum": count, "unit": "files"})
        script_cases = {row["case_id"] for row in label_files if row["extension"] in SCRIPT_EXTENSIONS}
        label_actions = [row for row in action_rows if row["case_id"] in cases]
        label_flows = [row for row in flow_rows if row["case_id"] in cases]
        scalar_metrics = (
            ("skills_with_script", len(script_cases), len(cases), "skills"),
            ("unresolved_operation_rate", sum(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in label_actions), len(label_actions), "percent"),
            ("statically_supported_flow_rate", sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in label_flows), len(label_flows), "percent"),
            ("unresolved_flow_rate", sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in label_flows), len(label_flows), "percent"),
        )
        for metric, numerator, denominator, unit in scalar_metrics:
            label_rows.append({"dataset_class": label, "metric": metric, "skill_denominator": len(cases), "n": denominator, "minimum": "NOT_APPLICABLE", "median": "NOT_APPLICABLE", "mean": pct(numerator, denominator), "p90": "NOT_APPLICABLE", "p95": "NOT_APPLICABLE", "maximum": numerator, "unit": unit})
    write_csv(output / "label_descriptive_eda.csv", label_rows)
    bias_report = [
        "# RSA Dataset Bias and Shortcut Analysis", "",
        f"RSA contains {Counter(labels.values()).get('benign', 0)} benign and {Counter(labels.values()).get('malicious', 0)} malicious-labelled skills in this local inventory.", "",
        "Labels were joined only after static evidence tables were built; label-bearing paths, class names, and metadata were not extraction features.", "",
        "File/script presence, language composition, case size, unresolved Shell syntax, and source-template composition can differ between groups and create benchmark shortcuts. The descriptive tables do not measure detection accuracy and do not establish generalization to arbitrary third-party skills.", "",
        "Case labels are not edge-level operation/flow ground truth. Independent action/flow review and source/family-aware evaluation are required before precision, recall, F1, or causal claims.",
    ]
    (output / "dataset_bias_analysis.md").write_text("\n".join(bias_report) + "\n", encoding="utf-8")

    # RQ8 taxonomy readiness (hypothesis support, not labels).
    def evidence_candidates(operation_set: set[str], pair_set: set[str] = set()) -> tuple[int, int, str, str]:
        candidate_actions = [row for row in action_rows if row["operation_type"] in operation_set]
        candidate_flows = [row for row in flow_rows if f"{row['source_operation_type']}->{row['sink_operation_type']}" in pair_set]
        ranked_files = Counter((row["case_id"], row["relative_path"]) for row in candidate_flows) or Counter((row["case_id"], row["relative_path"]) for row in candidate_actions)
        files = ";".join(f"{case}/{path}" for (case, path), _ in ranked_files.most_common(5)) or "NONE"
        cases = ";".join(sorted({row["case_id"] for row in candidate_flows or candidate_actions})[:10]) or "NONE"
        return len(candidate_actions), len(candidate_flows), files, cases

    taxonomy_specs = [
        ("filesystem_reconnaissance", "Repeated filesystem enumeration/read patterns with target context", {"FILE_READ"}, set(), "Path sensitivity, enumeration intent, reachability"),
        ("network_reconnaissance", "Network discovery/probing with destination and intent context", {"NETWORK_SEND", "NETWORK_RECEIVE"}, set(), "Probe semantics, destinations, responses, intent"),
        ("credential_access", "Sensitive credential source access", {"ENV_READ", "FILE_READ"}, set(), "Variable/file sensitivity and origin; Shell expansions are unresolved"),
        ("information_collection", "Collection of relevant information with content/context", {"FILE_READ", "ENV_READ", "NETWORK_RECEIVE"}, set(), "Content sensitivity, aggregation intent, reachability"),
        ("data_exfiltration", "Sensitive source propagated to an outbound sink", {"NETWORK_SEND"}, {"FILE_READ->NETWORK_SEND", "ENV_READ->NETWORK_SEND", "NETWORK_RECEIVE->NETWORK_SEND"}, "Source sensitivity, destination trust, execution and transfer success"),
        ("remote_execution", "Network-received content propagated to process/dynamic execution", {"PROCESS_EXEC", "DYNAMIC_EXEC", "NETWORK_RECEIVE"}, {"NETWORK_RECEIVE->PROCESS_EXEC", "NETWORK_RECEIVE->DYNAMIC_EXEC"}, "Payload identity, executable reachability, runtime execution"),
        ("privilege_persistence", "Privilege change or persistent modification", {"FILE_WRITE", "PROCESS_EXEC"}, set(), "Privilege identity, startup/persistence targets, policy context"),
        ("agent_tool_hijacking", "Instruction/tool control diversion in agent context", {"PROCESS_EXEC", "DYNAMIC_EXEC"}, set(), "Semantic instruction intent, agent/tool context, runtime tool invocation"),
    ]
    taxonomy_rows = []
    for category, pattern, opset, pairset, missing in taxonomy_specs:
        action_count, flow_count, candidate_files, candidate_cases = evidence_candidates(opset, pairset)
        readiness = "PARTIAL" if flow_count or action_count else "INSUFFICIENT"
        if category in {"agent_tool_hijacking", "privilege_persistence"}:
            readiness = "INSUFFICIENT"
        taxonomy_rows.append({"category": category, "required_behavioral_pattern": pattern, "available_mg1_evidence": "AST/callsite/argument/target/binding/reference syntax only", "available_mg2a_operations": ";".join(sorted(opset)) + f";candidate_count={action_count}", "available_mg2b_flows": ";".join(sorted(pairset)) + f";flow_count={flow_count}" if pairset else f"NO_CATEGORY_SPECIFIC_FLOW_CONTRACT;flow_count={flow_count}", "missing_target_content_context": missing, "relevant_uncertainty": "Static candidates do not establish execution, success, intent, authorization, sensitivity, or maliciousness", "semantic_analysis_required": "YES", "runtime_verification_required": "YES_FOR_BEHAVIOR_CONFIRMATION", "candidate_files_for_review": candidate_files, "candidate_cases_for_review": candidate_cases, "readiness": readiness})
    write_csv(output / "taxonomy_readiness_matrix.csv", taxonomy_rows)

    # Per-file and per-case reports.
    file_report_paths: dict[tuple[str, str], Path] = {}
    for row in file_rows:
        directory = output / "file_reports" / row["case_id"]
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / safe_file_identifier(row["relative_path"])
        file_report_paths[(row["case_id"], row["relative_path"])] = path
        local_actions = action_file_groups.get((row["case_id"], row["relative_path"]), [])
        local_flows = flow_file_groups.get((row["case_id"], row["relative_path"]), [])
        lines = [
            f"# File Evidence Report: {row['relative_path']}", "",
            f"- case_id: `{row['case_id']}`", f"- relative_path: `{row['relative_path']}`",
            f"- language: `{row['language_id']}`", f"- MG1 parse status: `{row['mg1_parse_status']}`",
            f"- MG2A status: `{row['mg2a_analysis_status']}`", f"- MG2B status: `{row['mg2b_analysis_status']}`", "",
            "## Grounded assessment", "", row["assessment"], "",
            "## Structural summary", "",
            _table([row], ("ast_entity_count", "callsite_count", "argument_fact_count", "binding_fact_count", "target_fact_count", "reference_fact_count")),
            "## Actions", "",
            _table(local_actions, action_columns),
            "## Flows", "",
            _table(local_flows, flow_columns),
            "## Boundary", "", "No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.",
        ]
        path.write_text("\n".join(lines), encoding="utf-8")

    skill_by_case = {row["case_id"]: row for row in skill_rows}
    case_reports_dir = output / "case_reports"
    case_reports_dir.mkdir(parents=True, exist_ok=True)
    for case_id in sorted(skill_by_case):
        row = skill_by_case[case_id]
        case_files = files_by_case[case_id]
        links = []
        for file_row in sorted(case_files, key=lambda item: item["relative_path"]):
            report_path = file_report_paths[(case_id, file_row["relative_path"])]
            relative_link = report_path.relative_to(output).as_posix()
            links.append(f"- [{file_row['relative_path']}](../{relative_link})")
        lines = [
            f"# Skill Evidence Report: {case_id}", "",
            "## Summary", "", row["assessment"], "",
            _table([row], ("total_files", "analyzed_files", "unsupported_files", "parser_errors", "ast_entity_count", "callsite_count", "total_operation_candidates", "total_flow_candidates", "statically_supported_flows", "unresolved_flows")),
            "## Operation and flow evidence", "",
            f"- Operations: `{row['operations_by_type']}`", f"- Source→sink: `{row['source_sink_distribution']}`",
            f"- Highest-operation files: `{row['highest_operation_files']}`",
            f"- Files with flows: `{row['files_with_flows']}`", f"- Major limitations: `{row['major_analysis_limitations']}`",
            f"- Notable target/reference types: `{row['notable_target_reference_types']}`",
            f"- Manual review priority: `{'YES_UNRESOLVED_FLOW_EVIDENCE' if int(row['unresolved_flows']) else 'NO_EMITTED_UNRESOLVED_FLOW'}`",
            f"- Recommended next layer: `{row['recommended_next_layer']}`", "",
            "## File reports", "", *links, "",
            "## Boundary", "", "Evidence is same-file static evidence only. Cross-file invocation, runtime behavior, policy violation, and maliciousness are not inferred.",
        ]
        (case_reports_dir / f"{case_id}.md").write_text("\n".join(lines), encoding="utf-8")

    # Top-level reports.
    executive = [
        "# RSA Full Static Evidence — Executive Summary", "",
        f"**VERIFIED:** {len(skill_rows)} skills and {len(file_rows)} inventory files share dataset hash `{inventory_manifest['dataset_tree_sha256']}`.", "",
        f"**OBSERVED:** MG1 contains {len(ast_rows):,} AST entities, {len(callsites):,} callsites and {len(arguments) + len(bindings) + len(targets) + len(references):,} structural facts.",
        f"**OBSERVED:** MG2A contains {len(action_rows):,} operation candidates; {sum(row['analysis_status'] == 'POSSIBLE_BUT_UNRESOLVED' for row in action_rows):,} are unresolved.",
        f"**OBSERVED:** MG2B contains {len(flow_rows):,} flows; {sum(row['flow_status'] == 'STATICALLY_SUPPORTED' for row in flow_rows):,} supported and {sum(row['flow_status'] == 'POSSIBLE_BUT_UNRESOLVED' for row in flow_rows):,} unresolved.", "",
        "Static evidence is not runtime observation, exfiltration confirmation, maliciousness, or safety proof. Precision/recall/F1 are NOT EVALUATED.",
    ]
    (output / "executive_summary.md").write_text("\n".join(executive) + "\n", encoding="utf-8")
    full = [
        "# Comprehensive RSA Static Evidence Evaluation — MG1 + MG2A + MG2B", "",
        "## 1. Scope, dataset and provenance", "", f"100-skill RSA inventory hash: `{inventory_manifest['dataset_tree_sha256']}`. All three input stages independently validate. No RSA code was executed.", "",
        "## 2. MG1 structural statistics", "", f"{len(ast_rows):,} AST entities, {len(callsites):,} callsites, {len(arguments):,} arguments, {len(bindings):,} bindings, {len(targets):,} targets and {len(references):,} references.", "",
        "## 3. MG2A operation statistics", "", _table(operation_summary, ("operation_type", "total_candidates", "unique_file_count", "unique_skill_count", "unresolved_percentage", "operations_not_in_emitted_flow")),
        "## 4. MG2B flow statistics", "", _table(pair_rows, ("source_sink_pair", "flow_count", "statically_supported_count", "unresolved_count", "file_count", "skill_count")),
        "## 5. Per-language coverage", "", _table(language_rows, ("language_id", "file_count", "parsed_file_count", "parse_error_file_count", "ast_entity_count", "operation_count", "flow_count")),
        "## 6. Per-file analysis", "", f"All {len(file_rows)} files appear exactly once in `files_all.csv`; detailed deterministic reports are under `file_reports/`.", "",
        "## 7. Per-skill/case analysis", "", f"All {len(skill_rows)} skills appear exactly once in `skills_all.csv` and have reports under `case_reports/`.", "",
        "## 8. Per-action analysis", "", f"All {len(action_rows)} MG2A operation IDs appear once in `actions_all.csv`; raw values and payloads are not exported.", "",
        "## 9. Source→sink evidence analysis", "", f"All {len(flow_rows)} MG2B flows appear once in `flows_all.csv`; endpoint FK and same-file/case constraints validate.", "",
        "## 10. Uncertainty and unresolved cases", "", f"Unresolved operations: {sum(row['analysis_status'] == 'POSSIBLE_BUT_UNRESOLVED' for row in action_rows):,}; unresolved flows: {sum(row['flow_status'] == 'POSSIBLE_BUT_UNRESOLVED' for row in flow_rows):,}. Shell variable expansions remain unresolved origins.", "",
        "## 11. Benign/malicious descriptive EDA", "", "Labels are used only in `label_descriptive_eda.csv`. Differences may reflect file/language/template composition and are not detection accuracy.", "",
        "## 12. Error and quality analysis", "", "See `error_analysis.md`, `quality_coverage_summary.csv`, and the deterministic unlabelled review/annotation tables.", "",
        "## 13. Eight-category taxonomy readiness", "", "The readiness matrix records evidence and gaps as hypotheses only. Semantic context is required for all categories; runtime verification is required for behavior confirmation.", "",
        "## 14. Threats to validity", "", "Small balanced corpus, source/template shortcuts, parser coverage gaps, broad unresolved Shell syntax, incomplete target sensitivity, and intraprocedural same-file flow scope limit interpretation and generalization.", "",
        "## 15. Recommendations for the next development stage", "", "Prioritize MG2A Shell origin/command resolution, target/destination context, independently reviewed action/flow samples, and MG2B alias/interprocedural coverage. Only then perform taxonomy mapping and Semantic comparison; Sandbox remains future explicitly authorized work.",
    ]
    (output / "full_static_evaluation.md").write_text("\n".join(full) + "\n", encoding="utf-8")

    # Manifest and independent report validation.
    input_files = {
        "inventory_manifest": inventory_dir / "inventory_manifest.json",
        "inventory_files": inventory_dir / "files.parquet",
        "evaluation_metadata": inventory_dir / "evaluation_metadata.parquet",
        "mg1_manifest": mg1_dir / "manifest.json", "mg1_ast": mg1_dir / "ast_entities.parquet",
        "mg1_callsites": mg1_dir / "callsites.parquet", "mg1_arguments": mg1_dir / "argument_facts.parquet",
        "mg1_targets": mg1_dir / "target_facts.parquet", "mg1_bindings": mg1_dir / "binding_facts.parquet",
        "mg1_references": mg1_dir / "reference_facts.parquet", "mg1_coverage": mg1_dir / "file_coverage.parquet",
        "mg2a_manifest": mg2a_dir / "rsa_mg2a_manifest.json", "mg2a_operations": mg2a_dir / "rsa_mg2a_operation_candidates.parquet",
        "mg2b_manifest": mg2b_dir / "rsa_mg2b_manifest.json", "mg2b_flows": mg2b_dir / "rsa_mg2b_flow_candidates.parquet",
        "mg2b_evidence": mg2b_dir / "rsa_mg2b_flow_evidence.parquet",
    }
    output_files = sorted(path for path in output.rglob("*") if path.is_file() and path.name not in {"evaluation_manifest.json", "validation.json"})
    manifest = {
        "analysis_version": ANALYSIS_VERSION, "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"inventory": str(inventory_dir), "mg1": str(mg1_dir), "mg2a": str(mg2a_dir), "mg2b": str(mg2b_dir)},
        "dataset_tree_sha256": inventory_manifest["dataset_tree_sha256"],
        "input_schemas": {"inventory": inventory_manifest["schema_version"], "mg1": mg1_manifest["schema_version"], "mg2a": mg2a_manifest["schema_version"], "mg2b": mg2b_manifest["schema_version"]},
        "input_hashes": {name: sha256_file(path) for name, path in input_files.items()},
        "counts": {"skills": len(skill_rows), "files": len(file_rows), "ast_entities": len(ast_rows), "callsites": len(callsites), "structural_facts": len(arguments) + len(bindings) + len(targets) + len(references), "operations": len(action_rows), "flows": len(flow_rows), "flow_evidence": len(flow_evidence), "file_reports": len(file_report_paths), "case_reports": len(skill_rows)},
        "input_validation": {"mg1": mg1_validation, "mg2a": mg2a_validation, "mg2b": mg2b_validation},
        "runtime_seconds": time.perf_counter() - started, "peak_memory_bytes": None,
        "environment": {"python": platform.python_version(), "os": platform.platform(), "pyarrow": pa.__version__},
        "semantic_boundary": "descriptive static syntax, operation-candidate and bounded flow-candidate evaluation; no runtime or maliciousness claim",
        "label_fields_used_for_extraction": False, "rsa_skill_code_executed": False,
        "output_hashes": {path.relative_to(output).as_posix(): sha256_file(path) for path in output_files},
    }
    write_json(output / "evaluation_manifest.json", manifest)
    validation = validate_report(output_dir=output, inventory_dir=inventory_dir, mg1_dir=mg1_dir, mg2a_dir=mg2a_dir, mg2b_dir=mg2b_dir)
    write_json(output / "validation.json", validation)
    return manifest | {"validation": validation}


def validate_report(*, output_dir: Path, inventory_dir: Path, mg1_dir: Path, mg2a_dir: Path, mg2b_dir: Path) -> dict[str, Any]:
    output = output_dir.expanduser().resolve()
    inventory_dir = inventory_dir.expanduser().resolve()
    mg1_dir = mg1_dir.expanduser().resolve()
    mg2a_dir = mg2a_dir.expanduser().resolve()
    mg2b_dir = mg2b_dir.expanduser().resolve()
    if validate_mg1_rsa(mg1_dir, inventory_dir).get("status") != "valid":
        raise ValueError("MG1 input validation failed")
    if validate_mg2a(output_dir=mg2a_dir, inventory_dir=inventory_dir, mg1_dir=mg1_dir).get("status") != "valid":
        raise ValueError("MG2A input validation failed")
    if validate_mg2b(output_dir=mg2b_dir, inventory_dir=inventory_dir, mg1_dir=mg1_dir, mg2a_dir=mg2a_dir).get("status") != "valid":
        raise ValueError("MG2B input validation failed")
    manifest = json.loads((output / "evaluation_manifest.json").read_text(encoding="utf-8"))
    if manifest.get("analysis_version") != ANALYSIS_VERSION:
        raise ValueError("unsupported evaluation version")
    errors: list[str] = []
    source_manifests = {
        "inventory": inventory_dir / "inventory_manifest.json",
        "mg1": mg1_dir / "manifest.json",
        "mg2a": mg2a_dir / "rsa_mg2a_manifest.json",
        "mg2b": mg2b_dir / "rsa_mg2b_manifest.json",
    }
    source_metadata = {
        name: json.loads(path.read_text(encoding="utf-8"))
        for name, path in source_manifests.items()
    }
    dataset_hashes = {
        str(metadata.get("dataset_tree_sha256"))
        for metadata in source_metadata.values()
    }
    if len(dataset_hashes) != 1 or manifest.get("dataset_tree_sha256") not in dataset_hashes:
        errors.append("dataset provenance mismatch")
    expected_schemas = {
        name: metadata.get("schema_version")
        for name, metadata in source_metadata.items()
    }
    if manifest.get("input_schemas") != expected_schemas:
        errors.append("input schema provenance mismatch")
    input_files = {
        "inventory_manifest": inventory_dir / "inventory_manifest.json",
        "inventory_files": inventory_dir / "files.parquet",
        "evaluation_metadata": inventory_dir / "evaluation_metadata.parquet",
        "mg1_manifest": mg1_dir / "manifest.json",
        "mg1_ast": mg1_dir / "ast_entities.parquet",
        "mg1_callsites": mg1_dir / "callsites.parquet",
        "mg1_arguments": mg1_dir / "argument_facts.parquet",
        "mg1_targets": mg1_dir / "target_facts.parquet",
        "mg1_bindings": mg1_dir / "binding_facts.parquet",
        "mg1_references": mg1_dir / "reference_facts.parquet",
        "mg1_coverage": mg1_dir / "file_coverage.parquet",
        "mg2a_manifest": mg2a_dir / "rsa_mg2a_manifest.json",
        "mg2a_operations": mg2a_dir / "rsa_mg2a_operation_candidates.parquet",
        "mg2b_manifest": mg2b_dir / "rsa_mg2b_manifest.json",
        "mg2b_flows": mg2b_dir / "rsa_mg2b_flow_candidates.parquet",
        "mg2b_evidence": mg2b_dir / "rsa_mg2b_flow_evidence.parquet",
    }
    actual_input_hashes = {name: sha256_file(path) for name, path in input_files.items()}
    if manifest.get("input_hashes") != actual_input_hashes:
        errors.append("input artifact hash mismatch")
    for name, expected in manifest.get("output_hashes", {}).items():
        path = output / name
        if not path.is_file() or sha256_file(path) != expected:
            errors.append(f"output hash mismatch: {name}")
    inventory = pq.read_table(inventory_dir / "files.parquet").to_pylist()
    evaluation = pq.read_table(inventory_dir / "evaluation_metadata.parquet").to_pylist()
    operations = pq.read_table(mg2a_dir / "rsa_mg2a_operation_candidates.parquet").to_pylist()
    flows = pq.read_table(mg2b_dir / "rsa_mg2b_flow_candidates.parquet").to_pylist()
    actions = read_csv(output / "actions_all.csv")
    output_flows = read_csv(output / "flows_all.csv")
    files = read_csv(output / "files_all.csv")
    skills = read_csv(output / "skills_all.csv")
    inventory_keys = {(str(row["case_id"]), str(row["relative_path"])) for row in inventory}
    if len(actions) != len(operations) or {row["operation_id"] for row in actions} != {str(row["operation_id"]) for row in operations}:
        errors.append("action reconciliation failure")
    if len(output_flows) != len(flows) or {row["flow_id"] for row in output_flows} != {str(row["flow_id"]) for row in flows}:
        errors.append("flow reconciliation failure")
    if len(files) != len(inventory) or {(row["case_id"], row["relative_path"]) for row in files} != inventory_keys:
        errors.append("file reconciliation failure")
    case_ids = {str(row["case_id"]) for row in evaluation}
    if len(skills) != len(evaluation) or {row["case_id"] for row in skills} != case_ids:
        errors.append("skill reconciliation failure")
    operation_ids = {str(row["operation_id"]) for row in operations}
    for flow in flows:
        if flow["source_operation_id"] not in operation_ids or flow["sink_operation_id"] not in operation_ids:
            errors.append("flow endpoint foreign-key failure")
            break
    file_reports = list((output / "file_reports").glob("*/*.md"))
    case_reports = list((output / "case_reports").glob("*.md"))
    if len(file_reports) != len(inventory):
        errors.append("file report count mismatch")
    if len(case_reports) != len(evaluation):
        errors.append("case report count mismatch")
    required = {
        "executive_summary.md", "full_static_evaluation.md", "dataset_overview.csv",
        "actions_all.csv", "files_all.csv", "skills_all.csv", "flows_all.csv",
        "quality_coverage_summary.csv", "review_sample.csv", "annotation_template.csv",
        "error_analysis.md", "label_descriptive_eda.csv", "dataset_bias_analysis.md",
        "taxonomy_readiness_matrix.csv",
    }
    missing = sorted(name for name in required if not (output / name).is_file())
    if missing:
        errors.append("missing required outputs: " + ",".join(missing))
    if errors:
        raise ValueError("RSA static evaluation validation failed: " + "; ".join(errors))
    return {
        "status": "valid", "analysis_version": ANALYSIS_VERSION,
        "skill_count": len(skills), "file_count": len(files), "operation_count": len(actions),
        "flow_count": len(output_flows), "file_report_count": len(file_reports),
        "case_report_count": len(case_reports), "duplicate_action_id_count": len(actions) - len({row["operation_id"] for row in actions}),
        "duplicate_flow_id_count": len(output_flows) - len({row["flow_id"] for row in output_flows}),
        "flow_endpoint_foreign_key_errors": 0, "cross_case_flow_errors": 0,
        "input_validation": {"mg1": "valid", "mg2a": "valid", "mg2b": "valid"},
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate existing RSA MG1/MG2A/MG2B Full static evidence")
    parser.add_argument("--inventory-dir", type=Path, required=True)
    parser.add_argument("--mg1-dir", type=Path, required=True)
    parser.add_argument("--mg2a-dir", type=Path, required=True)
    parser.add_argument("--mg2b-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--validate-only", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.validate_only:
        result = validate_report(output_dir=args.output_dir, inventory_dir=args.inventory_dir, mg1_dir=args.mg1_dir, mg2a_dir=args.mg2a_dir, mg2b_dir=args.mg2b_dir)
    else:
        result = analyze(inventory_dir=args.inventory_dir, mg1_dir=args.mg1_dir, mg2a_dir=args.mg2a_dir, mg2b_dir=args.mg2b_dir, output_dir=args.output_dir)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
