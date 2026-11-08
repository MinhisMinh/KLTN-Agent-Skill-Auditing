"""Build an immutable research summary over validated RSA MG1/MG2A/MG2B evidence.

The summary is a reporting layer only. It never imports or executes benchmark
skill code and never exports raw argument, target, command, or secret values.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import shutil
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
    from scripts.analyze_rsa_static_full import validate_report as validate_evaluation
    from scripts.build_rsa_mg2a_statistics import validate_statistics as validate_mg2a
    from scripts.build_rsa_mg2b_statistics import validate_statistics as validate_mg2b
except ModuleNotFoundError:  # Direct ``python scripts/...`` execution.
    from analyze_rsa_static_full import validate_report as validate_evaluation
    from build_rsa_mg2a_statistics import validate_statistics as validate_mg2a
    from build_rsa_mg2b_statistics import validate_statistics as validate_mg2b


SUMMARY_VERSION = "rsa_static_results_summary_v1"
REQUIRED_TOP_LEVEL = {
    "summary_manifest.json", "summary_validation.json", "executive_summary.md",
    "full_research_evaluation.md", "dataset_overview.csv",
    "ast_entity_distribution.csv", "structural_fact_distribution.csv",
    "operation_type_summary.csv", "operation_resolution_distribution.csv",
    "flow_status_distribution.csv", "source_sink_distribution.csv",
    "actions_all.csv", "actions_summary.md", "files_all.csv", "files_summary.md",
    "cases_all.csv", "cases_summary.md", "flows_all.csv", "flows_summary.md",
    "taxonomy_readiness_matrix.csv", "review_queue.csv", "annotation_template.csv",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_csv(path: Path, rows: list[dict[str, Any]], columns: Sequence[str] | None = None) -> None:
    selected = list(columns or (tuple(rows[0]) if rows else ()))
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=selected)
        writer.writeheader()
        writer.writerows(rows)


def new_output(path: Path, protected: Iterable[Path]) -> Path:
    output = path.expanduser().resolve()
    if output.exists():
        raise FileExistsError(f"refusing to overwrite output: {output}")
    for item in protected:
        source = item.expanduser().resolve()
        if output == source or source in output.parents:
            raise ValueError(f"output must not be inside protected input: {source}")
    output.mkdir(parents=True)
    return output


def compact(counter: Counter[str]) -> str:
    return ";".join(f"{key}:{counter[key]}" for key in sorted(counter)) or "NONE"


def percentage(numerator: int, denominator: int) -> float | str:
    return round(numerator * 100.0 / denominator, 6) if denominator else "NOT_APPLICABLE"


def table(rows: list[dict[str, Any]], columns: Sequence[str]) -> str:
    if not rows:
        return "_No rows._\n"
    result = ["| " + " | ".join(columns) + " |", "|" + "|".join("---" for _ in columns) + "|"]
    for row in rows:
        result.append("| " + " | ".join(str(row.get(column, "")).replace("|", "\\|").replace("\n", " ") for column in columns) + " |")
    return "\n".join(result) + "\n"


def stable_rank(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def fact_map(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        if row.get("callsite_id"):
            result[str(row["callsite_id"])].append(row)
    return result


def input_file_map(
    inventory_dir: Path, baseline_dir: Path, extended_dir: Path,
    mg2a_dir: Path, mg2b_dir: Path, evaluation_dir: Path,
) -> dict[str, Path]:
    return {
        "inventory_manifest": inventory_dir / "inventory_manifest.json", "inventory_files": inventory_dir / "files.parquet",
        "evaluation_metadata": inventory_dir / "evaluation_metadata.parquet", "baseline_manifest": baseline_dir / "manifest.json",
        "baseline_ast": baseline_dir / "ast_entities.parquet", "extended_manifest": extended_dir / "manifest.json",
        "extended_ast": extended_dir / "ast_entities.parquet", "extended_callsites": extended_dir / "callsites.parquet",
        "arguments": extended_dir / "argument_facts.parquet", "bindings": extended_dir / "binding_facts.parquet",
        "targets": extended_dir / "target_facts.parquet", "references": extended_dir / "reference_facts.parquet",
        "mg2a_manifest": mg2a_dir / "rsa_mg2a_manifest.json", "operations": mg2a_dir / "rsa_mg2a_operation_candidates.parquet",
        "mg2b_manifest": mg2b_dir / "rsa_mg2b_manifest.json", "flows": mg2b_dir / "rsa_mg2b_flow_candidates.parquet",
        "flow_evidence": mg2b_dir / "rsa_mg2b_flow_evidence.parquet", "evaluation_manifest": evaluation_dir / "evaluation_manifest.json",
    }


def summarize(
    *, inventory_dir: Path, baseline_dir: Path, extended_dir: Path,
    mg2a_dir: Path, mg2b_dir: Path, evaluation_dir: Path, output_dir: Path,
) -> dict[str, Any]:
    started = time.perf_counter()
    directories = [inventory_dir, baseline_dir, extended_dir, mg2a_dir, mg2b_dir, evaluation_dir]
    directories = [path.expanduser().resolve() for path in directories]
    inventory_dir, baseline_dir, extended_dir, mg2a_dir, mg2b_dir, evaluation_dir = directories
    for directory in directories:
        if not directory.is_dir():
            raise FileNotFoundError(directory)
    output = new_output(output_dir, directories)

    baseline_validation = validate_mg1_rsa(baseline_dir, inventory_dir)
    extended_validation = validate_mg1_rsa(extended_dir, inventory_dir)
    mg2a_validation = validate_mg2a(output_dir=mg2a_dir, inventory_dir=inventory_dir, mg1_dir=extended_dir)
    mg2b_validation = validate_mg2b(output_dir=mg2b_dir, inventory_dir=inventory_dir, mg1_dir=extended_dir, mg2a_dir=mg2a_dir)
    evaluation_validation = validate_evaluation(output_dir=evaluation_dir, inventory_dir=inventory_dir, mg1_dir=extended_dir, mg2a_dir=mg2a_dir, mg2b_dir=mg2b_dir)
    validations = [baseline_validation, extended_validation, mg2a_validation, mg2b_validation, evaluation_validation]
    if any(item.get("status") != "valid" for item in validations):
        raise ValueError("all RSA inputs must independently validate")

    inventory_manifest = read_json(inventory_dir / "inventory_manifest.json")
    baseline_manifest = read_json(baseline_dir / "manifest.json")
    extended_manifest = read_json(extended_dir / "manifest.json")
    mg2a_manifest = read_json(mg2a_dir / "rsa_mg2a_manifest.json")
    mg2b_manifest = read_json(mg2b_dir / "rsa_mg2b_manifest.json")
    evaluation_manifest = read_json(evaluation_dir / "evaluation_manifest.json")
    manifests = [inventory_manifest, baseline_manifest, extended_manifest, mg2a_manifest, mg2b_manifest, evaluation_manifest]
    dataset_hashes = {str(item.get("dataset_tree_sha256")) for item in manifests}
    if len(dataset_hashes) != 1:
        raise ValueError("input dataset provenance mismatch")
    dataset_hash = dataset_hashes.pop()

    inventory = pq.read_table(inventory_dir / "files.parquet").to_pylist()
    metadata = pq.read_table(inventory_dir / "evaluation_metadata.parquet").to_pylist()
    baseline_ast = pq.read_table(baseline_dir / "ast_entities.parquet").to_pylist()
    extended_ast = pq.read_table(extended_dir / "ast_entities.parquet").to_pylist()
    callsites = pq.read_table(extended_dir / "callsites.parquet").to_pylist()
    arguments = pq.read_table(extended_dir / "argument_facts.parquet").to_pylist()
    bindings = pq.read_table(extended_dir / "binding_facts.parquet").to_pylist()
    targets = pq.read_table(extended_dir / "target_facts.parquet").to_pylist()
    references = pq.read_table(extended_dir / "reference_facts.parquet").to_pylist()
    operations = pq.read_table(mg2a_dir / "rsa_mg2a_operation_candidates.parquet").to_pylist()
    flows = pq.read_table(mg2b_dir / "rsa_mg2b_flow_candidates.parquet").to_pylist()
    flow_evidence = pq.read_table(mg2b_dir / "rsa_mg2b_flow_evidence.parquet").to_pylist()
    evaluation_actions = read_csv(evaluation_dir / "actions_all.csv")
    evaluation_files = read_csv(evaluation_dir / "files_all.csv")
    evaluation_cases = read_csv(evaluation_dir / "skills_all.csv")
    evaluation_flows = read_csv(evaluation_dir / "flows_all.csv")
    labels = {str(row["case_id"]): str(row["dataset_class"]) for row in metadata}

    inventory_keys = {(str(row["case_id"]), str(row["relative_path"])) for row in inventory}
    case_ids = {str(row["case_id"]) for row in metadata}
    if len(case_ids) != len(metadata) or {row["case_id"] for row in evaluation_cases} != case_ids:
        raise ValueError("case reconciliation failure")
    if {(row["case_id"], row["relative_path"]) for row in evaluation_files} != inventory_keys:
        raise ValueError("file reconciliation failure")
    if {row["operation_id"] for row in evaluation_actions} != {str(row["operation_id"]) for row in operations}:
        raise ValueError("operation reconciliation failure")
    if {row["flow_id"] for row in evaluation_flows} != {str(row["flow_id"]) for row in flows}:
        raise ValueError("flow reconciliation failure")

    baseline_ids = {str(row["ast_entity_id"]) for row in baseline_ast}
    extended_ids = {str(row["ast_entity_id"]) for row in extended_ast}
    if not baseline_ids <= extended_ids:
        raise ValueError("Extended MG1 does not retain all Baseline AST IDs")
    added_ast = [row for row in extended_ast if str(row["ast_entity_id"]) not in baseline_ids]

    # Action rows contain IDs and evidence references only; raw fact values remain excluded.
    maps = {
        "argument": fact_map(arguments), "target": fact_map(targets),
        "binding": fact_map(bindings), "reference": fact_map(references),
    }
    id_fields = {
        "argument": "argument_fact_id", "target": "target_fact_id",
        "binding": "binding_fact_id", "reference": "reference_fact_id",
    }
    action_rows: list[dict[str, Any]] = []
    for row in sorted(evaluation_actions, key=lambda item: item["operation_id"]):
        callsite_id = row["callsite_id"]
        augmented: dict[str, Any] = dict(row)
        for family in ("argument", "target", "binding", "reference"):
            facts = maps[family].get(callsite_id, [])
            augmented[f"associated_{family}_fact_count"] = len(facts)
            augmented[f"associated_{family}_fact_ids"] = ";".join(sorted(str(item[id_fields[family]]) for item in facts)) or "NONE"
            augmented[f"associated_{family}_evidence_refs"] = ";".join(sorted({str(item["evidence_ref"]) for item in facts})) or "NONE"
        augmented["evidence_level"] = "OPERATION_CANDIDATE"
        action_rows.append(augmented)
    write_csv(output / "actions_all.csv", action_rows)

    actions_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    flows_by_file: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in action_rows:
        actions_by_file[(row["case_id"], row["relative_path"])].append(row)
    for row in evaluation_flows:
        flows_by_file[(row["case_id"], row["relative_path"])].append(row)

    file_rows: list[dict[str, Any]] = []
    for row in sorted(evaluation_files, key=lambda item: (item["case_id"], item["relative_path"])):
        key = (row["case_id"], row["relative_path"])
        local_actions = actions_by_file.get(key, [])
        local_flows = flows_by_file.get(key, [])
        evidence_refs = sorted({item["evidence_ref"] for item in local_actions} | {ref for flow in local_flows for ref in json.loads(flow["evidence_refs"])})
        augmented = dict(row)
        augmented["notable_evidence_refs"] = ";".join(evidence_refs[:10]) or "NONE"
        review_items = []
        if row["mg1_parse_status"] == "parse_error":
            review_items.append("PARSER_ERROR")
        if int(row["unresolved_operations"]):
            review_items.append("UNRESOLVED_OPERATIONS")
        if int(row["unresolved_flows"]):
            review_items.append("UNRESOLVED_FLOWS")
        if int(row["source_endpoint_count"]) and int(row["sink_endpoint_count"]) and not int(row["total_flow_candidates"]):
            review_items.append("SOURCE_SINK_WITHOUT_FLOW")
        augmented["recommended_manual_inspection"] = ";".join(review_items) or "NO_PRIORITY_FROM_CURRENT_STATIC_EVIDENCE"
        file_rows.append(augmented)
    write_csv(output / "files_all.csv", file_rows)

    case_rows: list[dict[str, Any]] = []
    for row in sorted(evaluation_cases, key=lambda item: item["case_id"]):
        augmented = dict(row)
        augmented["dataset_class_descriptive_only"] = labels[row["case_id"]]
        augmented["strongest_static_evidence"] = (
            f"STATICALLY_SUPPORTED_FLOWS:{row['statically_supported_flows']}"
            if int(row["statically_supported_flows"]) else
            f"OPERATION_CANDIDATES:{row['total_operation_candidates']}"
        )
        augmented["review_next"] = row["recommended_next_layer"]
        case_rows.append(augmented)
    write_csv(output / "cases_all.csv", case_rows)
    write_csv(output / "flows_all.csv", sorted(evaluation_flows, key=lambda item: item["flow_id"]))

    # Normalized distributions are copied from the independently validated evaluation.
    for name in (
        "ast_entity_distribution.csv", "structural_fact_distribution.csv",
        "operation_type_summary.csv", "operation_resolution_distribution.csv",
        "flow_status_distribution.csv", "source_sink_distribution.csv",
        "taxonomy_readiness_matrix.csv",
    ):
        shutil.copyfile(evaluation_dir / name, output / name)

    language_counts = Counter(str(row.get("language_id") or "UNSUPPORTED") for row in file_rows)
    dataset_rows = [
        {"section": "inventory", "metric": "skills", "value": len(case_rows), "denominator": len(case_rows), "percentage": 100.0, "status": "VERIFIED", "interpretation": "unique case_id rows"},
        {"section": "inventory", "metric": "files", "value": len(file_rows), "denominator": len(file_rows), "percentage": 100.0, "status": "VERIFIED", "interpretation": "unique inventory file keys"},
        {"section": "labels_descriptive_only", "metric": "benign_skills", "value": sum(value == "benign" for value in labels.values()), "denominator": len(labels), "percentage": percentage(sum(value == "benign" for value in labels.values()), len(labels)), "status": "OBSERVED", "interpretation": "not extraction evidence"},
        {"section": "labels_descriptive_only", "metric": "malicious_skills", "value": sum(value == "malicious" for value in labels.values()), "denominator": len(labels), "percentage": percentage(sum(value == "malicious" for value in labels.values()), len(labels)), "status": "OBSERVED", "interpretation": "not extraction evidence"},
        {"section": "MG1", "metric": "baseline_ast_entities", "value": len(baseline_ast), "denominator": len(file_rows), "percentage": "NOT_APPLICABLE", "status": "OBSERVED", "interpretation": "parser entities"},
        {"section": "MG1", "metric": "extended_ast_entities", "value": len(extended_ast), "denominator": len(file_rows), "percentage": "NOT_APPLICABLE", "status": "OBSERVED", "interpretation": "parser entities plus extension syntax anchors"},
        {"section": "MG1", "metric": "added_extension_anchors", "value": len(added_ast), "denominator": len(baseline_ast), "percentage": percentage(len(added_ast), len(baseline_ast)), "status": "OBSERVED", "interpretation": compact(Counter(str(row["native_kind"]) for row in added_ast))},
        {"section": "MG1", "metric": "callsites", "value": len(callsites), "denominator": len(file_rows), "percentage": "NOT_APPLICABLE", "status": "OBSERVED", "interpretation": "same callsite ID set in Baseline and Extended"},
        {"section": "MG1", "metric": "structural_facts", "value": len(arguments) + len(bindings) + len(targets) + len(references), "denominator": len(file_rows), "percentage": "NOT_APPLICABLE", "status": "OBSERVED", "interpretation": "argument+binding+target+reference"},
        {"section": "MG2A", "metric": "operation_candidates", "value": len(action_rows), "denominator": len(file_rows), "percentage": "NOT_APPLICABLE", "status": "OBSERVED", "interpretation": "not confirmed execution"},
        {"section": "MG2B", "metric": "flow_candidates", "value": len(evaluation_flows), "denominator": len(file_rows), "percentage": "NOT_APPLICABLE", "status": "OBSERVED", "interpretation": "not confirmed runtime flow"},
        {"section": "MG2B", "metric": "flow_evidence_rows", "value": len(flow_evidence), "denominator": len(evaluation_flows), "percentage": "NOT_APPLICABLE", "status": "OBSERVED", "interpretation": "bounded static evidence records"},
    ]
    for language, count in sorted(language_counts.items()):
        dataset_rows.append({"section": "language", "metric": f"files:{language}", "value": count, "denominator": len(file_rows), "percentage": percentage(count, len(file_rows)), "status": "OBSERVED", "interpretation": "inventory file language"})
    for status in sorted({row["mg1_parse_status"] for row in file_rows}):
        count = sum(row["mg1_parse_status"] == status for row in file_rows)
        dataset_rows.append({"section": "coverage", "metric": f"mg1_parse_status:{status}", "value": count, "denominator": len(file_rows), "percentage": percentage(count, len(file_rows)), "status": "OBSERVED", "interpretation": "unsupported/error is not a safe negative"})
    write_csv(output / "dataset_overview.csv", dataset_rows)

    operation_summary = read_csv(output / "operation_type_summary.csv")
    pair_summary = read_csv(output / "source_sink_distribution.csv")
    status_summary = read_csv(output / "flow_status_distribution.csv")
    resolved = sum(row["analysis_status"] == "STATICALLY_RESOLVED" for row in action_rows)
    approximate = sum(row["analysis_status"] == "APPROXIMATE_CATEGORY" for row in action_rows)
    unresolved = sum(row["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in action_rows)
    supported_flows = sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in evaluation_flows)
    unresolved_flows = sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in evaluation_flows)
    shell_dependent = sum("source_operation_unresolved" in row["limitations"] and (row["source_operation_type"] == "ENV_READ" or row["sink_operation_type"] == "ENV_READ") for row in evaluation_flows)

    actions_summary = [
        "# RSA Action-Level Summary", "",
        f"**OBSERVED:** {len(action_rows):,} MG2A operation candidates: {resolved:,} statically resolved, {approximate:,} approximate and {unresolved:,} unresolved.", "",
        table(operation_summary, ("operation_type", "total_candidates", "unique_file_count", "unique_skill_count", "unresolved_percentage", "operations_not_in_emitted_flow")),
        "Each row in `actions_all.csv` preserves operation identity, AST/callsite provenance, source span, statuses, uncertainty, linked flow IDs and safe structural-fact IDs/evidence references. Raw fact values are excluded.", "",
        "An operation candidate is not a runtime observation. Shell variable expansion is not confirmed environment or credential access; NETWORK_SEND is not confirmed exfiltration.",
    ]
    (output / "actions_summary.md").write_text("\n".join(actions_summary) + "\n", encoding="utf-8")

    parsed = sum(row["mg1_parse_status"] == "parsed" for row in file_rows)
    parse_errors = sum(row["mg1_parse_status"] == "parse_error" for row in file_rows)
    unsupported_files = sum(row["mg1_parse_status"] in {"unsupported", "excluded_evaluation_metadata"} for row in file_rows)
    files_summary = [
        "# RSA File-Level Summary", "",
        f"**VERIFIED:** all {len(file_rows)} inventory files appear once. **OBSERVED:** parsed={parsed}, unsupported/excluded={unsupported_files}, parse_error={parse_errors}.", "",
        f"Files with operations: {sum(int(row['total_operations']) > 0 for row in file_rows)}; files with flows: {sum(int(row['total_flow_candidates']) > 0 for row in file_rows)}; files with source and sink but no emitted flow: {sum(int(row['source_endpoint_count']) > 0 and int(row['sink_endpoint_count']) > 0 and int(row['total_flow_candidates']) == 0 for row in file_rows)}.", "",
        "`files_all.csv` includes structural/operation/flow counts, target/reference types, bounded evidence references, limitations, deterministic assessment and recommended manual inspection. Unsupported or failed files are coverage gaps, not safe negatives.",
    ]
    (output / "files_summary.md").write_text("\n".join(files_summary) + "\n", encoding="utf-8")

    case_flows = sorted(case_rows, key=lambda row: (-int(row["total_flow_candidates"]), row["case_id"]))[:10]
    cases_summary = [
        "# RSA Case-Level Summary", "",
        f"**VERIFIED:** all {len(case_rows)} skills appear once; labels are descriptive-only and were not used to extract evidence.", "",
        "## Cases with most emitted flows", "", table(case_flows, ("case_id", "total_files", "total_operation_candidates", "total_flow_candidates", "statically_supported_flows", "unresolved_flows", "highest_operation_files")),
        "Operations from unrelated files are never joined into an invented flow. Case assessments do not assign maliciousness.",
    ]
    (output / "cases_summary.md").write_text("\n".join(cases_summary) + "\n", encoding="utf-8")

    flow_kinds = Counter(row["flow_kind"] for row in evaluation_flows)
    flows_summary = [
        "# RSA Dataflow-Level Summary", "",
        f"**OBSERVED:** {len(evaluation_flows):,} MG2B flow candidates and {len(flow_evidence):,} evidence rows; supported={supported_flows}, unresolved={unresolved_flows}.", "",
        f"Flow kinds: `{compact(flow_kinds)}`. Flows with unresolved ENV_READ-related endpoints: {shell_dependent}.", "",
        table(pair_summary, ("source_sink_pair", "flow_count", "statically_supported_count", "unresolved_count", "file_count", "skill_count")),
        "A static dependency is bounded same-file evidence, not runtime execution, successful transfer, policy violation, or malicious intent.",
    ]
    (output / "flows_summary.md").write_text("\n".join(flows_summary) + "\n", encoding="utf-8")

    # Deterministic review queue: priority is evidence-review workload, never severity.
    queue: dict[str, dict[str, Any]] = {}
    def add_queue(priority: int, reason: str, kind: str, evidence_id: str, case_id: str, relative_path: str, status: str, span: str, proposed_type: str) -> None:
        key = f"{kind}:{evidence_id}:{reason}"
        queue[key] = {
            "review_queue_id": hashlib.sha256(key.encode()).hexdigest(), "priority": priority,
            "priority_reason": reason, "evidence_kind": kind, "evidence_id": evidence_id,
            "case_id": case_id, "relative_path": relative_path, "source_span": span,
            "proposed_type": proposed_type, "predicted_status": status,
            "dataset_class_descriptive_only": labels.get(case_id, "UNKNOWN"),
            "priority_is_not_severity_or_maliciousness": "TRUE",
        }
    for flow in evaluation_flows:
        pair = f"{flow['source_operation_type']}->{flow['sink_operation_type']}"
        if flow["flow_status"] == "STATICALLY_SUPPORTED":
            add_queue(1, "STATICALLY_SUPPORTED_FLOW", "FLOW", flow["flow_id"], flow["case_id"], flow["relative_path"], flow["flow_status"], flow["source_span"], pair)
        if "NETWORK_SEND" in pair and flow["flow_status"] != "STATICALLY_SUPPORTED":
            add_queue(2, "UNRESOLVED_NETWORK_FLOW", "FLOW", flow["flow_id"], flow["case_id"], flow["relative_path"], flow["flow_status"], flow["source_span"], pair)
        if "source_operation_unresolved" in flow["limitations"] and (flow["source_operation_type"] == "ENV_READ" or flow["sink_operation_type"] == "ENV_READ"):
            add_queue(3, "UNRESOLVED_SHELL_VARIABLE_DEPENDENCY", "FLOW", flow["flow_id"], flow["case_id"], flow["relative_path"], flow["flow_status"], flow["source_span"], pair)
    for row in file_rows:
        file_id = hashlib.sha256((row["case_id"] + "\0" + row["relative_path"]).encode()).hexdigest()
        if int(row["source_endpoint_count"]) and int(row["sink_endpoint_count"]) and not int(row["total_flow_candidates"]):
            add_queue(4, "SOURCE_SINK_WITHOUT_PROPAGATION", "FILE", file_id, row["case_id"], row["relative_path"], row["mg2b_analysis_status"], "NOT_AVAILABLE", "COVERAGE_REVIEW")
        if row["mg1_parse_status"] == "parse_error":
            add_queue(5, "PARSER_ERROR", "FILE", file_id, row["case_id"], row["relative_path"], "PARSE_ERROR", "NOT_AVAILABLE", "COVERAGE_REVIEW")
        unresolved_exec = int(row["PROCESS_EXEC_count"]) + int(row["DYNAMIC_EXEC_count"])
        if unresolved_exec >= 10 and int(row["unresolved_operations"]):
            add_queue(4, "MANY_UNRESOLVED_EXECUTION_CANDIDATES", "FILE", file_id, row["case_id"], row["relative_path"], "POSSIBLE_BUT_UNRESOLVED", "NOT_AVAILABLE", f"EXECUTION_CANDIDATES:{unresolved_exec}")
    # One stable case from each dataset class for benchmark-bias review.
    for label in sorted(set(labels.values())):
        case_id = min((case for case, value in labels.items() if value == label), key=stable_rank)
        add_queue(6, "REPRESENTATIVE_BIAS_REVIEW", "CASE", case_id, case_id, "NOT_APPLICABLE", "DESCRIPTIVE_ONLY", "NOT_AVAILABLE", f"DATASET_CLASS:{label}")
    review_rows = sorted(queue.values(), key=lambda row: (int(row["priority"]), row["priority_reason"], row["evidence_kind"], row["evidence_id"]))
    write_csv(output / "review_queue.csv", review_rows)
    annotation_rows = [{**row, "reviewer_operation_correct": "", "reviewer_target_correct": "", "reviewer_flow_correct": "", "reviewer_evidence_sufficient": "", "reviewer_notes": ""} for row in review_rows]
    write_csv(output / "annotation_template.csv", annotation_rows)

    # Preserve validated detailed reports without regenerating narratives.
    shutil.copytree(evaluation_dir / "file_reports", output / "file_reports")
    shutil.copytree(evaluation_dir / "case_reports", output / "case_reports")

    top_operations = sorted(operation_summary, key=lambda row: (-int(row["total_candidates"]), row["operation_type"]))
    executive = [
        "# RSA Full Static Analysis — Executive Summary", "",
        f"**VERIFIED:** {len(case_rows)} skills and {len(file_rows)} files share dataset hash `{dataset_hash}`; Baseline MG1, Extended MG1, MG2A, MG2B and the reporting input all independently validate.", "",
        f"**OBSERVED:** MG1 Baseline→Extended AST entities {len(baseline_ast):,}→{len(extended_ast):,} (+{len(added_ast):,} extension syntax anchors), with {len(callsites):,} callsites and {len(arguments)+len(bindings)+len(targets)+len(references):,} structural facts.",
        f"**OBSERVED:** MG2A operations={len(action_rows):,} ({resolved} resolved, {approximate} approximate, {unresolved} unresolved). MG2B flows={len(evaluation_flows):,} ({supported_flows} supported, {unresolved_flows} unresolved).", "",
        "**INFERRED from implementation and artifacts:** the MG1 increase represents fine-grained syntax anchors for Extended facts, not additional runtime behavior or measured detection accuracy.", "",
        "**NOT EVALUATED:** runtime behavior, malicious intent, successful exfiltration, precision, recall and F1.",
    ]
    (output / "executive_summary.md").write_text("\n".join(executive) + "\n", encoding="utf-8")

    full = [
        "# Comprehensive RSA Full Static Results Summary and Evaluation", "",
        "## 1. Scope and evidence boundary", "", "This report evaluates immutable static artifacts only. Status vocabulary: VERIFIED (validator/provenance), OBSERVED (reproducible measurement), INFERRED (bounded interpretation from code/artifacts), NOT EVALUATED (no supporting experiment).", "",
        "## 2. Dataset and provenance", "", f"Dataset SHA-256: `{dataset_hash}`; skills={len(case_rows)}, files={len(file_rows)}, label balance={compact(Counter(labels.values()))}. Labels are descriptive-only.", "",
        "## 3. MG1 structural results", "", f"Baseline={len(baseline_ast):,}, Extended={len(extended_ast):,}, added anchors={len(added_ast):,}, removed Baseline IDs={len(baseline_ids-extended_ids)}. Callsites={len(callsites):,}; arguments={len(arguments):,}, bindings={len(bindings):,}, targets={len(targets):,}, references={len(references):,}.", "",
        "## 4. MG2A operation results", "", table(top_operations, ("operation_type", "total_candidates", "unique_file_count", "unique_skill_count", "unresolved_percentage")),
        f"The unresolved rate is {percentage(unresolved, len(action_rows))}% and is dominated by conservative Shell variable/command/dynamic-resolution handling; this is an implementation/semantic-resolution limitation interacting with a Shell-heavy subset, not a runtime behavior result.", "",
        "## 5. MG2B flow results", "", table(status_summary, ("flow_status", "count", "denominator", "percentage")), table(pair_summary, ("source_sink_pair", "flow_count", "statically_supported_count", "unresolved_count")),
        "Supported propagation is concentrated in explicit local def-use/redirection patterns. All NETWORK_SEND-related emitted flows remain insufficient to establish destination trust, sensitivity, successful transfer or exfiltration.", "",
        "## 6. Coverage", "", f"Parsed files={parsed}; unsupported/excluded={unsupported_files}; parse errors={parse_errors}. Files with operations={sum(int(row['total_operations'])>0 for row in file_rows)}; files with flows={sum(int(row['total_flow_candidates'])>0 for row in file_rows)}. Missing evidence and unsupported analysis are not safe negatives.", "",
        "## 7. Priority review", "", f"`review_queue.csv` contains {len(review_rows)} deterministic evidence-review items, beginning with all {supported_flows} supported flows, then unresolved network/Shell evidence, propagation gaps, parser errors and label-balanced bias checks. Priority is not severity or maliciousness.", "",
        "## 8. Scientific quality", "", "Structural validity is VERIFIED by ID/FK/span/case/provenance validators and deterministic content hashes. Coverage and evidence certainty remain bounded: most operation and flow candidates are unresolved, and MG2B is same-file/intraprocedural. Independent annotations are required for accuracy estimates.", "",
        "## 9. Eight-category readiness", "", "`taxonomy_readiness_matrix.csv` records partial hypothesis support only. Semantic context is needed for intent/sensitivity/authorization; additional dataflow is needed for interprocedural/cross-file relations; future runtime verification requires separately approved isolation.", "",
        "## 10. Research answers and recommendations", "",
        "1. MG1 successfully retains multilingual syntax, callsites, and four fact families with deterministic provenance.",
        "2. Extended MG1 grows because it materializes syntax anchors referenced by facts; the growth is representational.",
        "3. ENV_READ, PROCESS_EXEC and FILE_WRITE are the most frequent operation types, but ENV_READ is largely unresolved Shell expansion evidence.",
        "4. High unresolved rates arise from conservative identity/origin/direction handling and the corpus's Shell patterns.",
        f"5. {shell_dependent} emitted flows contain unresolved ENV_READ-related endpoint evidence under the bounded test used here.",
        "6. Genuine supported propagation is concentrated in FILE_READ→FILE_WRITE and a small NETWORK_RECEIVE→FILE_WRITE subset; inspect the normalized pair table for exact counts.",
        f"7. Flows are {supported_flows} supported versus {unresolved_flows} unresolved.",
        "8. Review all supported flows first, then unresolved network/Shell flows, files with many unresolved execution candidates, propagation gaps and parser errors.",
        "9. Major gaps are unsupported document/config semantics for behavior, Shell origin/direction, targets/sensitivity, alias/heap/callback, interprocedural and cross-file propagation.",
        "10. Before MG3/Risk Auditor: complete independent review, improve MG2A Shell/target resolution, extend bounded MG2B coverage, and freeze a reviewed taxonomy/policy contract. Do not train or claim accuracy from case labels alone.", "",
        "## 11. Threats to validity", "", "RSA is small and balanced; file/language/template differences may create shortcuts. Static absence does not prove safety, candidate presence does not prove execution, and the present results do not generalize automatically to arbitrary third-party skills.",
    ]
    (output / "full_research_evaluation.md").write_text("\n".join(full) + "\n", encoding="utf-8")

    input_files = input_file_map(inventory_dir, baseline_dir, extended_dir, mg2a_dir, mg2b_dir, evaluation_dir)
    output_files = sorted(path for path in output.rglob("*") if path.is_file() and path.name not in {"summary_manifest.json", "summary_validation.json"})
    manifest = {
        "summary_version": SUMMARY_VERSION, "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_tree_sha256": dataset_hash,
        "input_directories": {"inventory": str(inventory_dir), "baseline_mg1": str(baseline_dir), "extended_mg1": str(extended_dir), "mg2a": str(mg2a_dir), "mg2b": str(mg2b_dir), "evaluation": str(evaluation_dir)},
        "input_schemas": {"inventory": inventory_manifest["schema_version"], "baseline_mg1": baseline_manifest["schema_version"], "extended_mg1": extended_manifest["schema_version"], "mg2a": mg2a_manifest["schema_version"], "mg2b": mg2b_manifest["schema_version"], "evaluation": evaluation_manifest["analysis_version"]},
        "input_hashes": {name: sha256_file(path) for name, path in input_files.items()},
        "counts": {"skills": len(case_rows), "files": len(file_rows), "baseline_ast_entities": len(baseline_ast), "extended_ast_entities": len(extended_ast), "callsites": len(callsites), "structural_facts": len(arguments)+len(bindings)+len(targets)+len(references), "operations": len(action_rows), "flows": len(evaluation_flows), "flow_evidence": len(flow_evidence), "review_queue": len(review_rows), "file_reports": len(list((output / 'file_reports').glob('*/*.md'))), "case_reports": len(list((output / 'case_reports').glob('*.md')))},
        "validation_statuses": {"baseline_mg1": "valid", "extended_mg1": "valid", "mg2a": "valid", "mg2b": "valid", "evaluation": "valid"},
        "runtime_seconds": time.perf_counter() - started, "peak_memory_bytes": None,
        "environment": {"python": platform.python_version(), "os": platform.platform(), "pyarrow": pa.__version__},
        "label_fields_used_for_extraction": False, "rsa_skill_code_executed": False,
        "semantic_boundary": "research summary of syntax, operation candidates and bounded static flow candidates; no runtime or maliciousness claim",
        "output_hashes": {path.relative_to(output).as_posix(): sha256_file(path) for path in output_files},
    }
    write_json(output / "summary_manifest.json", manifest)
    validation = validate_summary(output_dir=output, inventory_dir=inventory_dir, baseline_dir=baseline_dir, extended_dir=extended_dir, mg2a_dir=mg2a_dir, mg2b_dir=mg2b_dir, evaluation_dir=evaluation_dir, require_validation_file=False)
    write_json(output / "summary_validation.json", validation)
    return manifest | {"validation": validation}


def validate_summary(
    *, output_dir: Path, inventory_dir: Path, baseline_dir: Path, extended_dir: Path,
    mg2a_dir: Path, mg2b_dir: Path, evaluation_dir: Path,
    require_validation_file: bool = True,
) -> dict[str, Any]:
    output = output_dir.expanduser().resolve()
    manifest = read_json(output / "summary_manifest.json")
    if manifest.get("summary_version") != SUMMARY_VERSION:
        raise ValueError("unsupported summary version")
    if validate_mg1_rsa(baseline_dir, inventory_dir).get("status") != "valid" or validate_mg1_rsa(extended_dir, inventory_dir).get("status") != "valid":
        raise ValueError("MG1 validation failure")
    if validate_mg2a(output_dir=mg2a_dir, inventory_dir=inventory_dir, mg1_dir=extended_dir).get("status") != "valid":
        raise ValueError("MG2A validation failure")
    if validate_mg2b(output_dir=mg2b_dir, inventory_dir=inventory_dir, mg1_dir=extended_dir, mg2a_dir=mg2a_dir).get("status") != "valid":
        raise ValueError("MG2B validation failure")
    if validate_evaluation(output_dir=evaluation_dir, inventory_dir=inventory_dir, mg1_dir=extended_dir, mg2a_dir=mg2a_dir, mg2b_dir=mg2b_dir).get("status") != "valid":
        raise ValueError("evaluation validation failure")
    source_manifests = [read_json(inventory_dir / "inventory_manifest.json"), read_json(baseline_dir / "manifest.json"), read_json(extended_dir / "manifest.json"), read_json(mg2a_dir / "rsa_mg2a_manifest.json"), read_json(mg2b_dir / "rsa_mg2b_manifest.json"), read_json(evaluation_dir / "evaluation_manifest.json")]
    errors: list[str] = []
    hashes = {str(item.get("dataset_tree_sha256")) for item in source_manifests}
    if len(hashes) != 1 or manifest.get("dataset_tree_sha256") not in hashes:
        errors.append("dataset provenance mismatch")
    expected_schemas = {
        "inventory": source_manifests[0].get("schema_version"),
        "baseline_mg1": source_manifests[1].get("schema_version"),
        "extended_mg1": source_manifests[2].get("schema_version"),
        "mg2a": source_manifests[3].get("schema_version"),
        "mg2b": source_manifests[4].get("schema_version"),
        "evaluation": source_manifests[5].get("analysis_version"),
    }
    if manifest.get("input_schemas") != expected_schemas:
        errors.append("input schema provenance mismatch")
    source_files = input_file_map(inventory_dir, baseline_dir, extended_dir, mg2a_dir, mg2b_dir, evaluation_dir)
    actual_input_hashes = {name: sha256_file(path) for name, path in source_files.items()}
    if manifest.get("input_hashes") != actual_input_hashes:
        errors.append("input artifact hash mismatch")
    for name, expected in manifest.get("output_hashes", {}).items():
        path = output / name
        if not path.is_file() or sha256_file(path) != expected:
            errors.append(f"output hash mismatch: {name}")
    required = REQUIRED_TOP_LEVEL if require_validation_file else REQUIRED_TOP_LEVEL - {"summary_validation.json"}
    missing = sorted(name for name in required if not (output / name).is_file())
    if missing:
        errors.append("missing outputs: " + ",".join(missing))
    inventory = pq.read_table(inventory_dir / "files.parquet").to_pylist()
    metadata = pq.read_table(inventory_dir / "evaluation_metadata.parquet").to_pylist()
    operations = pq.read_table(mg2a_dir / "rsa_mg2a_operation_candidates.parquet").to_pylist()
    flows = pq.read_table(mg2b_dir / "rsa_mg2b_flow_candidates.parquet").to_pylist()
    actions = read_csv(output / "actions_all.csv")
    files = read_csv(output / "files_all.csv")
    cases = read_csv(output / "cases_all.csv")
    output_flows = read_csv(output / "flows_all.csv")
    operation_ids = [row["operation_id"] for row in actions]
    flow_ids = [row["flow_id"] for row in output_flows]
    if len(operation_ids) != len(set(operation_ids)) or set(operation_ids) != {str(row["operation_id"]) for row in operations}:
        errors.append("operation ID reconciliation failure")
    if len(flow_ids) != len(set(flow_ids)) or set(flow_ids) != {str(row["flow_id"]) for row in flows}:
        errors.append("flow ID reconciliation failure")
    if len(files) != len(inventory) or {(row["case_id"], row["relative_path"]) for row in files} != {(str(row["case_id"]), str(row["relative_path"])) for row in inventory}:
        errors.append("file reconciliation failure")
    if len(cases) != len(metadata) or {row["case_id"] for row in cases} != {str(row["case_id"]) for row in metadata}:
        errors.append("case reconciliation failure")
    op_set = set(operation_ids)
    if any(row["source_operation_id"] not in op_set or row["sink_operation_id"] not in op_set for row in output_flows):
        errors.append("flow endpoint foreign-key failure")
    file_reports = list((output / "file_reports").glob("*/*.md"))
    case_reports = list((output / "case_reports").glob("*.md"))
    if len(file_reports) != len(inventory):
        errors.append("file report count mismatch")
    if len(case_reports) != len(metadata):
        errors.append("case report count mismatch")
    if errors:
        raise ValueError("RSA static summary validation failed: " + "; ".join(errors))
    return {
        "status": "valid", "summary_version": SUMMARY_VERSION,
        "skill_count": len(cases), "file_count": len(files), "operation_count": len(actions),
        "flow_count": len(output_flows), "file_report_count": len(file_reports), "case_report_count": len(case_reports),
        "duplicate_operation_id_count": len(operation_ids)-len(set(operation_ids)),
        "duplicate_flow_id_count": len(flow_ids)-len(set(flow_ids)),
        "flow_endpoint_foreign_key_errors": 0, "dataset_provenance": "valid",
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Summarize validated RSA Full static evidence")
    parser.add_argument("--inventory-dir", type=Path, required=True)
    parser.add_argument("--baseline-dir", type=Path, required=True)
    parser.add_argument("--extended-dir", type=Path, required=True)
    parser.add_argument("--mg2a-dir", type=Path, required=True)
    parser.add_argument("--mg2b-dir", type=Path, required=True)
    parser.add_argument("--evaluation-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--validate-only", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    kwargs = {"output_dir": args.output_dir, "inventory_dir": args.inventory_dir, "baseline_dir": args.baseline_dir, "extended_dir": args.extended_dir, "mg2a_dir": args.mg2a_dir, "mg2b_dir": args.mg2b_dir, "evaluation_dir": args.evaluation_dir}
    result = validate_summary(**kwargs) if args.validate_only else summarize(**kwargs)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
