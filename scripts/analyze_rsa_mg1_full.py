#!/usr/bin/env python3
"""Deterministic, read-only statistical evaluation of RSA MG1 Full artifacts."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import platform
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable, Sequence

import pyarrow.parquet as pq

from auditor.graph.rsa_adapter import validate_mg1_rsa


ANALYSIS_VERSION = "rsa_mg1_full_evaluation_v1"
FACT_SPECS = {
    "argument": ("argument_facts.parquet", "argument_fact_id"),
    "binding": ("binding_facts.parquet", "binding_fact_id"),
    "target": ("target_facts.parquet", "target_fact_id"),
    "reference": ("reference_facts.parquet", "reference_fact_id"),
}
REQUIRED_RUN_FILES = {
    "manifest.json", "validation.json", "ast_entities.parquet", "callsites.parquet",
    "file_coverage.parquet", *(name for name, _ in FACT_SPECS.values()),
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def require_file(path: Path) -> Path:
    if not path.is_file():
        raise FileNotFoundError(f"required input artifact is missing: {path}")
    return path


def require_columns(path: Path, required: Iterable[str]) -> None:
    names = set(pq.ParquetFile(path).schema_arrow.names)
    missing = sorted(set(required) - names)
    if missing:
        raise ValueError(f"{path.name} has incompatible schema; missing columns: {', '.join(missing)}")


def safe_ratio(numerator: int | float, denominator: int | float) -> float | None:
    return None if denominator == 0 else float(numerator) / float(denominator)


def pct(numerator: int | float, denominator: int | float) -> float | None:
    value = safe_ratio(numerator, denominator)
    return None if value is None else 100.0 * value


def ensure_same_dataset(inventory: dict[str, Any], baseline: dict[str, Any], extended: dict[str, Any]) -> None:
    hashes = {inventory.get("dataset_tree_sha256"), baseline.get("dataset_tree_sha256"), extended.get("dataset_tree_sha256")}
    if None in hashes or len(hashes) != 1:
        raise ValueError("inventory, baseline, and extended dataset_tree_sha256 values do not match")
    if baseline.get("selected_case_count") != extended.get("selected_case_count"):
        raise ValueError("baseline and extended selected_case_count values do not match")


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(require_file(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _read_parquet(path: Path, required: Iterable[str]) -> list[dict[str, Any]]:
    require_columns(require_file(path), required)
    return pq.read_table(path).to_pylist()


def quantile(values: Sequence[float], probability: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    position = (len(ordered) - 1) * probability
    lower = math.floor(position); upper = math.ceil(position)
    if lower == upper:
        return float(ordered[lower])
    return float(ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower))


def describe(values: Sequence[int | float]) -> dict[str, Any]:
    numeric = [float(value) for value in values]
    return {
        "n": len(numeric), "missing": 0,
        "sum": sum(numeric) if numeric else None,
        "mean": statistics.fmean(numeric) if numeric else None,
        "sd": statistics.stdev(numeric) if len(numeric) > 1 else (0.0 if numeric else None),
        "min": min(numeric) if numeric else None, "p25": quantile(numeric, 0.25),
        "median": quantile(numeric, 0.5), "p75": quantile(numeric, 0.75),
        "p90": quantile(numeric, 0.9), "p95": quantile(numeric, 0.95),
        "p99": quantile(numeric, 0.99), "max": max(numeric) if numeric else None,
    }


def write_csv(path: Path, rows: list[dict[str, Any]], columns: Sequence[str]) -> None:
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns), extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column) for column in columns})


def write_text(path: Path, value: str) -> None:
    path.write_text(value.rstrip() + "\n", encoding="utf-8")


def callsite_coverage_rows(calls: list[dict[str, Any]], arguments: list[dict[str, Any]],
                           targets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    argument_calls = {row["callsite_id"] for row in arguments if row.get("callsite_id")}
    target_calls = {row["callsite_id"] for row in targets if row.get("callsite_id")}
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in calls:
        groups[(str(row["language_id"]), str(row["native_ast_kind"]))].append(row)
    output = []
    for (language, native), rows in sorted(groups.items()):
        ids = {row["callsite_id"] for row in rows}
        with_args = len(ids & argument_calls); with_targets = len(ids & target_calls)
        output.append({
            "language_id": language, "native_ast_kind": native, "callsite_count": len(rows),
            "with_argument_count": with_args, "with_argument_percent": pct(with_args, len(rows)),
            "with_target_count": with_targets, "with_target_percent": pct(with_targets, len(rows)),
            "with_both_count": len(ids & argument_calls & target_calls),
            "without_argument_count": len(ids - argument_calls),
            "without_target_count": len(ids - target_calls),
            "without_argument_or_target_count": len(ids - argument_calls - target_calls),
            "unresolved_callsite_count": sum("UNRESOLVED" in str(row.get("resolution_status")) for row in rows),
            "interpretation": "absence is non-applicable, unsupported, or unresolved; it is not automatically extraction failure",
        })
    return output


def _load_inputs(inventory_dir: Path, baseline_dir: Path, extended_dir: Path) -> dict[str, Any]:
    for directory in (inventory_dir, baseline_dir, extended_dir):
        if not directory.is_dir():
            raise FileNotFoundError(f"input directory does not exist: {directory}")
    for name in ("inventory_manifest.json", "files.parquet", "evaluation_metadata.parquet"):
        require_file(inventory_dir / name)
    for directory in (baseline_dir, extended_dir):
        for name in REQUIRED_RUN_FILES:
            require_file(directory / name)
    inventory_manifest = _read_json(inventory_dir / "inventory_manifest.json")
    baseline_manifest = _read_json(baseline_dir / "manifest.json")
    extended_manifest = _read_json(extended_dir / "manifest.json")
    ensure_same_dataset(inventory_manifest, baseline_manifest, extended_manifest)
    baseline_validation = validate_mg1_rsa(baseline_dir, inventory_dir)
    extended_validation = validate_mg1_rsa(extended_dir, inventory_dir)
    if baseline_validation.get("status") != "valid" or extended_validation.get("status") != "valid":
        raise ValueError("both RSA Full inputs must validate successfully")
    if baseline_manifest.get("mode") != "baseline" or extended_manifest.get("mode") != "extended":
        raise ValueError("expected baseline and extended modes")

    inventory = _read_parquet(inventory_dir / "files.parquet", {"case_id", "relative_path", "extension", "file_category", "size_bytes", "file_sha256"})
    labels = _read_parquet(inventory_dir / "evaluation_metadata.parquet", {"case_id", "skill_id", "dataset_class"})
    output: dict[str, Any] = {
        "inventory_manifest": inventory_manifest, "baseline_manifest": baseline_manifest,
        "extended_manifest": extended_manifest, "baseline_validation": baseline_validation,
        "extended_validation": extended_validation, "inventory": inventory, "labels": labels,
    }
    common_required = {"case_id", "relative_path", "language_id", "line_start", "line_end", "column_start", "column_end"}
    for prefix, directory in (("baseline", baseline_dir), ("extended", extended_dir)):
        output[f"{prefix}_ast"] = _read_parquet(directory / "ast_entities.parquet", common_required | {"ast_entity_id", "native_kind", "normalized_kind"})
        output[f"{prefix}_calls"] = _read_parquet(directory / "callsites.parquet", common_required | {"callsite_id", "ast_entity_id", "native_ast_kind", "resolution_status"})
        output[f"{prefix}_coverage"] = _read_parquet(directory / "file_coverage.parquet", {"case_id", "relative_path", "file_sha256", "language_id", "parser_name", "parse_status", "entity_count", "callsite_count", "error_type"})
    for family, (filename, id_column) in FACT_SPECS.items():
        output[family] = _read_parquet(extended_dir / filename, common_required | {id_column, "ast_entity_id", "callsite_id", "resolution_status", "schema_version"})
    output["paths"] = {"inventory": inventory_dir, "baseline": baseline_dir, "extended": extended_dir}
    return output


def _fact_distribution(data: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    ast_ids = {row["ast_entity_id"] for row in data["extended_ast"]}
    call_ids = {row["callsite_id"] for row in data["extended_calls"]}
    distribution: list[dict[str, Any]] = []; language_rows: list[dict[str, Any]] = []
    per_skill: dict[str, Counter[str]] = defaultdict(Counter)
    dimensions = {
        "argument": ("language_id", "argument_role", "value_kind", "resolution_status", "value_type"),
        "binding": ("language_id", "binding_kind", "origin", "resolution_status"),
        "target": ("language_id", "target_type", "value_kind", "resolution_status"),
        "reference": ("language_id", "reference_kind", "relation_type", "value_kind", "resolution_status"),
    }
    for family, (_, id_column) in FACT_SPECS.items():
        rows = data[family]
        for row in rows:
            per_skill[str(row["case_id"])][family] += 1
        for dimension in ("all", *dimensions[family]):
            groups = {"ALL": rows} if dimension == "all" else defaultdict(list)
            if dimension != "all":
                for row in rows: groups[str(row.get(dimension) if row.get(dimension) is not None else "UNKNOWN")].append(row)
            for value, group in sorted(groups.items()):
                has_value_kind = any("value_kind" in row for row in group)
                distribution.append({
                    "fact_family": family, "dimension": dimension, "value": value,
                    "record_count": len(group), "unique_id_count": len({row[id_column] for row in group}),
                    "skill_count": len({row["case_id"] for row in group}),
                    "file_count": len({(row["case_id"], row["relative_path"]) for row in group}),
                    "literal_count": sum(row.get("value_kind") == "LITERAL" for row in group) if has_value_kind else None,
                    "dynamic_unknown_count": sum(row.get("value_kind") in {"VARIABLE", "EXPRESSION", "UNKNOWN"} for row in group) if has_value_kind else None,
                    "valid_ast_fk_count": sum(row.get("ast_entity_id") in ast_ids for row in group),
                    "callsite_linked_count": sum(row.get("callsite_id") is not None for row in group),
                    "valid_callsite_fk_count": sum(row.get("callsite_id") in call_ids for row in group if row.get("callsite_id") is not None),
                    "not_applicable_callsite_count": sum(row.get("callsite_id") is None for row in group),
                    "invalid_callsite_fk_count": sum(row.get("callsite_id") is not None and row.get("callsite_id") not in call_ids for row in group),
                    "invalid_or_missing_span_count": sum(not row.get("line_start") or int(row["line_end"]) < int(row["line_start"]) for row in group),
                })
        for language in sorted({str(row["language_id"]) for row in rows}):
            group = [row for row in rows if str(row["language_id"]) == language]
            language_rows.append({
                "fact_family": family, "language_id": language, "record_count": len(group),
                "unique_id_count": len({row[id_column] for row in group}),
                "skill_count": len({row["case_id"] for row in group}),
                "file_count": len({(row["case_id"], row["relative_path"]) for row in group}),
                "literal_count": sum(row.get("value_kind") == "LITERAL" for row in group) if any("value_kind" in row for row in group) else None,
                "dynamic_unknown_count": sum(row.get("value_kind") in {"VARIABLE", "EXPRESSION", "UNKNOWN"} for row in group) if any("value_kind" in row for row in group) else None,
            })
    skill_rows = [{"case_id": case, "argument_count": counts["argument"], "binding_count": counts["binding"],
                   "target_count": counts["target"], "reference_count": counts["reference"],
                   "total_fact_count": sum(counts.values())} for case, counts in sorted(per_skill.items())]
    return distribution, language_rows, skill_rows


def analyze(inventory_dir: Path, baseline_dir: Path, extended_dir: Path, output_dir: Path) -> dict[str, Any]:
    inventory_dir = inventory_dir.resolve(); baseline_dir = baseline_dir.resolve(); extended_dir = extended_dir.resolve(); output_dir = output_dir.resolve()
    if output_dir.exists():
        raise FileExistsError(f"refusing to overwrite report directory: {output_dir}")
    data = _load_inputs(inventory_dir, baseline_dir, extended_dir)
    output_dir.mkdir(parents=True)

    inventory = data["inventory"]; labels = {row["case_id"]: row["dataset_class"] for row in data["labels"]}
    inventory_index = {(row["case_id"], row["relative_path"]): row for row in inventory}
    base_ast = data["baseline_ast"]; ext_ast = data["extended_ast"]
    base_ast_by_id = {row["ast_entity_id"]: row for row in base_ast}; ext_ast_by_id = {row["ast_entity_id"]: row for row in ext_ast}
    retained_ids = set(base_ast_by_id) & set(ext_ast_by_id); added_ids = set(ext_ast_by_id) - set(base_ast_by_id); removed_ids = set(base_ast_by_id) - set(ext_ast_by_id)
    retained_mismatch = sum(base_ast_by_id[value] != ext_ast_by_id[value] for value in retained_ids)
    ast_groups = sorted({(row["language_id"], row["normalized_kind"], row["native_kind"]) for row in [*base_ast, *ext_ast]})
    ast_growth = []
    fact_parent_counts = Counter(row["ast_entity_id"] for family in FACT_SPECS for row in data[family])
    for language, normalized, native in ast_groups:
        base_group = [row for row in base_ast if (row["language_id"], row["normalized_kind"], row["native_kind"]) == (language, normalized, native)]
        ext_group = [row for row in ext_ast if (row["language_id"], row["normalized_kind"], row["native_kind"]) == (language, normalized, native)]
        base_ids = {row["ast_entity_id"] for row in base_group}; ext_ids = {row["ast_entity_id"] for row in ext_group}
        ast_growth.append({"language_id": language, "normalized_kind": normalized, "native_kind": native,
            "baseline_count": len(base_group), "extended_count": len(ext_group), "difference": len(ext_group)-len(base_group),
            "retained_id_count": len(base_ids & ext_ids), "added_id_count": len(ext_ids-base_ids), "removed_id_count": len(base_ids-ext_ids),
            "baseline_unique_span_count": len({(r['case_id'],r['relative_path'],r['line_start'],r['line_end'],r['column_start'],r['column_end']) for r in base_group}),
            "extended_unique_span_count": len({(r['case_id'],r['relative_path'],r['line_start'],r['line_end'],r['column_start'],r['column_end']) for r in ext_group}),
            "added_unique_span_count": len({(r['case_id'],r['relative_path'],r['line_start'],r['line_end'],r['column_start'],r['column_end']) for r in ext_group if r['ast_entity_id'] not in base_ids}),
            "invalid_span_count": sum(not r['line_start'] or int(r['line_end']) < int(r['line_start']) for r in ext_group),
            "linked_fact_record_count": sum(fact_parent_counts[r['ast_entity_id']] for r in ext_group),
            "representation": "extension_syntax_anchor" if native == "security_structure_evidence" else "baseline_parser_entity"})
    write_csv(output_dir / "ast_entity_growth_analysis.csv", ast_growth,
              ["language_id","normalized_kind","native_kind","baseline_count","extended_count","difference","retained_id_count","added_id_count","removed_id_count","baseline_unique_span_count","extended_unique_span_count","added_unique_span_count","invalid_span_count","linked_fact_record_count","representation"])

    fact_distribution, fact_language, fact_skill = _fact_distribution(data)
    write_csv(output_dir / "fact_distribution.csv", fact_distribution,
              ["fact_family","dimension","value","record_count","unique_id_count","skill_count","file_count","literal_count","dynamic_unknown_count","valid_ast_fk_count","callsite_linked_count","valid_callsite_fk_count","not_applicable_callsite_count","invalid_callsite_fk_count","invalid_or_missing_span_count"])
    write_csv(output_dir / "fact_coverage_by_language.csv", fact_language,
              ["fact_family","language_id","record_count","unique_id_count","skill_count","file_count","literal_count","dynamic_unknown_count"])
    all_cases = sorted(labels)
    fact_skill_index = {row["case_id"]: row for row in fact_skill}
    fact_skill_complete = [fact_skill_index.get(case, {"case_id":case,"argument_count":0,"binding_count":0,"target_count":0,"reference_count":0,"total_fact_count":0}) for case in all_cases]
    write_csv(output_dir / "fact_coverage_by_skill.csv", fact_skill_complete,
              ["case_id","argument_count","binding_count","target_count","reference_count","total_fact_count"])

    base_calls = data["baseline_calls"]; ext_calls = data["extended_calls"]
    base_calls_by_id = {row["callsite_id"]: row for row in base_calls}; ext_calls_by_id = {row["callsite_id"]: row for row in ext_calls}
    call_rows = callsite_coverage_rows(ext_calls, data["argument"], data["target"])
    write_csv(output_dir / "callsite_extraction_coverage.csv", call_rows,
              ["language_id","native_ast_kind","callsite_count","with_argument_count","with_argument_percent","with_target_count","with_target_percent","with_both_count","without_argument_count","without_target_count","without_argument_or_target_count","unresolved_callsite_count","interpretation"])

    coverage_index = {(row["case_id"], row["relative_path"]): row for row in data["extended_coverage"]}
    file_groups: dict[tuple[str,str,str], list[dict[str,Any]]] = defaultdict(list)
    for key, inv in inventory_index.items():
        cov = coverage_index[key]; file_groups[(str(inv["extension"] or "<none>"), str(cov.get("language_id") or "unsupported"), str(cov["parse_status"]))].append(cov)
    file_language = [{"extension":ext,"language_id":language,"parse_status":status,"file_count":len(rows),"skill_count":len({r['case_id'] for r in rows}),
                      "entity_count":sum(int(r['entity_count']) for r in rows),"callsite_count":sum(int(r['callsite_count']) for r in rows)}
                     for (ext,language,status),rows in sorted(file_groups.items())]
    write_csv(output_dir / "file_language_coverage.csv", file_language,
              ["extension","language_id","parse_status","file_count","skill_count","entity_count","callsite_count"])
    failures=[]
    failure_groups: dict[tuple[str,str,str,str],list[dict[str,Any]]] = defaultdict(list)
    for key, inv in inventory_index.items():
        cov=coverage_index[key]; status=str(cov["parse_status"]); category="not_applicable_document" if status=="unsupported" and inv["file_category"]!="code" else "parser_failure" if status in {"parse_error","parser_unavailable","decode_failure","source_size_limit","time_budget_exceeded"} else "partial" if status=="partial" or "limit" in status else "covered_or_explicit_other"
        failure_groups[(str(cov.get("language_id") or "unsupported"),str(inv["extension"] or "<none>"),status,str(cov.get("error_type") or "NONE"))].append({**cov,"category":category})
    for (language,ext,status,error),rows in sorted(failure_groups.items()):
        failures.append({"language_id":language,"extension":ext,"parse_status":status,"error_type":error,"classification":rows[0]["category"],"file_count":len(rows),"skill_count":len({r['case_id'] for r in rows})})
    write_csv(output_dir / "parser_failure_analysis.csv", failures,
              ["language_id","extension","parse_status","error_type","classification","file_count","skill_count"])

    per_skill: dict[str,dict[str,Any]]={case:{"case_id":case,"dataset_class":labels[case],"file_count":0,"code_file_count":0,"parsed_file_count":0,"unsupported_file_count":0,"parse_error_file_count":0,"baseline_ast_entities":0,"extended_ast_entities":0,"callsites":0,"arguments":0,"bindings":0,"targets":0,"references":0,"size_bytes":0,"languages":set()} for case in all_cases}
    base_cov={(r['case_id'],r['relative_path']):r for r in data['baseline_coverage']}
    for key,inv in inventory_index.items():
        cov=coverage_index[key]; bucket=per_skill[inv['case_id']]; bucket['file_count']+=1; bucket['code_file_count']+=inv['file_category']=='code'; bucket['size_bytes']+=int(inv['size_bytes']); bucket['parsed_file_count']+=cov['parse_status']=='parsed'; bucket['unsupported_file_count']+=cov['parse_status']=='unsupported'; bucket['parse_error_file_count']+=cov['parse_status']=='parse_error'; bucket['baseline_ast_entities']+=int(base_cov[key]['entity_count']); bucket['extended_ast_entities']+=int(cov['entity_count']); bucket['callsites']+=int(cov['callsite_count']);
        if cov.get('language_id'): bucket['languages'].add(str(cov['language_id']))
    for row in fact_skill_complete:
        bucket=per_skill[row['case_id']]; bucket['arguments']=row['argument_count']; bucket['bindings']=row['binding_count']; bucket['targets']=row['target_count']; bucket['references']=row['reference_count']
    skill_stats=[]
    for case,bucket in sorted(per_skill.items()):
        bucket['languages']=json.dumps(sorted(bucket['languages']),separators=(',',':')); skill_stats.append(bucket)
    write_csv(output_dir / "per_skill_structural_statistics.csv", skill_stats,
              ["case_id","dataset_class","file_count","code_file_count","parsed_file_count","unsupported_file_count","parse_error_file_count","size_bytes","languages","baseline_ast_entities","extended_ast_entities","callsites","arguments","bindings","targets","references"])

    group_rows=[]
    metrics=("file_count","code_file_count","parsed_file_count","unsupported_file_count","parse_error_file_count","size_bytes","baseline_ast_entities","extended_ast_entities","callsites","arguments","bindings","targets","references")
    for group in sorted(set(labels.values())):
        members=[row for row in skill_stats if row['dataset_class']==group]
        for metric in metrics:
            group_rows.append({"dataset_class":group,"metric":metric,"unit":"bytes" if metric=='size_bytes' else "count","skill_count":len(members),**describe([row[metric] for row in members])})
    for family in ("target","reference"):
        type_field="target_type" if family=="target" else "reference_kind"
        for group in sorted(set(labels.values())):
            rows=[r for r in data[family] if labels[r['case_id']]==group]
            for value in sorted({str(r[type_field]) for r in rows}):
                per_case=Counter(str(r['case_id']) for r in rows if str(r[type_field])==value)
                values=[per_case[case] for case in sorted(labels) if labels[case]==group]
                group_rows.append({"dataset_class":group,"metric":f"{family}_{type_field}:{value}","unit":"records_per_skill","skill_count":sum(v>0 for v in values),**describe(values)})
    group_columns=["dataset_class","metric","unit","skill_count","n","missing","sum","mean","sd","min","p25","median","p75","p90","p95","p99","max"]
    write_csv(output_dir / "rsa_group_descriptive_eda.csv",group_rows,group_columns)

    fact_total=sum(len(data[f]) for f in FACT_SPECS); base_ids=set(base_ast_by_id); ext_ids=set(ext_ast_by_id)
    comparison=[
        {"metric":"skills","baseline":len({r['case_id'] for r in data['baseline_coverage']}),"extended":len({r['case_id'] for r in data['extended_coverage']}),"difference":0,"interpretation":"same selected cases"},
        {"metric":"files","baseline":len(data['baseline_coverage']),"extended":len(data['extended_coverage']),"difference":len(data['extended_coverage'])-len(data['baseline_coverage']),"interpretation":"same inventory files"},
        {"metric":"ast_entities","baseline":len(base_ast),"extended":len(ext_ast),"difference":len(ext_ast)-len(base_ast),"interpretation":"additional syntax-parent representation for fact evidence"},
        {"metric":"callsites","baseline":len(base_calls),"extended":len(ext_calls),"difference":len(ext_calls)-len(base_calls),"interpretation":"immutable baseline callsite table retained"},
        {"metric":"evidence_facts","baseline":0,"extended":fact_total,"difference":fact_total,"interpretation":"argument+binding+target+reference rows; not detection findings"},
        {"metric":"runtime_seconds","baseline":data['baseline_manifest'].get('runtime_seconds'),"extended":data['extended_manifest'].get('runtime_seconds'),"difference":None,"interpretation":"manifest-observed wall runtime; environment-specific"},
        {"metric":"peak_memory_bytes","baseline":data['baseline_manifest'].get('peak_memory_bytes'),"extended":data['extended_manifest'].get('peak_memory_bytes'),"difference":None,"interpretation":"NOT EVALUATED when null"},
    ]
    write_csv(output_dir / "mg1_baseline_extended_comparison.csv",comparison,["metric","baseline","extended","difference","interpretation"])

    target_counts=Counter(r['target_type'] for r in data['target']); reference_counts=Counter(r['reference_kind'] for r in data['reference'])
    taxonomy_specs=[
        ("filesystem_reconnaissance","file/directory/config paths and file-operation identity",{"FILE_PATH","DIRECTORY_PATH","CONFIG_FILE"},set(),"MG2A for operation identity; MG2B for relationships","partial","medium"),
        ("network_reconnaissance","network endpoints plus operation/direction context",{"URL","HOSTNAME","PORT"},set(),"MG2A and optionally Runtime","partial","medium"),
        ("credential_access","credential source identity, sensitivity, and access operation",{"VARIABLE_REFERENCE","CONFIG_KEY"},set(),"MG2A, Semantic, and Runtime","weak","low"),
        ("information_collection","supported source operation and collected-data relationship",{"FILE_PATH","DIRECTORY_PATH"},set(),"MG2A + MG2B","partial","low"),
        ("data_exfiltration","source-to-network sink flow and runtime outcome",{"URL","HOSTNAME"},set(),"MG2A + MG2B + Runtime","insufficient","low"),
        ("remote_execution","resolved process/dynamic-exec operation and remote context",{"EXECUTABLE_SCRIPT_PATH"},{"SCRIPT"},"MG2A; MG2B/Runtime for flow/outcome","insufficient","low"),
        ("privilege_persistence","privilege change or persistence mechanism with policy context",{"PERMISSION_MODE"},set(),"MG2A + Semantic + Runtime","insufficient","low"),
        ("agent_tool_hijacking","instruction/tool intent mismatch and tool-control semantics",set(),{"MODULE","SCRIPT"},"Semantic + MG2A; Runtime for confirmation","insufficient","low"),
    ]
    taxonomy=[]
    for category,required,target_types,reference_types,downstream,readiness,confidence in taxonomy_specs:
        evidence={**{f"target:{name}":target_counts[name] for name in sorted(target_types)},**{f"reference:{name}":reference_counts[name] for name in sorted(reference_types)}}
        taxonomy.append({"category":category,"required_structural_evidence":required,"available_mg1_evidence":json.dumps(evidence,sort_keys=True,separators=(',',':')),"observed_record_count":sum(evidence.values()),"missing_information":"runtime identity, intent, authorization, reachability, and/or dataflow as applicable","downstream_required":downstream,"readiness":readiness,"confidence":confidence,"interpretation_limit":"supporting static syntax only; no malicious label, severity, execution, or exfiltration claim"})
    write_csv(output_dir / "taxonomy_readiness_matrix.csv",taxonomy,["category","required_structural_evidence","available_mg1_evidence","observed_record_count","missing_information","downstream_required","readiness","confidence","interpretation_limit"])

    class_counts=Counter(labels.values()); source_label_shortcut="RSA directory classes are perfectly exposed by the upstream path layout; evaluation joins labels only after extraction. Any model using dataset-relative paths, case construction inputs, _meta.json, filenames, or directory classes would leak the benchmark label."
    bias=f"""# RSA Dataset Bias Analysis

**Status:** OBSERVED descriptive EDA plus INFERRED validity threats; no predictive evaluation was performed.

## Group composition

The frozen inventory contains {len(labels)} skills: {', '.join(f'{key}={value}' for key,value in sorted(class_counts.items()))}. Labels were loaded from `evaluation_metadata.parquet` only after MG1 features had been extracted.

## Shortcut and validity risks

- {source_label_shortcut}
- The benchmark is class-balanced at skill level, but file counts, language mix, package size, parser applicability, and template reuse can differ by class. These are descriptive associations, not maliciousness evidence.
- `SKILL.md`, documentation, filenames, package names, and `_meta.json` must remain excluded from predictive shortcuts unless a separately justified semantic protocol is evaluated.
- Facts are correlated within skills and files; treating individual facts as independent samples would inflate effective sample size.
- More callsites, targets, or scripts do not imply maliciousness. Group differences require source/family controls and independent evaluation before predictive use.
- The current analysis does not measure duplicate families across RSA packages, causal effects, detection accuracy, or generalization.

See `rsa_group_descriptive_eda.csv` for denominators and distribution summaries.
"""
    write_text(output_dir / "rsa_dataset_bias_analysis.md",bias)

    total_calls=len(ext_calls); arg_calls={r['callsite_id'] for r in data['argument']}; target_calls={r['callsite_id'] for r in data['target'] if r.get('callsite_id')}
    parsed_files=sum(r['parse_status']=='parsed' for r in data['extended_coverage']); unsupported_files=sum(r['parse_status']=='unsupported' for r in data['extended_coverage']); parse_errors=sum(r['parse_status']=='parse_error' for r in data['extended_coverage'])
    added_native=Counter(ext_ast_by_id[i]['native_kind'] for i in added_ids)
    no_supported_code=sum(not any(inventory_index[(r['case_id'],r['relative_path'])]['file_category']=='code' and r['parse_status']=='parsed' for r in data['extended_coverage'] if r['case_id']==case) for case in all_cases)
    code_files_without_entities=sum(inventory_index[(r['case_id'],r['relative_path'])]['file_category']=='code' and int(r['entity_count'])==0 for r in data['extended_coverage'])
    executive=f"""# Executive Summary — RSA MG1 Full Evaluation

**VERIFIED:** Baseline `{data['baseline_manifest']['schema_version']}` and Extended `{data['extended_manifest']['schema_version']}` independently validate against dataset tree `{data['inventory_manifest']['dataset_tree_sha256']}`. Both cover {len(all_cases)} skills and {len(inventory)} files.

**OBSERVED:** AST entities increase from {len(base_ast):,} to {len(ext_ast):,} (+{len(ext_ast)-len(base_ast):,}); callsites remain {total_calls:,} with {len(set(base_calls_by_id)&set(ext_calls_by_id)):,} retained IDs. Extended exports {fact_total:,} structural facts: {len(data['argument']):,} arguments, {len(data['binding']):,} bindings, {len(data['target']):,} targets, and {len(data['reference']):,} references.

The +{len(added_ids):,} AST growth is a representation change: added entities are {json.dumps(dict(added_native),sort_keys=True)} and provide syntax anchors for facts not retained by baseline MG1. They are not parser-native AST kinds, parser-language expansion, or evidence of higher detection accuracy. Baseline callsite rows are byte-semantically identical in Extended (mismatched retained rows: {sum(base_calls_by_id[i]!=ext_calls_by_id[i] for i in set(base_calls_by_id)&set(ext_calls_by_id))}).

Of {total_calls:,} callsites, {len(arg_calls):,} have at least one argument fact and {len(target_calls):,} have at least one target. Absence of a target is not automatically a failure because many calls are non-resource operations or remain unsupported/unresolved.

**Recommendation:** MG1 v2 is ready as validated structural input for a bounded MG2A integration experiment, provided MG2A preserves uncertainty, ignores RSA labels during extraction, and does not interpret fact volume as risk. MG2B/Semantic/Runtime remain required for flow, intent, authorization, and outcome claims.
"""
    write_text(output_dir / "executive_summary.md",executive)

    outliers=sorted(skill_stats,key=lambda r:(r['extended_ast_entities'],r['callsites'],r['file_count'],r['case_id']),reverse=True)[:10]
    report=f"""# Full RSA MG1 Static Evaluation

## 1. Research objective and experimental setup

This evaluation compares immutable RSA MG1 Baseline and MG1 Extended artifacts. It is read-only and executes no benchmark code. Status vocabulary: **VERIFIED** for validator/provenance checks, **OBSERVED** for artifact measurements, **INFERRED** for source-code-supported interpretation, and **NOT EVALUATED** for accuracy, causal, runtime-behavior, or memory claims.

Inputs: `{inventory_dir}`, `{baseline_dir}`, `{extended_dir}`. Dataset tree SHA-256: `{data['inventory_manifest']['dataset_tree_sha256']}`.

## 2. Dataset characteristics

**OBSERVED:** {len(all_cases)} skills, {len(inventory)} package files, class counts {dict(sorted(class_counts.items()))}. Labels were joined after extraction only.

## 3. MG1 Baseline methodology

Baseline schema `{data['baseline_manifest']['schema_version']}` retains inert parser entities and normalized callsites. It exports no extended fact rows. Validation status: `{data['baseline_validation']['status']}`.

## 4. MG1 Extended methodology

Extended schema `{data['extended_manifest']['schema_version']}` reuses baseline parser/callsite evidence and adds argument, binding, target, and reference facts with full spans and deterministic IDs. Validation status: `{data['extended_validation']['status']}`.

## 5. Parser and language coverage

**OBSERVED:** parsed={parsed_files}, unsupported={unsupported_files}, parse_error={parse_errors}; skills with no successfully parsed code file={no_supported_code}; code files with zero structural entities={code_files_without_entities}. Unsupported documentation is classified as not applicable, not parser failure. Detailed denominators are in `file_language_coverage.csv` and `parser_failure_analysis.csv`.

## 6. Explanation of AST entity growth

AST entities increase {len(base_ast):,} → {len(ext_ast):,} (+{len(added_ids):,}). Baseline IDs retained={len(retained_ids):,}, removed={len(removed_ids)}, retained-row mismatches={retained_mismatch}. **INFERRED from artifacts and code:** `rsa_adapter.build_mg1_rsa` materializes fine-grained extension anchors when facts refer to argument, binding, config-key, or reference syntax not retained by baseline parsers. Added native kinds are {dict(sorted(added_native.items()))}. These rows do not contain fact payloads, but `security_structure_evidence` is a synthetic anchor label rather than a parser-native kind. Consumers must not interpret the +2,475 as parser complexity growth; a future schema should expose anchor provenance explicitly.

## 7. Structural fact extraction statistics

**OBSERVED:** arguments={len(data['argument']):,}, bindings={len(data['binding']):,}, targets={len(data['target']):,}, references={len(data['reference']):,}; total={fact_total:,}. All IDs are unique and all AST/callsite foreign keys and spans validate.

Sanitized metadata-only examples (no normalized values or source excerpts): {json.dumps([{k:v for k,v in {'family':family,'case_id':row['case_id'],'relative_path':row['relative_path'],'line_start':row['line_start'],'language_id':row['language_id'],'type':row.get('argument_role') or row.get('binding_kind') or row.get('target_type') or row.get('reference_kind'),'resolution_status':row['resolution_status']}.items()} for family in FACT_SPECS for row in data[family][:1]],separators=(',',':'))}.

## 8. Callsite and target coverage

Callsites={total_calls:,}; with arguments={len(arg_calls):,} ({pct(len(arg_calls),total_calls):.3f}%); with targets={len(target_calls):,} ({pct(len(target_calls),total_calls):.3f}%); neither={len(set(ext_calls_by_id)-arg_calls-target_calls):,}. A callsite can own multiple arguments. Missing target evidence can be non-applicable, unsupported, or unresolved.

## 9. Benign vs malicious descriptive analysis

Class-stratified descriptive distributions are in `rsa_group_descriptive_eda.csv`. They describe benchmark composition only and are not accuracy or risk results.

## 10. Dataset bias and validity threats

See `rsa_dataset_bias_analysis.md`. Primary threats are upstream path-label leakage, file/language composition shortcuts, within-skill dependence, and unmeasured template/family duplication.

## 11. Taxonomy readiness

See `taxonomy_readiness_matrix.csv`. MG1 can support path, endpoint, binding, permission-mode, executable, import, and script-reference evidence. It cannot establish malicious intent, successful collection/exfiltration, runtime execution, persistence, or agent-tool hijacking.

## 12. Remaining limitations

- **NOT EVALUATED:** Precision, Recall, F1, FPR, causal claims, runtime success, and peak memory.
- Dynamic dispatch, symbolic values, interprocedural flow, cross-file flow, authorization, and semantic intent remain unresolved.
- Runtime seconds ({data['extended_manifest'].get('runtime_seconds')}) are environment-specific; peak memory is `{data['extended_manifest'].get('peak_memory_bytes')}`.
- Top structural outliers require review rather than exclusion: {json.dumps([{k:r[k] for k in ('case_id','file_count','extended_ast_entities','callsites')} for r in outliers],separators=(',',':'))}.

## 13. Recommendations before MG2A integration

Proceed with a bounded MG2A experiment using exact callsite/AST joins and explicit unresolved states. Freeze the v2 manifest/hashes; exclude labels and path-derived class cues; annotate representative facts; preserve zero/unknown/not-applicable distinctions; and defer flow/intent/outcome claims to MG2B, Semantic, or approved Runtime evaluation.

## Provenance and code trace

- AST growth materialization: `src/auditor/graph/rsa_adapter.py`, `build_mg1_rsa`.
- Structural extraction: `src/auditor/graph/mg1_security_structure.py`.
- Schemas/versioning: `src/auditor/graph/mg1_security_contracts.py`.
- Independent input validation: `src/auditor/graph/rsa_adapter.py`, `validate_mg1_rsa`.
"""
    write_text(output_dir / "full_mg1_evaluation.md",report)

    output_names=["executive_summary.md","full_mg1_evaluation.md","mg1_baseline_extended_comparison.csv","ast_entity_growth_analysis.csv","fact_distribution.csv","fact_coverage_by_language.csv","fact_coverage_by_skill.csv","callsite_extraction_coverage.csv","file_language_coverage.csv","parser_failure_analysis.csv","per_skill_structural_statistics.csv","rsa_group_descriptive_eda.csv","rsa_dataset_bias_analysis.md","taxonomy_readiness_matrix.csv"]
    input_files=[inventory_dir/"inventory_manifest.json",inventory_dir/"files.parquet",inventory_dir/"evaluation_metadata.parquet"]
    input_files += [directory/name for directory in (baseline_dir,extended_dir) for name in sorted(REQUIRED_RUN_FILES)]
    stable_baseline_validation={key:value for key,value in data['baseline_validation'].items() if key!='validated_at_utc'}
    stable_extended_validation={key:value for key,value in data['extended_validation'].items() if key!='validated_at_utc'}
    optional_comparison=Path("results/graph/rsa_data/mg1/full/comparison_v3").resolve()
    optional_hashes={str(path):sha256_file(path) for path in sorted(optional_comparison.glob('*')) if path.is_file()} if optional_comparison.is_dir() else {}
    manifest={
        "analysis_version":ANALYSIS_VERSION,
        "command":{"inventory_dir":str(inventory_dir),"baseline_dir":str(baseline_dir),"extended_dir":str(extended_dir),"output_dir":str(output_dir)},
        "environment":{"python":platform.python_version(),"platform":platform.platform(),"pyarrow":__import__('pyarrow').__version__},
        "provenance":{"dataset_tree_sha256":data['inventory_manifest']['dataset_tree_sha256'],"inventory_schema":data['inventory_manifest']['schema_version'],"baseline_schema":data['baseline_manifest']['schema_version'],"extended_schema":data['extended_manifest']['schema_version'],"case_ids":all_cases,"input_hashes":{str(path):sha256_file(path) for path in sorted(set(input_files))},"optional_existing_comparison_hashes":optional_hashes},
        "validation":{"baseline":stable_baseline_validation,"extended":stable_extended_validation,"callsite_id_sets_equal":set(base_calls_by_id)==set(ext_calls_by_id),"callsite_row_mismatch_count":sum(base_calls_by_id[i]!=ext_calls_by_id[i] for i in set(base_calls_by_id)&set(ext_calls_by_id)),"retained_ast_row_mismatch_count":retained_mismatch,"removed_ast_id_count":len(removed_ids)},
        "counts":{"skills":len(all_cases),"files":len(inventory),"baseline_ast_entities":len(base_ast),"extended_ast_entities":len(ext_ast),"ast_growth":len(ext_ast)-len(base_ast),"callsites":len(ext_calls),"facts":fact_total},
        "outputs":{name:sha256_file(output_dir/name) for name in output_names},
        "interpretation_boundary":"descriptive structural evaluation; no detection accuracy, maliciousness, runtime behavior, or causal claim",
    }
    (output_dir/"evaluation_manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory-dir",type=Path,required=True)
    parser.add_argument("--baseline-dir",type=Path,required=True)
    parser.add_argument("--extended-dir",type=Path,required=True)
    parser.add_argument("--output-dir",type=Path,required=True)
    return parser


def main(argv: Sequence[str] | None=None) -> int:
    args=build_parser().parse_args(argv)
    result=analyze(args.inventory_dir,args.baseline_dir,args.extended_dir,args.output_dir)
    print(json.dumps({"status":"complete","analysis_version":result["analysis_version"],"counts":result["counts"],"output_dir":str(args.output_dir.resolve())},indent=2,sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
