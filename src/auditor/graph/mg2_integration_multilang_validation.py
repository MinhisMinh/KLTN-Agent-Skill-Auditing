"""Independent integrity validator for MG2 multilingual integration v2."""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .contracts import EDGE_SCHEMA, NODE_SCHEMA, EdgeType, versioned_stable_id
from .mg2_integration_multilang_contracts import (
    FORBIDDEN_FIELDS,
    LANGUAGE_COVERAGE_COLUMNS,
    MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION,
    MG3_MULTILANG_INPUT_INTERFACE_VERSION,
    ORIGIN_MULTILANG_V2,
    ORIGIN_PYTHON_V1,
    PYTHON_AST_MAPPING_SCHEMA,
    UNIFIED_EVIDENCE_SCHEMA,
    UNIFIED_FLOW_SCHEMA,
    UNIFIED_OPERATION_SCHEMA,
    UNIFIED_POLICY_SCHEMA,
)
from .mg2_integration_multilang_builder import OUTPUT_REPORTS, OUTPUT_TABLES, validate_source_chain
from .p1_adapter import sha256_file


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict): raise ValueError(f"{path.name} must contain an object")
    return value


def _forbidden_count(value: Any) -> int:
    if isinstance(value, dict):
        return sum(int(str(key).casefold() in FORBIDDEN_FIELDS) + _forbidden_count(item) for key, item in value.items())
    if isinstance(value, list): return sum(_forbidden_count(item) for item in value)
    return 0


class _Checks:
    def __init__(self) -> None:
        self.values: dict[str, dict[str, Any]] = {}

    def add(self, name: str, errors: list[str], samples: list[Any] | None = None) -> None:
        self.values[name] = {
            "status": "valid" if not errors else "invalid", "error_count": len(errors),
            "errors": errors, "samples": (samples or [])[:10],
        }


def _read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle: return list(csv.DictReader(handle))


def _selected(manifest: dict[str, Any]) -> set[str] | None:
    values = manifest.get("selection", {}).get("case_ids")
    return None if values is None else {str(value) for value in values}


def _source_paths(manifest: dict[str, Any]) -> dict[str, Path | None]:
    inputs = manifest["input_directories"]
    return {
        key: (Path(str(value)).expanduser().resolve() if value else None)
        for key, value in inputs.items()
    }


def _ids(path: Path, field: str, selected: set[str] | None = None) -> list[str]:
    result: list[str] = []
    columns = [field] + (["case_id"] if selected is not None else [])
    for batch in pq.ParquetFile(path).iter_batches(batch_size=65536, columns=columns):
        for row in batch.to_pylist():
            if selected is None or row["case_id"] in selected: result.append(str(row[field]))
    return result


def validate_mg2_integration_multilang(
    integration_dir: Path, *, mg1_multilang_dir: Path | None = None,
    mg2a_multilang_dir: Path | None = None, mg2b_multilang_dir: Path | None = None,
    mg2a_v1_dir: Path | None = None, mg2b_v1_dir: Path | None = None,
    mg2c_v1_dir: Path | None = None, revalidate_sources: bool = True,
    require_stored_validation: bool = True,
) -> dict[str, Any]:
    integration_dir = integration_dir.expanduser().resolve()
    required = [*OUTPUT_TABLES, *OUTPUT_REPORTS, "integration_manifest.json"]
    if require_stored_validation: required.append("integration_validation.json")
    missing = [name for name in required if not (integration_dir / name).is_file()]
    if missing: raise FileNotFoundError("missing integration artifacts: " + ", ".join(missing))
    checks = _Checks()
    manifest = _json(integration_dir / "integration_manifest.json")
    checks.add("01_schema_version", [] if manifest.get("schema_version") == MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION else ["unsupported integration schema"])
    checks.add("02_required_files", [])
    paths = _source_paths(manifest)
    overrides = {
        "mg1_multilang": mg1_multilang_dir, "mg2a_multilang": mg2a_multilang_dir,
        "mg2b_multilang": mg2b_multilang_dir, "mg2a_python_v1": mg2a_v1_dir,
        "mg2b_python_v1": mg2b_v1_dir, "mg2c_python_v1": mg2c_v1_dir,
    }
    path_errors = []
    for key, override in overrides.items():
        if override is not None and Path(override).expanduser().resolve() != paths.get(key):
            path_errors.append(f"override path differs from manifest: {key}")
    checks.add("03_input_artifact_provenance", path_errors)
    hash_errors: list[str] = []
    for group in ("input_manifests", "input_tables"):
        for name, metadata in manifest.get(group, {}).items():
            path = Path(str(metadata.get("path", ""))).expanduser().resolve()
            if not path.is_file() or sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"):
                hash_errors.append(f"{group}.{name}")
    for name, metadata in manifest.get("output_artifacts", {}).items():
        path = integration_dir / name
        if not path.is_file() or sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"):
            hash_errors.append(f"output_artifacts.{name}")
    checks.add("04_input_output_hashes", hash_errors, hash_errors)
    if revalidate_sources and not path_errors and not hash_errors:
        try:
            source_validation = validate_source_chain(
                mg1_multilang_dir=paths["mg1_multilang"], mg2a_multilang_dir=paths["mg2a_multilang"],
                mg2b_multilang_dir=paths["mg2b_multilang"], mg2a_v1_dir=paths["mg2a_python_v1"],
                mg2b_v1_dir=paths["mg2b_python_v1"], mg2c_v1_dir=paths.get("mg2c_python_v1"),
            )
            checks.add("05_independent_source_validation", [])
        except (FileNotFoundError, KeyError, ValueError) as exc:
            source_validation = None; checks.add("05_independent_source_validation", [f"{type(exc).__name__}: {exc}"])
    else:
        source_validation = None
        checks.add("05_independent_source_validation", [] if not revalidate_sources else ["skipped because provenance/hash checks failed"])

    schema_expectations = {
        "graph_nodes.parquet": NODE_SCHEMA, "graph_edges.parquet": EDGE_SCHEMA,
        "python_ast_id_mapping.parquet": PYTHON_AST_MAPPING_SCHEMA,
        "unified_operations.parquet": UNIFIED_OPERATION_SCHEMA,
        "unified_flows.parquet": UNIFIED_FLOW_SCHEMA,
        "unified_flow_evidence.parquet": UNIFIED_EVIDENCE_SCHEMA,
        "unified_policy_annotations.parquet": UNIFIED_POLICY_SCHEMA,
    }
    schema_errors = [name for name, schema in schema_expectations.items() if pq.ParquetFile(integration_dir / name).schema_arrow != schema]
    checks.add("06_output_schemas", schema_errors, schema_errors)
    operations = pq.read_table(integration_dir / "unified_operations.parquet").to_pylist()
    flows = pq.read_table(integration_dir / "unified_flows.parquet").to_pylist()
    evidence = pq.read_table(integration_dir / "unified_flow_evidence.parquet").to_pylist()
    policies = pq.read_table(integration_dir / "unified_policy_annotations.parquet").to_pylist()
    nodes = pq.read_table(integration_dir / "graph_nodes.parquet").to_pylist()
    edges = pq.read_table(integration_dir / "graph_edges.parquet").to_pylist()
    mappings = pq.read_table(integration_dir / "python_ast_id_mapping.parquet").to_pylist()
    selected = _selected(manifest)

    node_ids = [str(row["node_id"]) for row in nodes]
    node_dups = len(node_ids) - len(set(node_ids)); base_node_overlap: list[str] = []
    delta_node_set = set(node_ids)
    needed_ast = {str(row["ast_entity_id"]): str(row["case_id"]) for row in operations}
    found_ast: dict[str, str] = {}
    if paths.get("mg1_multilang") and (paths["mg1_multilang"] / "graph_nodes.parquet").is_file():
        for batch in pq.ParquetFile(paths["mg1_multilang"] / "graph_nodes.parquet").iter_batches(batch_size=65536, columns=["node_id", "case_id", "node_type"]):
            for row in batch.to_pylist():
                identifier = str(row["node_id"])
                if identifier in delta_node_set: base_node_overlap.append(identifier)
                if identifier in needed_ast and row["node_type"] == "ASTEntity": found_ast[identifier] = str(row["case_id"])
    checks.add("07_unique_node_ids", ([f"duplicate delta node IDs: {node_dups}"] if node_dups else []) + ([f"base/delta node overlaps: {len(base_node_overlap)}"] if base_node_overlap else []), base_node_overlap)

    edge_ids = [str(row["edge_id"]) for row in edges]; edge_dups = len(edge_ids) - len(set(edge_ids)); base_edge_overlap: list[str] = []
    delta_edge_set = set(edge_ids)
    if paths.get("mg1_multilang") and (paths["mg1_multilang"] / "graph_edges.parquet").is_file():
        for batch in pq.ParquetFile(paths["mg1_multilang"] / "graph_edges.parquet").iter_batches(batch_size=65536, columns=["edge_id"]):
            for identifier in batch.column(0).to_pylist():
                if str(identifier) in delta_edge_set: base_edge_overlap.append(str(identifier))
    checks.add("08_unique_edge_ids", ([f"duplicate delta edge IDs: {edge_dups}"] if edge_dups else []) + ([f"base/delta edge overlaps: {len(base_edge_overlap)}"] if base_edge_overlap else []), base_edge_overlap)

    delta_case = {str(row["node_id"]): str(row["case_id"]) for row in nodes}
    endpoint_errors: list[str] = []; cross_case: list[str] = []
    for row in edges:
        source = str(row["source_node_id"]); target = str(row["target_node_id"])
        source_case = delta_case.get(source, found_ast.get(source)); target_case = delta_case.get(target, found_ast.get(target))
        if source_case is None or target_case is None: endpoint_errors.append(str(row["edge_id"]))
        elif source_case != row["case_id"] or target_case != row["case_id"]: cross_case.append(str(row["edge_id"]))
    checks.add("09_edge_endpoint_existence", [f"orphan delta edges: {len(endpoint_errors)}"] if endpoint_errors else [], endpoint_errors)
    checks.add("10_case_isolation", [f"cross-case delta edges: {len(cross_case)}"] if cross_case else [], cross_case)

    missing_ast = [row["operation_id"] for row in operations if found_ast.get(str(row["ast_entity_id"])) != row["case_id"]]
    mapping_by_op = {str(row["operation_id"]): row for row in mappings}
    bad_mapping = [row["operation_id"] for row in operations if row["language_id"] == "python" and (
        str(row["operation_id"]) not in mapping_by_op or mapping_by_op[str(row["operation_id"])]["mapped_ast_entity_id"] != row["ast_entity_id"]
        or mapping_by_op[str(row["operation_id"])]["source_ast_entity_id"] != row["source_ast_entity_id"]
    )]
    checks.add("11_operation_ast_linkage", ([f"missing/wrong AST endpoints: {len(missing_ast)}"] if missing_ast else []) + ([f"invalid Python mappings: {len(bad_mapping)}"] if bad_mapping else []), missing_ast + bad_mapping)

    operation_by_id = {str(row["operation_id"]): row for row in operations}
    bad_flow_links: list[str] = []
    for row in flows:
        source = operation_by_id.get(str(row["source_operation_id"])); sink = operation_by_id.get(str(row["sink_operation_id"]))
        if source is None or sink is None or not (source["case_id"] == sink["case_id"] == row["case_id"] and source["language_id"] == sink["language_id"] == row["language_id"]):
            bad_flow_links.append(str(row["flow_id"]))
    checks.add("12_flow_operation_linkage", [f"invalid flow endpoints: {len(bad_flow_links)}"] if bad_flow_links else [], bad_flow_links)

    evidence_by_flow: dict[str, list[dict[str, Any]]] = defaultdict(list)
    evidence_ids = [str(row["evidence_id"]) for row in evidence]
    for row in evidence: evidence_by_flow[str(row["flow_id"])].append(row)
    bad_evidence: list[str] = []
    for row in flows:
        ordered = json.loads(str(row["ordered_evidence_ids"])); actual = sorted(evidence_by_flow[str(row["flow_id"])], key=lambda item: int(item["step_index"]))
        if ordered != [str(item["evidence_id"]) for item in actual] or any(not str(item["evidence_ref"]).strip() for item in actual): bad_evidence.append(str(row["flow_id"]))
    orphan_evidence = [row["evidence_id"] for row in evidence if str(row["flow_id"]) not in {str(flow["flow_id"]) for flow in flows}]
    evidence_errors = ([] if len(evidence_ids) == len(set(evidence_ids)) else ["duplicate evidence IDs"]) + ([f"invalid flow evidence groups: {len(bad_evidence)}"] if bad_evidence else []) + ([f"orphan evidence: {len(orphan_evidence)}"] if orphan_evidence else [])
    checks.add("13_evidence_integrity", evidence_errors, bad_evidence + orphan_evidence)

    language_errors: list[str] = []
    for row in operations:
        if (row["origin_artifact"] == ORIGIN_PYTHON_V1) != (row["language_id"] == "python"): language_errors.append(str(row["operation_id"]))
    for row in flows:
        if (row["origin_artifact"] == ORIGIN_PYTHON_V1) != (row["language_id"] == "python"): language_errors.append(str(row["flow_id"]))
    checks.add("14_language_partition", [f"origin/language mismatches: {len(language_errors)}"] if language_errors else [], language_errors)

    accounting = _json(integration_dir / "merge_accounting.json")
    reconciliation_errors = []
    equations = [
        (accounting["python_v1_operation_count"] + accounting["non_python_v2_operation_count"] - accounting["exact_duplicate_operation_count"], len(operations), "operations"),
        (accounting["python_v1_flow_count"] + accounting["non_python_v2_flow_count"] - accounting["exact_duplicate_flow_count"], len(flows), "flows"),
    ]
    for expected, observed, label in equations:
        if expected != observed: reconciliation_errors.append(f"{label}: expected {expected}, observed {observed}")
    if accounting["conflicting_duplicate_operation_count"] or accounting["conflicting_duplicate_flow_count"] or accounting["rejected_record_count"] or accounting["quarantined_record_count"]:
        reconciliation_errors.append("conflicting/rejected/quarantined records are nonzero")
    checks.add("15_merge_count_reconciliation", reconciliation_errors)

    preservation_errors: list[str] = []
    if not hash_errors:
        source_specs = [
            (paths["mg2a_python_v1"] / "operations.parquet", "operation_id", {str(r["operation_id"]) for r in operations if r["origin_artifact"] == ORIGIN_PYTHON_V1}, "Python operations"),
            (paths["mg2a_multilang"] / "operations.parquet", "operation_id", {str(r["operation_id"]) for r in operations if r["origin_artifact"] == ORIGIN_MULTILANG_V2}, "non-Python operations"),
            (paths["mg2b_python_v1"] / "dataflow_candidates.parquet", "flow_id", {str(r["flow_id"]) for r in flows if r["origin_artifact"] == ORIGIN_PYTHON_V1}, "Python flows"),
            (paths["mg2b_multilang"] / "flow_candidates.parquet", "flow_id", {str(r["flow_id"]) for r in flows if r["origin_artifact"] == ORIGIN_MULTILANG_V2}, "non-Python flows"),
        ]
        for path, field, observed, label in source_specs:
            expected = set(_ids(path, field, selected))
            if expected != observed: preservation_errors.append(f"{label} differ: missing={len(expected-observed)}, extra={len(observed-expected)}")
    checks.add("16_source_record_preservation", preservation_errors)

    status_errors: list[str] = []
    if not hash_errors:
        expected_status: Counter[str] = Counter()
        for path in (paths["mg2b_python_v1"] / "dataflow_candidates.parquet", paths["mg2b_multilang"] / "flow_candidates.parquet"):
            for batch in pq.ParquetFile(path).iter_batches(batch_size=65536, columns=["case_id", "flow_status"]):
                for row in batch.to_pylist():
                    if selected is None or row["case_id"] in selected: expected_status[str(row["flow_status"])] += 1
        observed_status = Counter(str(row["flow_analysis_status"]) for row in flows)
        if expected_status != observed_status: status_errors.append(f"expected {dict(expected_status)}, observed {dict(observed_status)}")
    checks.add("17_flow_status_preservation", status_errors)

    bad_policy = [row["assessment_id"] for row in policies if str(row["operation_id"]) not in operation_by_id or row["language_id"] != "python"]
    policy_mode = manifest.get("policy_coverage", {}).get("mode")
    dishonest_policy = []
    if policy_mode != "trusted_policy_loaded" and any(row["policy_coverage_status"] == "EVALUATED" for row in policies): dishonest_policy.append("policy rows claim evaluation without a trusted policy")
    unavailable = int(manifest.get("policy_coverage", {}).get("unavailable_operation_count", -1))
    evaluated = sum(row["policy_coverage_status"] == "EVALUATED" for row in policies)
    if unavailable != len(operations) - evaluated: dishonest_policy.append("unavailable policy count does not cover unevaluated operations")
    checks.add("18_policy_integrity_and_honesty", ([f"invalid policy references: {len(bad_policy)}"] if bad_policy else []) + dishonest_policy, bad_policy)

    forbidden = _forbidden_count(manifest) + _forbidden_count(operations) + _forbidden_count(flows) + _forbidden_count(policies)
    semantic_errors = [f"forbidden label/prediction fields: {forbidden}"] if forbidden else []
    for flag in ("contains_runtime_behavior", "contains_malicious_labels", "contains_predicted_risk_edges"):
        if manifest.get(flag) is not False: semantic_errors.append(f"manifest must declare {flag}=false")
    checks.add("19_no_forbidden_risk_or_label_fields", semantic_errors)

    identity_errors: list[str] = []
    expected_operation_order = sorted(operations, key=lambda row: (0 if row["origin_artifact"] == ORIGIN_PYTHON_V1 else 1, str(row["operation_id"])))
    expected_flow_order = sorted(flows, key=lambda row: (0 if row["origin_artifact"] == ORIGIN_PYTHON_V1 else 1, str(row["flow_id"])))
    if operations != expected_operation_order: identity_errors.append("operation ordering is not deterministic")
    if flows != expected_flow_order: identity_errors.append("flow ordering is not deterministic")
    for row in evidence:
        if row["origin_artifact"] == ORIGIN_PYTHON_V1:
            expected_id = versioned_stable_id(
                MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION, "python_v1_flow_evidence",
                flow_id=row["flow_id"], step_index=row["step_index"], evidence_ref=row["evidence_ref"],
            )
            if row["evidence_id"] != expected_id: identity_errors.append(f"invalid integration evidence ID: {row['evidence_id']}")
    checks.add("20_deterministic_identity_and_order", identity_errors, identity_errors)

    contract = _json(integration_dir / "mg3_multilang_input_contract.json")
    contract_errors = []
    if contract.get("interface_version") != MG3_MULTILANG_INPUT_INTERFACE_VERSION: contract_errors.append("wrong MG3 interface version")
    if contract.get("base_graph", {}).get("referenced_not_copied") is not True: contract_errors.append("base graph is not declared zero-copy")
    if contract.get("policy_semantics", {}).get("missing_annotation_means") != "not_evaluated_not_safe": contract_errors.append("missing-policy semantics are unsafe")
    checks.add("21_mg3_interface_contract", contract_errors)

    coverage = _read_csv(integration_dir / "language_coverage.csv")
    coverage_errors = []
    if coverage and tuple(coverage[0]) != LANGUAGE_COVERAGE_COLUMNS: coverage_errors.append("language coverage schema mismatch")
    if sum(int(row["operation_count"]) for row in coverage) != len(operations): coverage_errors.append("language operation total mismatch")
    if sum(int(row["flow_count"]) for row in coverage) != len(flows): coverage_errors.append("language flow total mismatch")
    checks.add("22_coverage_reconciliation", coverage_errors)

    if require_stored_validation:
        stored = _json(integration_dir / "integration_validation.json")
        stored_errors = [] if stored.get("status") == "valid" else ["stored validation is not valid"]
        checks.add("23_stored_validation", stored_errors)

    all_errors = [f"{name}: {error}" for name, check in checks.values.items() for error in check["errors"]]
    report = {
        "schema_version": MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION,
        "status": "valid" if not all_errors else "invalid", "check_count": len(checks.values),
        "checks": checks.values, "errors": all_errors,
        "operation_count": len(operations), "flow_count": len(flows), "evidence_count": len(evidence),
        "policy_record_count": len(policies), "delta_node_count": len(nodes), "delta_edge_count": len(edges),
        "operation_counts_by_language": dict(sorted(Counter(str(row["language_id"]) for row in operations).items())),
        "flow_counts_by_language": dict(sorted(Counter(str(row["language_id"]) for row in flows).items())),
        "flow_status_counts": dict(sorted(Counter(str(row["flow_analysis_status"]) for row in flows).items())),
        "flow_status_counts_by_origin": {
            origin: dict(sorted(Counter(
                str(row["flow_analysis_status"]) for row in flows if row["origin_artifact"] == origin
            ).items()))
            for origin in (ORIGIN_PYTHON_V1, ORIGIN_MULTILANG_V2)
        },
        "policy_status_counts": dict(sorted(Counter(str(row["policy_assessment_status"]) for row in policies).items())),
        "policy_coverage_counts": dict(sorted(Counter(str(row["policy_coverage_status"]) for row in policies).items())),
        "source_revalidation_performed": revalidate_sources,
    }
    if all_errors: raise ValueError("MG2 multilingual integration validation failed: " + "; ".join(all_errors[:20]))
    return report
