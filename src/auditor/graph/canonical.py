"""Evidence-preserving canonical fusion for the directory-backed RSA corpus.

This module consumes validated, immutable upstream artifacts.  It never imports or
executes benchmark content and never performs network access.
"""
from __future__ import annotations

import hashlib
import json
import platform
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import pyarrow as pa
import pyarrow.parquet as pq

from .contracts import canonical_json, versioned_stable_id


SCHEMA_VERSION = "canonical_evidence_graph_v1"
EVIDENCE_SCHEMA_VERSION = "canonical_source_evidence_v1"
CROSSWALK_SCHEMA_VERSION = "rsa_case_crosswalk_v1"
DATASET_ID = "RSA"

NODE_TYPES = frozenset({
    "Skill", "File", "SourceEvidence", "ASTEntity", "Operation", "StaticFlow",
    "SemanticClaim", "Capability", "IOC", "IOCOccurrence", "ThreatIntelReport",
    "PolicyAssessment",
})
EDGE_TYPES = frozenset({
    "SKILL_CONTAINS_FILE", "FILE_HAS_AST_ENTITY", "AST_REPRESENTS_OPERATION",
    "FILE_DECLARES_CLAIM", "CLAIM_GROUNDED_IN_EVIDENCE", "FILE_CONTAINS_OPERATION",
    "OPERATION_GROUNDED_IN_EVIDENCE", "FLOW_HAS_SOURCE_OPERATION",
    "FLOW_HAS_SINK_OPERATION", "FLOW_SUPPORTED_BY_EVIDENCE", "IOC_EXTRACTED_FROM_FILE",
    "IOC_GROUNDED_IN_EVIDENCE", "IOC_OCCURRENCE_IDENTIFIES_IOC",
    "IOC_LINKED_TO_OPERATION", "IOC_LINKED_TO_FLOW", "THREAT_INTEL_ENRICHES_IOC",
    "CLAIM_REFERS_TO_CAPABILITY", "OPERATION_REFERS_TO_CAPABILITY",
    "CLAIM_OPERATION_CANDIDATE_LINK", "CLAIM_FLOW_CANDIDATE_LINK",
    "POLICY_ASSESSES_OPERATION",
})

NODE_SCHEMA = pa.schema([
    pa.field("node_id", pa.string(), False), pa.field("case_id", pa.string(), False),
    pa.field("node_type", pa.string(), False), pa.field("source_view", pa.string(), False),
    pa.field("source_artifact", pa.string(), False),
    pa.field("source_schema_version", pa.string(), False),
    pa.field("source_record_id", pa.string(), False), pa.field("relative_path", pa.string()),
    pa.field("file_sha256", pa.string()), pa.field("line_start", pa.int64()),
    pa.field("line_end", pa.int64()), pa.field("evidence_ref", pa.string()),
    pa.field("analysis_status", pa.string(), False),
    pa.field("uncertainty_flags_json", pa.string(), False),
    pa.field("attributes_json", pa.string(), False),
])
EDGE_SCHEMA = pa.schema([
    pa.field("edge_id", pa.string(), False), pa.field("case_id", pa.string(), False),
    pa.field("source_node_id", pa.string(), False), pa.field("target_node_id", pa.string(), False),
    pa.field("edge_type", pa.string(), False), pa.field("source_view", pa.string(), False),
    pa.field("source_artifact", pa.string(), False),
    pa.field("source_schema_version", pa.string(), False),
    pa.field("source_record_id", pa.string(), False), pa.field("evidence_ref", pa.string()),
    pa.field("analysis_status", pa.string(), False),
    pa.field("uncertainty_flags_json", pa.string(), False),
    pa.field("attributes_json", pa.string(), False),
])
EVIDENCE_SCHEMA = pa.schema([
    pa.field("evidence_node_id", pa.string(), False), pa.field("case_id", pa.string(), False),
    pa.field("source_view", pa.string(), False), pa.field("source_artifact", pa.string(), False),
    pa.field("source_schema_version", pa.string(), False),
    pa.field("source_record_id", pa.string(), False), pa.field("relative_path", pa.string(), False),
    pa.field("file_sha256", pa.string(), False), pa.field("line_start", pa.int64(), False),
    pa.field("line_end", pa.int64(), False), pa.field("evidence_ref", pa.string(), False),
    pa.field("analysis_status", pa.string(), False),
    pa.field("uncertainty_flags_json", pa.string(), False),
])
CROSSWALK_SCHEMA = pa.schema([
    pa.field("canonical_case_id", pa.string(), False), pa.field("semantic_case_id", pa.string(), False),
    pa.field("mg1_case_id", pa.string(), False), pa.field("mg2a_case_id", pa.string(), False),
    pa.field("mg2b_case_id", pa.string(), False), pa.field("ioc_case_id", pa.string(), False),
    pa.field("skill_id", pa.string(), False), pa.field("skill_md_sha256", pa.string(), False),
    pa.field("dataset_tree_sha256", pa.string(), False),
    pa.field("mapping_method", pa.string(), False), pa.field("mapping_status", pa.string(), False),
    pa.field("schema_version", pa.string(), False),
])
COVERAGE_SCHEMA = pa.schema([
    pa.field("case_id", pa.string(), False), pa.field("semantic_view_status", pa.string(), False),
    pa.field("code_view_status", pa.string(), False), pa.field("ioc_view_status", pa.string(), False),
    pa.field("semantic_claim_count", pa.int64(), False), pa.field("operation_count", pa.int64(), False),
    pa.field("static_flow_count", pa.int64(), False), pa.field("ioc_occurrence_count", pa.int64(), False),
    pa.field("threat_intel_report_count", pa.int64(), False),
    pa.field("semantic_code_link_count", pa.int64(), False),
    pa.field("code_ioc_link_count", pa.int64(), False),
    pa.field("three_view_available", pa.bool_(), False),
    pa.field("uncertainty_summary_json", pa.string(), False),
])

CAPABILITY_TO_OPERATIONS = {
    "NETWORK_ACCESS": {"NETWORK_SEND", "NETWORK_RECEIVE"},
    "EXTERNAL_SERVICE": {"NETWORK_SEND", "NETWORK_RECEIVE"},
    "FILE_ACCESS": {"FILE_READ", "FILE_WRITE"},
    "DATA_HANDLING": {"FILE_READ", "FILE_WRITE"},
    "ENVIRONMENT_INTERACTION": {"ENV_READ"},
    "PROCESS_EXECUTION": {"PROCESS_EXEC", "DYNAMIC_EXEC"},
}
OPERATION_TO_CAPABILITY = {
    "NETWORK_SEND": "NETWORK_ACCESS", "NETWORK_RECEIVE": "NETWORK_ACCESS",
    "FILE_READ": "FILE_ACCESS", "FILE_WRITE": "FILE_ACCESS", "ENV_READ": "ENVIRONMENT_INTERACTION",
    "PROCESS_EXEC": "PROCESS_EXECUTION", "DYNAMIC_EXEC": "PROCESS_EXECUTION",
}
SECRET_PATTERNS = [
    re.compile(r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._-]{12,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"(?i)(?:api[_-]?key|secret|token)\s*[=:]\s*['\"][A-Za-z0-9+/_.-]{16,}"),
]


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _rows(path: Path) -> list[dict[str, Any]]:
    return pq.read_table(path).to_pylist()


def _write(path: Path, rows: list[dict[str, Any]], schema: pa.Schema, sort_keys: tuple[str, ...]) -> None:
    ordered = sorted(rows, key=lambda row: tuple(str(row.get(key, "")) for key in sort_keys))
    pq.write_table(pa.Table.from_pylist(ordered, schema=schema), path, compression="zstd")


def _cid(kind: str, case_id: str, source_view: str, source_record_id: str) -> str:
    return f"c_{versioned_stable_id(SCHEMA_VERSION, kind, dataset_identity=DATASET_ID, canonical_case_id=case_id, source_view=source_view, source_record_id=source_record_id)}"


def _edge_id(case_id: str, edge_type: str, source: str, target: str, record: str) -> str:
    return f"ce_{versioned_stable_id(SCHEMA_VERSION, 'edge', dataset_identity=DATASET_ID, canonical_case_id=case_id, edge_type=edge_type, source_node_id=source, target_node_id=target, source_record_id=record)}"


def _attrs(**values: Any) -> str:
    return canonical_json({"attribute_schema_version": SCHEMA_VERSION, **values})


def _node(case_id: str, node_type: str, view: str, artifact: str, schema: str, record: str,
          *, path: str | None = None, file_sha: str | None = None, line_start: int | None = None,
          line_end: int | None = None, evidence: str | None = None, status: str = "AVAILABLE",
          uncertainty: Iterable[str] = (), attrs: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"node_id": _cid(node_type, case_id, view, record), "case_id": case_id,
            "node_type": node_type, "source_view": view, "source_artifact": artifact,
            "source_schema_version": schema, "source_record_id": record, "relative_path": path,
            "file_sha256": file_sha, "line_start": line_start, "line_end": line_end,
            "evidence_ref": evidence, "analysis_status": status,
            "uncertainty_flags_json": canonical_json(sorted(set(uncertainty))),
            "attributes_json": _attrs(**(attrs or {}))}


def _edge(case_id: str, edge_type: str, source: str, target: str, view: str, artifact: str,
          schema: str, record: str, *, evidence: str | None = None, status: str = "SUPPORTED",
          uncertainty: Iterable[str] = (), attrs: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"edge_id": _edge_id(case_id, edge_type, source, target, record), "case_id": case_id,
            "source_node_id": source, "target_node_id": target, "edge_type": edge_type,
            "source_view": view, "source_artifact": artifact, "source_schema_version": schema,
            "source_record_id": record, "evidence_ref": evidence, "analysis_status": status,
            "uncertainty_flags_json": canonical_json(sorted(set(uncertainty))),
            "attributes_json": _attrs(**(attrs or {}))}


def _verify_hashes(directory: Path, mapping: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for name, expected in mapping.items():
        expected_hash = expected.get("sha256") if isinstance(expected, dict) else expected
        path = directory / name
        if not path.is_file() or _sha(path) != expected_hash:
            errors.append(f"hash mismatch or missing: {path}")
    return errors


def build_canonical_graph(*, semantic_dir: Path, semantic_run_dir: Path, inventory_dir: Path,
                          mg1_dir: Path, mg2a_dir: Path, mg2b_dir: Path, ioc_pointer: Path,
                          output_dir: Path) -> dict[str, Any]:
    """Validate inputs and materialize the canonical RSA Full graph."""
    started = time.perf_counter()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise FileExistsError(f"refusing to overwrite non-empty output directory: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    inv_manifest = _load_json(inventory_dir / "inventory_manifest.json")
    mg1_manifest, mg1_validation = _load_json(mg1_dir / "manifest.json"), _load_json(mg1_dir / "validation.json")
    mg2a_manifest = _load_json(mg2a_dir / "rsa_mg2a_manifest.json")
    mg2a_validation = _load_json(mg2a_dir / "rsa_mg2a_validation.json")
    mg2b_manifest = _load_json(mg2b_dir / "rsa_mg2b_manifest.json")
    mg2b_validation = _load_json(mg2b_dir / "rsa_mg2b_validation.json")
    sem_manifest, sem_validation = _load_json(semantic_run_dir / "manifest.json"), _load_json(semantic_run_dir / "run_validation.json")
    sem_current = _load_json(semantic_dir / "run_metadata.json")
    pointer = _load_json(ioc_pointer)
    tree_hash = inv_manifest["dataset_tree_sha256"]
    errors: list[str] = []
    hashes = [tree_hash, mg1_manifest.get("dataset_tree_sha256"), mg2a_manifest.get("dataset_tree_sha256"),
              mg2b_manifest.get("dataset_tree_sha256"), sem_manifest.get("benchmark", {}).get("fingerprint"),
              pointer.get("dataset", {}).get("tree_sha256")]
    if len(set(hashes)) != 1:
        errors.append(f"dataset identity mismatch: {hashes}")
    if inv_manifest.get("skill_count") != 100 or sem_manifest.get("merge", {}).get("merged_case_count") != 100:
        errors.append("Full fusion requires exactly 100 RSA cases")
    if sem_manifest.get("completion_status") != "COMPLETED" or sem_manifest.get("model", {}).get("mock") is not False:
        errors.append("SEM2 is not a completed non-mock Full run")
    if sem_manifest.get("merge", {}).get("missing_batches") or sem_manifest.get("merge", {}).get("partial_merge"):
        errors.append("SEM2 contains missing batches or is partial")
    for name, val in [("SEM2", sem_validation.get("status")), ("MG1", mg1_validation.get("status")),
                      ("MG2A", mg2a_validation.get("status")), ("MG2B", mg2b_validation.get("status"))]:
        if val not in {"valid", "PASS"}: errors.append(f"{name} validation is not valid: {val}")
    errors += _verify_hashes(semantic_run_dir, sem_manifest["files"])
    errors += _verify_hashes(semantic_dir, sem_current["artifacts"])
    errors += _verify_hashes(inventory_dir, inv_manifest["outputs"])
    errors += _verify_hashes(mg1_dir, mg1_manifest["outputs"])
    errors += _verify_hashes(mg2a_dir, mg2a_manifest["outputs"])
    errors += _verify_hashes(mg2b_dir, mg2b_manifest["outputs"])
    current = pointer["current"]
    for spec in current.values():
        for key in ("manifest", "primary_artifact", "node_artifact", "edge_artifact"):
            if key in spec:
                path = Path(spec[key])
                hash_key = "manifest_sha256" if key == "manifest" else key.replace("artifact", "sha256")
                expected = spec.get(hash_key)
                if not path.is_file() or (expected and _sha(path) != expected): errors.append(f"IOC pointer hash mismatch: {path}")
        if spec.get("validation") != "PASS": errors.append(f"IOC current artifact not PASS: {spec.get('run_dir')}")
    if errors:
        raise ValueError("input validation failed:\n" + "\n".join(errors))

    files = _rows(inventory_dir / "files.parquet")
    ast = _rows(mg1_dir / "ast_entities.parquet")
    operations = _rows(mg2a_dir / "rsa_mg2a_operation_candidates.parquet")
    flows = _rows(mg2b_dir / "rsa_mg2b_flow_candidates.parquet")
    flow_evidence = _rows(mg2b_dir / "rsa_mg2b_flow_evidence.parquet")
    claims = _load_jsonl(semantic_dir / "claims.jsonl")
    sem_sources = _load_jsonl(semantic_dir / "source_manifest.jsonl")
    ioc_dir = Path(current["ioc_extraction"]["run_dir"])
    vt_dir = Path(current["vt_live_enrichment"]["run_dir"])
    iocs = _rows(ioc_dir / "ioc_records.parquet")
    vt = _rows(vt_dir / "vt_enrichment.parquet")

    file_by_key = {(r["case_id"], r["relative_path"]): r for r in files}
    cases = sorted({r["case_id"] for r in files})
    sem_source_by_case = {r["case_id"]: r for r in sem_sources}
    # Identity membership comes from source/manifests, not positive evidence rows:
    # a valid view can find zero claims, operations, flows, or IOCs for a case.
    ioc_case_ids = set(_load_json(ioc_dir / "manifest.json")["dataset_scope"]["case_ids"])
    view_case_sets = [set(sem_source_by_case), set(cases), set(cases), set(cases), ioc_case_ids]
    crosswalk: list[dict[str, Any]] = []
    for case_id in cases:
        skill_files = [r for r in files if r["case_id"] == case_id and r["relative_path"] == "SKILL.md"]
        sem = sem_source_by_case.get(case_id)
        status = "VERIFIED" if len(skill_files) == 1 and sem and sem["source_file_sha256"] == skill_files[0]["file_sha256"] and all(case_id in s for s in view_case_sets) else "AMBIGUOUS_MAPPING"
        f = skill_files[0] if skill_files else {"skill_id": "", "file_sha256": ""}
        crosswalk.append({"canonical_case_id": case_id, "semantic_case_id": case_id, "mg1_case_id": case_id,
                          "mg2a_case_id": case_id, "mg2b_case_id": case_id, "ioc_case_id": case_id,
                          "skill_id": f["skill_id"], "skill_md_sha256": f["file_sha256"],
                          "dataset_tree_sha256": tree_hash,
                          "mapping_method": "MANIFEST_TREE_HASH_AND_EXACT_SKILL_MD_SHA256",
                          "mapping_status": status, "schema_version": CROSSWALK_SCHEMA_VERSION})
    ambiguous = [r for r in crosswalk if r["mapping_status"] != "VERIFIED"]
    _write(output_dir / "rsa_case_crosswalk.parquet", crosswalk, CROSSWALK_SCHEMA, ("canonical_case_id",))
    crosswalk_validation = {"schema_version": CROSSWALK_SCHEMA_VERSION, "status": "PASS" if not ambiguous and len(crosswalk) == 100 else "FAIL",
                            "case_count": len(crosswalk), "ambiguous_mapping_count": len(ambiguous),
                            "duplicate_mapping_count": len(crosswalk) - len({r['canonical_case_id'] for r in crosswalk}),
                            "dataset_tree_sha256": tree_hash}
    (output_dir / "rsa_crosswalk_validation.json").write_text(json.dumps(crosswalk_validation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if ambiguous or len(crosswalk) != 100:
        raise ValueError("crosswalk validation failed; Full fusion stopped")

    nodes: list[dict[str, Any]] = []; edges: list[dict[str, Any]] = []; evidence_rows: list[dict[str, Any]] = []
    skill_nodes: dict[str, str] = {}; file_nodes: dict[tuple[str, str], str] = {}
    ast_nodes: dict[str, str] = {}; op_nodes: dict[str, str] = {}; flow_nodes: dict[str, str] = {}
    claim_nodes: dict[str, str] = {}; ioc_occ_nodes: dict[str, str] = {}; ioc_nodes: dict[str, str] = {}
    evidence_nodes: dict[tuple[str, str], str] = {}; capability_nodes: dict[tuple[str, str], str] = {}

    def add_evidence(case_id: str, view: str, artifact: str, schema: str, record: str, path: str,
                     file_sha: str, line_start: int, line_end: int, ref: str, status: str,
                     uncertainty: Iterable[str]) -> str:
        key = (view, record)
        if key in evidence_nodes: return evidence_nodes[key]
        n = _node(case_id, "SourceEvidence", view, artifact, schema, record, path=path, file_sha=file_sha,
                  line_start=line_start, line_end=line_end, evidence=ref, status=status,
                  uncertainty=uncertainty, attrs={"source_content_persisted": False})
        nodes.append(n); evidence_nodes[key] = n["node_id"]
        evidence_rows.append({"evidence_node_id": n["node_id"], "case_id": case_id, "source_view": view,
                              "source_artifact": artifact, "source_schema_version": schema,
                              "source_record_id": record, "relative_path": path, "file_sha256": file_sha,
                              "line_start": line_start, "line_end": line_end, "evidence_ref": ref,
                              "analysis_status": status,
                              "uncertainty_flags_json": canonical_json(sorted(set(uncertainty)))})
        return n["node_id"]

    def capability(case_id: str, name: str) -> str:
        key = (case_id, name)
        if key not in capability_nodes:
            n = _node(case_id, "Capability", "canonical", "derived:category_mapping_v1", SCHEMA_VERSION,
                      name, status="TAXONOMY_CATEGORY", attrs={"capability": name, "risk_verdict": None})
            nodes.append(n); capability_nodes[key] = n["node_id"]
        return capability_nodes[key]

    for case_id in cases:
        skill_id = next(r["skill_id"] for r in crosswalk if r["canonical_case_id"] == case_id)
        n = _node(case_id, "Skill", "inventory", str(inventory_dir / "files.parquet"), "rsa_inventory_v1", skill_id,
                  status="VERIFIED", attrs={"dataset_identity": DATASET_ID, "skill_id": skill_id})
        nodes.append(n); skill_nodes[case_id] = n["node_id"]
    for r in files:
        record = f"{r['case_id']}:{r['relative_path']}:{r['file_sha256']}"
        n = _node(r["case_id"], "File", "inventory", str(inventory_dir / "files.parquet"), "rsa_inventory_v1", record,
                  path=r["relative_path"], file_sha=r["file_sha256"], status=r["inventory_status"].upper(),
                  attrs={"extension": r["extension"], "file_category": r["file_category"], "size_bytes": r["size_bytes"]})
        nodes.append(n); file_nodes[(r["case_id"], r["relative_path"])] = n["node_id"]
        edges.append(_edge(r["case_id"], "SKILL_CONTAINS_FILE", skill_nodes[r["case_id"]], n["node_id"],
                           "inventory", str(inventory_dir / "files.parquet"), "rsa_inventory_v1", record))
    for r in ast:
        f = file_by_key[(r["case_id"], r["relative_path"])]
        n = _node(r["case_id"], "ASTEntity", "mg1", str(mg1_dir / "ast_entities.parquet"), "mg1_security_structure_v2",
                  r["ast_entity_id"], path=r["relative_path"], file_sha=f["file_sha256"], line_start=r["line_start"],
                  line_end=r["line_end"], evidence=r["evidence_ref"], status="STATIC_STRUCTURE",
                  attrs={k:r[k] for k in ("language_id", "native_kind", "normalized_kind", "column_start", "column_end")})
        nodes.append(n); ast_nodes[r["ast_entity_id"]] = n["node_id"]
        edges.append(_edge(r["case_id"], "FILE_HAS_AST_ENTITY", file_nodes[(r["case_id"],r["relative_path"])], n["node_id"],
                           "mg1", str(mg1_dir / "ast_entities.parquet"), "mg1_security_structure_v2", r["ast_entity_id"], evidence=r["evidence_ref"]))
    for r in operations:
        f = file_by_key[(r["case_id"], r["relative_path"])]
        n = _node(r["case_id"], "Operation", "mg2a", str(mg2a_dir / "rsa_mg2a_operation_candidates.parquet"),
                  "rsa_mg2a_operations_v1", r["operation_id"], path=r["relative_path"], file_sha=f["file_sha256"],
                  line_start=r["line_start"], line_end=r["line_end"], evidence=r["evidence_ref"],
                  status=r["analysis_status"], uncertainty=r["uncertainty_flags"],
                  attrs={k:r[k] for k in ("operation_type","language","catalog_rule_id","catalog_version","callee_symbol","resolved_api_symbol","resolution_status","source_ast_entity_id","callsite_id","column_start","column_end")})
        nodes.append(n); op_nodes[r["operation_id"]] = n["node_id"]
        ev = add_evidence(r["case_id"], "mg2a", str(mg2a_dir / "rsa_mg2a_operation_candidates.parquet"),
                          "rsa_mg2a_operations_v1", r["operation_id"], r["relative_path"], f["file_sha256"],
                          r["line_start"], r["line_end"], r["evidence_ref"], r["analysis_status"], r["uncertainty_flags"])
        edges += [_edge(r["case_id"], "FILE_CONTAINS_OPERATION", file_nodes[(r["case_id"],r["relative_path"])], n["node_id"], "mg2a", str(mg2a_dir), "rsa_mg2a_operations_v1", r["operation_id"], evidence=r["evidence_ref"], status=r["analysis_status"], uncertainty=r["uncertainty_flags"]),
                  _edge(r["case_id"], "AST_REPRESENTS_OPERATION", ast_nodes[r["source_ast_entity_id"]], n["node_id"], "mg2a", str(mg2a_dir), "rsa_mg2a_operations_v1", r["operation_id"], evidence=r["evidence_ref"], status=r["analysis_status"], uncertainty=r["uncertainty_flags"]),
                  _edge(r["case_id"], "OPERATION_GROUNDED_IN_EVIDENCE", n["node_id"], ev, "mg2a", str(mg2a_dir), "rsa_mg2a_operations_v1", r["operation_id"], evidence=r["evidence_ref"], status=r["analysis_status"], uncertainty=r["uncertainty_flags"])]
        cap = capability(r["case_id"], OPERATION_TO_CAPABILITY[r["operation_type"]])
        edges.append(_edge(r["case_id"], "OPERATION_REFERS_TO_CAPABILITY", n["node_id"], cap, "canonical", "derived:category_mapping_v1", SCHEMA_VERSION, r["operation_id"], status="DETERMINISTIC_CATEGORY_MAPPING"))
    flow_evidence_by_flow: dict[str,list[dict[str,Any]]] = defaultdict(list)
    for r in flow_evidence: flow_evidence_by_flow[r["flow_id"]].append(r)
    for r in flows:
        f = file_by_key[(r["case_id"], r["relative_path"])]
        limitations = json.loads(r["limitations"])
        n = _node(r["case_id"], "StaticFlow", "mg2b", str(mg2b_dir / "rsa_mg2b_flow_candidates.parquet"),
                  "rsa_mg2b_flows_v1", r["flow_id"], path=r["relative_path"], file_sha=f["file_sha256"],
                  evidence=r["evidence_refs"], status=r["flow_status"], uncertainty=limitations,
                  attrs={k:r[k] for k in ("source_operation_id","sink_operation_id","source_operation_type","sink_operation_type","source_analysis_status","sink_analysis_status","source_resolution_status","sink_resolution_status","flow_kind","analysis_method","propagation_steps")})
        nodes.append(n); flow_nodes[r["flow_id"]] = n["node_id"]
        edges += [_edge(r["case_id"], "FLOW_HAS_SOURCE_OPERATION", n["node_id"], op_nodes[r["source_operation_id"]], "mg2b", str(mg2b_dir), "rsa_mg2b_flows_v1", r["flow_id"]+":source", evidence=r["evidence_refs"], status=r["flow_status"], uncertainty=limitations),
                  _edge(r["case_id"], "FLOW_HAS_SINK_OPERATION", n["node_id"], op_nodes[r["sink_operation_id"]], "mg2b", str(mg2b_dir), "rsa_mg2b_flows_v1", r["flow_id"]+":sink", evidence=r["evidence_refs"], status=r["flow_status"], uncertainty=limitations)]
        for evr in flow_evidence_by_flow[r["flow_id"]]:
            ev = add_evidence(r["case_id"], "mg2b", str(mg2b_dir / "rsa_mg2b_flow_evidence.parquet"), "rsa_mg2b_flows_v1",
                              evr["evidence_id"], evr["relative_path"], f["file_sha256"], evr["line_start"], evr["line_end"],
                              evr["evidence_ref"], r["flow_status"], ["UNCERTAIN_STEP"] if evr["uncertain"] else [])
            edges.append(_edge(r["case_id"], "FLOW_SUPPORTED_BY_EVIDENCE", n["node_id"], ev, "mg2b", str(mg2b_dir), "rsa_mg2b_flows_v1", evr["evidence_id"], evidence=evr["evidence_ref"], status=r["flow_status"], uncertainty=["UNCERTAIN_STEP"] if evr["uncertain"] else []))
    for r in claims:
        f = file_by_key[(r["case_id"], "SKILL.md")]
        uncertainty = [r["uncertainty_reason"]] if r.get("uncertainty_reason") else []
        uncertainty += list(r.get("semantic_review_flags") or [])
        evidence_ref = f"file-sha256:{r['source_file_sha256']}:L{r['source_line_start']}-L{r['source_line_end']}"
        n = _node(r["case_id"], "SemanticClaim", "semantic", str(semantic_dir / "claims.jsonl"), r["schema_version"],
                  r["claim_id"], path="SKILL.md", file_sha=r["source_file_sha256"], line_start=r["source_line_start"],
                  line_end=r["source_line_end"], evidence=evidence_ref, status=r["extraction_status"], uncertainty=uncertainty,
                  attrs={k:r.get(k) for k in ("claim_text","claim_category","subject_or_actor","normalized_action","normalized_target","modality","polarity","extraction_method","model_id","prompt_version","mapping_status","review_status","semantic_review_status")})
        nodes.append(n); claim_nodes[r["claim_id"]] = n["node_id"]
        ev = add_evidence(r["case_id"], "semantic", str(semantic_dir / "claims.jsonl"), r["schema_version"], r["claim_id"],
                          "SKILL.md", f["file_sha256"], r["source_line_start"], r["source_line_end"], evidence_ref,
                          r["mapping_status"], uncertainty)
        edges += [_edge(r["case_id"], "FILE_DECLARES_CLAIM", file_nodes[(r["case_id"],"SKILL.md")], n["node_id"], "semantic", str(semantic_dir), r["schema_version"], r["claim_id"], evidence=evidence_ref, status=r["extraction_status"], uncertainty=uncertainty),
                  _edge(r["case_id"], "CLAIM_GROUNDED_IN_EVIDENCE", n["node_id"], ev, "semantic", str(semantic_dir), r["schema_version"], r["claim_id"], evidence=evidence_ref, status=r["mapping_status"], uncertainty=uncertainty)]
        if r["claim_category"] in CAPABILITY_TO_OPERATIONS:
            cap = capability(r["case_id"], r["claim_category"])
            edges.append(_edge(r["case_id"], "CLAIM_REFERS_TO_CAPABILITY", n["node_id"], cap, "canonical", "derived:category_mapping_v1", SCHEMA_VERSION, r["claim_id"], status="DETERMINISTIC_CATEGORY_MAPPING"))
    operations_by_case: dict[str,list[dict[str,Any]]] = defaultdict(list)
    flows_by_case: dict[str,list[dict[str,Any]]] = defaultdict(list)
    for r in operations: operations_by_case[r["case_id"]].append(r)
    for r in flows: flows_by_case[r["case_id"]].append(r)
    semantic_links: list[dict[str,Any]] = []
    for c in claims:
        allowed = CAPABILITY_TO_OPERATIONS.get(c["claim_category"], set())
        for op in operations_by_case[c["case_id"]]:
            if op["operation_type"] not in allowed: continue
            status = "POTENTIAL_DECLARATION_MISMATCH" if c["polarity"] == "NEGATED" or c["modality"] == "NEGATED" else "CANDIDATE_UNADJUDICATED"
            uncertainty = ["HEURISTIC_NOT_PROBABILITY", "NOT_RUNTIME_OBSERVED", "SEMANTIC_ALIGNMENT_NOT_ADJUDICATED"]
            attrs = {"matching_method":"EXACT_CATEGORY_OPERATION_MAP_V1", "claim_category":c["claim_category"],
                     "normalized_action":c["normalized_action"], "normalized_target":c["normalized_target"],
                     "polarity":c["polarity"], "modality":c["modality"], "operation_type":op["operation_type"],
                     "retrieval_score":1.0, "score_semantics":"deterministic heuristic; not maliciousness probability"}
            e = _edge(c["case_id"], "CLAIM_OPERATION_CANDIDATE_LINK", claim_nodes[c["claim_id"]], op_nodes[op["operation_id"]],
                      "canonical", "derived:semantic_code_mapping_v1", SCHEMA_VERSION, c["claim_id"]+":"+op["operation_id"],
                      evidence=c["claim_id"]+"|"+op["evidence_ref"], status=status, uncertainty=uncertainty, attrs=attrs)
            edges.append(e); semantic_links.append(e)
        matched_ops = {op["operation_id"] for op in operations_by_case[c["case_id"]] if op["operation_type"] in allowed}
        for fl in flows_by_case[c["case_id"]]:
            if not ({fl["source_operation_id"],fl["sink_operation_id"]} & matched_ops): continue
            e = _edge(c["case_id"], "CLAIM_FLOW_CANDIDATE_LINK", claim_nodes[c["claim_id"]], flow_nodes[fl["flow_id"]],
                      "canonical", "derived:semantic_code_mapping_v1", SCHEMA_VERSION, c["claim_id"]+":"+fl["flow_id"],
                      evidence=c["claim_id"]+"|"+fl["evidence_refs"], status="CANDIDATE_UNADJUDICATED",
                      uncertainty=["HEURISTIC_NOT_PROBABILITY","NOT_RUNTIME_OBSERVED","SEMANTIC_ALIGNMENT_NOT_ADJUDICATED"],
                      attrs={"matching_method":"CLAIM_TO_FLOW_VIA_MATCHED_OPERATION_V1","flow_status":fl["flow_status"],"retrieval_score":1.0})
            edges.append(e); semantic_links.append(e)

    vt_by_ioc = {r["ioc_id"]:r for r in vt}; code_ioc_links: list[dict[str,Any]] = []
    indicator_by_key: dict[tuple[str,str,str],str] = {}
    for r in iocs:
        f = file_by_key[(r["case_id"], r["relative_path"])]
        ikey=(r["case_id"],r["ioc_type"],r["normalized_value"])
        if ikey not in indicator_by_key:
            rec=f"{r['ioc_type']}:{hashlib.sha256(r['normalized_value'].encode()).hexdigest()}"
            ind=_node(r["case_id"],"IOC","ioc",str(ioc_dir/"ioc_records.parquet"),"ioc_records_v1",rec,
                      status="STATIC_INDICATOR",uncertainty=["NOT_RUNTIME_OBSERVED"],
                      attrs={"ioc_type":r["ioc_type"],"normalized_value":r["normalized_value"],"risk_verdict":None})
            nodes.append(ind); indicator_by_key[ikey]=ind["node_id"]
        ioc_nodes[r["ioc_id"]]=indicator_by_key[ikey]
        occ=_node(r["case_id"],"IOCOccurrence","ioc",str(ioc_dir/"ioc_records.parquet"),"ioc_records_v1",r["ioc_id"],
                  path=r["relative_path"],file_sha=r["source_sha256"],line_start=r["line_start"],line_end=r["line_end"],
                  evidence=r["evidence_ref"],status=r["observation_status"],uncertainty=r["uncertainty_flags"],
                  attrs={k:r[k] for k in ("ioc_type","normalized_value","source_kind","extraction_method","column_start","column_end","ast_entity_id","operation_id","flow_id","resolution_status","observation_status")})
        nodes.append(occ); ioc_occ_nodes[r["ioc_id"]]=occ["node_id"]
        ev=add_evidence(r["case_id"],"ioc",str(ioc_dir/"ioc_records.parquet"),"ioc_records_v1",r["ioc_id"],r["relative_path"],r["source_sha256"],r["line_start"],r["line_end"],r["evidence_ref"],r["observation_status"],r["uncertainty_flags"])
        edges += [_edge(r["case_id"],"IOC_EXTRACTED_FROM_FILE",file_nodes[(r["case_id"],r["relative_path"])],occ["node_id"],"ioc",str(ioc_dir),"ioc_records_v1",r["ioc_id"],evidence=r["evidence_ref"],status=r["observation_status"],uncertainty=r["uncertainty_flags"]),
                  _edge(r["case_id"],"IOC_GROUNDED_IN_EVIDENCE",occ["node_id"],ev,"ioc",str(ioc_dir),"ioc_records_v1",r["ioc_id"],evidence=r["evidence_ref"],status=r["observation_status"],uncertainty=r["uncertainty_flags"]),
                  _edge(r["case_id"],"IOC_OCCURRENCE_IDENTIFIES_IOC",occ["node_id"],ioc_nodes[r["ioc_id"]],"ioc",str(ioc_dir),"ioc_records_v1",r["ioc_id"],evidence=r["evidence_ref"],status="STATIC_IDENTITY",uncertainty=["NOT_RUNTIME_OBSERVED"])]
        if r["operation_id"]:
            e=_edge(r["case_id"],"IOC_LINKED_TO_OPERATION",occ["node_id"],op_nodes[r["operation_id"]],"ioc",str(ioc_dir),"ioc_records_v1",r["ioc_id"]+":operation",evidence=r["evidence_ref"],status="UPSTREAM_STATIC_LINK",uncertainty=r["uncertainty_flags"])
            edges.append(e); code_ioc_links.append(e)
        if r["flow_id"]:
            e=_edge(r["case_id"],"IOC_LINKED_TO_FLOW",occ["node_id"],flow_nodes[r["flow_id"]],"ioc",str(ioc_dir),"ioc_records_v1",r["ioc_id"]+":flow",evidence=r["evidence_ref"],status="UPSTREAM_STATIC_LINK",uncertainty=r["uncertainty_flags"])
            edges.append(e); code_ioc_links.append(e)
        report=vt_by_ioc[r["ioc_id"]]
        if report["lookup_status"] in {"FOUND","NOT_FOUND"}:
            # A provider report may enrich multiple occurrences.  Keep one report
            # record per upstream enrichment row so occurrence provenance is not lost.
            rec=r["ioc_id"]
            rn=_node(r["case_id"],"ThreatIntelReport","threat_intel",str(vt_dir/"vt_enrichment.parquet"),"vt_enrichment_v1",rec,
                     status=report["lookup_status"],uncertainty=report["uncertainty_flags"]+["NOT_RUNTIME_EVIDENCE","NOT_SKILL_LABEL"],
                     attrs={k:report[k] for k in ("provider","lookup_status","malicious_count","suspicious_count","harmless_count","undetected_count","reputation","tags","last_analysis_timestamp","queried_at_utc","cache_status","provider_report_id")})
            nodes.append(rn)
            edges.append(_edge(r["case_id"],"THREAT_INTEL_ENRICHES_IOC",rn["node_id"],ioc_nodes[r["ioc_id"]],"threat_intel",str(vt_dir),"vt_enrichment_v1",r["ioc_id"],status=report["lookup_status"],uncertainty=report["uncertainty_flags"]+["NOT_RUNTIME_EVIDENCE","NOT_SKILL_LABEL"]))

    node_counter=Counter(r["node_type"] for r in nodes); edge_counter=Counter(r["edge_type"] for r in edges)
    by_case_nodes=defaultdict(Counter); by_case_edges=defaultdict(Counter)
    for r in nodes: by_case_nodes[r["case_id"]][r["node_type"]]+=1
    for r in edges: by_case_edges[r["case_id"]][r["edge_type"]]+=1
    coverage=[]
    for case_id in cases:
        nc,ec=by_case_nodes[case_id],by_case_edges[case_id]
        # All three validated Full runs cover every case.  A zero evidence count
        # means EVIDENCE_NOT_FOUND; it must not be encoded as view absence/failure.
        coverage.append({"case_id":case_id,"semantic_view_status":"AVAILABLE",
                         "code_view_status":"AVAILABLE",
                         "ioc_view_status":"AVAILABLE",
                         "semantic_claim_count":nc["SemanticClaim"],"operation_count":nc["Operation"],"static_flow_count":nc["StaticFlow"],
                         "ioc_occurrence_count":nc["IOCOccurrence"],"threat_intel_report_count":nc["ThreatIntelReport"],
                         "semantic_code_link_count":ec["CLAIM_OPERATION_CANDIDATE_LINK"]+ec["CLAIM_FLOW_CANDIDATE_LINK"],
                         "code_ioc_link_count":ec["IOC_LINKED_TO_OPERATION"]+ec["IOC_LINKED_TO_FLOW"],
                         "three_view_available":bool(nc["SemanticClaim"] and (nc["Operation"] or nc["ASTEntity"]) and nc["IOCOccurrence"]),
                         "uncertainty_summary_json":canonical_json({"candidate_links_unadjudicated":ec["CLAIM_OPERATION_CANDIDATE_LINK"]+ec["CLAIM_FLOW_CANDIDATE_LINK"],"static_flows_not_runtime":nc["StaticFlow"]})})
    _write(output_dir/"canonical_nodes.parquet",nodes,NODE_SCHEMA,("case_id","node_type","node_id"))
    _write(output_dir/"canonical_edges.parquet",edges,EDGE_SCHEMA,("case_id","edge_type","edge_id"))
    _write(output_dir/"canonical_evidence.parquet",evidence_rows,EVIDENCE_SCHEMA,("case_id","source_view","source_record_id"))
    _write(output_dir/"canonical_case_coverage.parquet",coverage,COVERAGE_SCHEMA,("case_id",))
    _write(output_dir/"semantic_code_links.parquet",semantic_links,EDGE_SCHEMA,("case_id","edge_type","edge_id"))
    _write(output_dir/"code_ioc_links.parquet",code_ioc_links,EDGE_SCHEMA,("case_id","edge_type","edge_id"))
    contract={"schema_version":"risk_auditor_input_contract_v1","evidence_pack_schema_version":"risk_evidence_pack_v1",
              "join_key":"case_id","graph_schema_version":SCHEMA_VERSION,"labels_included":False,
              "sections":["semantic_claims","code_operations","static_flows","ioc_evidence","threat_intelligence","cross_view_links","coverage","provenance"],
              "evidence_requirements":["source_record_id","evidence_ref","analysis_status","uncertainty_flags"],
              "source_context":{"mode":"on_demand_from_immutable_source","require_sha256_validation":True,"persist_source_content":False},
              "semantic_boundaries":["static evidence is not runtime observation","threat intelligence is not a skill label","candidate alignment is unadjudicated"]}
    (output_dir/"risk_auditor_input_contract.json").write_text(json.dumps(contract,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    output_names=["canonical_nodes.parquet","canonical_edges.parquet","canonical_evidence.parquet","canonical_case_coverage.parquet","rsa_case_crosswalk.parquet","semantic_code_links.parquet","code_ioc_links.parquet","rsa_crosswalk_validation.json","risk_auditor_input_contract.json"]
    manifest={"schema_version":SCHEMA_VERSION,"dataset":{"id":DATASET_ID,"tree_sha256":tree_hash,"case_count":100,"file_count":len(files)},
              "created_at_utc":datetime.now(timezone.utc).isoformat(),"runtime":{"python":platform.python_version(),"os":platform.platform(),"seconds":round(time.perf_counter()-started,6)},
              "counts":{"nodes":len(nodes),"edges":len(edges),"evidence":len(evidence_rows),"claims":len(claims),"operations":len(operations),"flows":len(flows),"ioc_occurrences":len(iocs),"threat_intel_reports":node_counter["ThreatIntelReport"],"semantic_code_links":len(semantic_links),"code_ioc_links":len(code_ioc_links),"node_types":dict(sorted(node_counter.items())),"edge_types":dict(sorted(edge_counter.items()))},
              "inputs":{"semantic_run":{"path":str(semantic_run_dir),"manifest_sha256":_sha(semantic_run_dir/"manifest.json"),"model_id":sem_manifest["model"]["model_id"],"case_count":100,"validation":"PASS"},
                        "semantic_current":{"path":str(semantic_dir),"metadata_sha256":_sha(semantic_dir/"run_metadata.json"),"mapping_verified":490},
                        "inventory":{"path":str(inventory_dir),"manifest_sha256":_sha(inventory_dir/"inventory_manifest.json")},
                        "mg1":{"path":str(mg1_dir),"manifest_sha256":_sha(mg1_dir/"manifest.json")},
                        "mg2a":{"path":str(mg2a_dir),"manifest_sha256":_sha(mg2a_dir/"rsa_mg2a_manifest.json")},
                        "mg2b":{"path":str(mg2b_dir),"manifest_sha256":_sha(mg2b_dir/"rsa_mg2b_manifest.json")},
                        "ioc_pointer":{"path":str(ioc_pointer),"sha256":_sha(ioc_pointer)}},
              "outputs":{name:{"sha256":_sha(output_dir/name),"size_bytes":(output_dir/name).stat().st_size} for name in output_names},
              "boundaries":{"contains_benchmark_labels":False,"contains_risk_verdicts":False,"contains_runtime_observation":False,"upstream_mutated":False,"mg2c_status":"ABSENT"}}
    (output_dir/"graph_manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    validation=validate_canonical_graph(output_dir)
    return {"manifest":manifest,"validation":validation}


def validate_canonical_graph(graph_dir: Path, *, write_report: bool = True) -> dict[str, Any]:
    required=["canonical_nodes.parquet","canonical_edges.parquet","canonical_evidence.parquet","canonical_case_coverage.parquet","rsa_case_crosswalk.parquet","semantic_code_links.parquet","code_ioc_links.parquet","graph_manifest.json","rsa_crosswalk_validation.json","risk_auditor_input_contract.json"]
    errors=[]
    for name in required:
        if not (graph_dir/name).is_file(): errors.append(f"missing {name}")
    if errors: return {"schema_version":SCHEMA_VERSION,"status":"FAIL","errors":errors}
    manifest=_load_json(graph_dir/"graph_manifest.json"); nodes=_rows(graph_dir/"canonical_nodes.parquet"); edges=_rows(graph_dir/"canonical_edges.parquet")
    evidence=_rows(graph_dir/"canonical_evidence.parquet"); coverage=_rows(graph_dir/"canonical_case_coverage.parquet"); crosswalk=_rows(graph_dir/"rsa_case_crosswalk.parquet")
    for name,spec in manifest["outputs"].items():
        if _sha(graph_dir/name)!=spec["sha256"]: errors.append(f"output hash mismatch: {name}")
    node_ids=[r["node_id"] for r in nodes]; edge_ids=[r["edge_id"] for r in edges]; node_by_id={r["node_id"]:r for r in nodes}
    duplicate_nodes=len(node_ids)-len(set(node_ids)); duplicate_edges=len(edge_ids)-len(set(edge_ids))
    orphan=sum(1 for r in edges if r["source_node_id"] not in node_by_id or r["target_node_id"] not in node_by_id)
    cross_case=sum(1 for r in edges if r["source_node_id"] in node_by_id and r["target_node_id"] in node_by_id and (node_by_id[r["source_node_id"]]["case_id"]!=r["case_id"] or node_by_id[r["target_node_id"]]["case_id"]!=r["case_id"]))
    invalid_nodes=sum(1 for r in nodes if r["node_type"] not in NODE_TYPES); invalid_edges=sum(1 for r in edges if r["edge_type"] not in EDGE_TYPES)
    invalid_json=0
    for r in nodes+edges:
        try: json.loads(r["attributes_json"]); json.loads(r["uncertainty_flags_json"])
        except (ValueError,TypeError): invalid_json+=1
    label_leaks=0; secret_leaks=0
    forbidden_keys={"judgment","risk_label","malicious","benign","original_dataset","original_folder","dataset_relative_path"}
    for r in nodes+edges:
        attrs=json.loads(r["attributes_json"]); text=canonical_json(attrs)
        if forbidden_keys & set(attrs) or re.search(r"(?i)data/skills/(?:benign|malicious)/",text): label_leaks+=1
        if any(p.search(text) for p in SECRET_PATTERNS): secret_leaks+=1
    def contains_runtime_observed(value: Any) -> bool:
        if isinstance(value, dict): return any(contains_runtime_observed(v) for v in value.values())
        if isinstance(value, list): return any(contains_runtime_observed(v) for v in value)
        return value == "RUNTIME_OBSERVED"
    runtime_invention=sum(1 for r in nodes+edges if r["analysis_status"] == "RUNTIME_OBSERVED" or contains_runtime_observed(json.loads(r["attributes_json"])))
    flow_status=Counter(r["analysis_status"] for r in nodes if r["node_type"]=="StaticFlow")
    vt_status=Counter(r["analysis_status"] for r in nodes if r["node_type"]=="ThreatIntelReport")
    semantic_claims=sum(r["node_type"]=="SemanticClaim" for r in nodes); operations=sum(r["node_type"]=="Operation" for r in nodes); flows=sum(r["node_type"]=="StaticFlow" for r in nodes); iocs=sum(r["node_type"]=="IOCOccurrence" for r in nodes)
    checks={"case_count":len(crosswalk),"coverage_case_count":len(coverage),"duplicate_node_ids":duplicate_nodes,"duplicate_edge_ids":duplicate_edges,"orphan_endpoints":orphan,"cross_case_edges":cross_case,"invalid_node_types":invalid_nodes,"invalid_edge_types":invalid_edges,"invalid_json_records":invalid_json,"label_leakage_violations":label_leaks,"secret_leakage_violations":secret_leaks,"invented_runtime_evidence":runtime_invention,"semantic_claim_count":semantic_claims,"operation_count":operations,"flow_count":flows,"ioc_occurrence_count":iocs,"flow_status_counts":dict(flow_status),"threat_intel_status_counts":dict(vt_status),"source_evidence_count":len(evidence)}
    expected=manifest["counts"]
    if len(crosswalk)!=100 or len(coverage)!=100: errors.append("not exactly 100 canonical cases")
    if any(v for k,v in checks.items() if k in {"duplicate_node_ids","duplicate_edge_ids","orphan_endpoints","cross_case_edges","invalid_node_types","invalid_edge_types","invalid_json_records","label_leakage_violations","secret_leakage_violations","invented_runtime_evidence"}): errors.append("one or more integrity/leakage checks failed")
    if (semantic_claims,operations,flows,iocs)!=(expected["claims"],expected["operations"],expected["flows"],expected["ioc_occurrences"]): errors.append("upstream count reconciliation failed")
    result={"schema_version":SCHEMA_VERSION,"status":"PASS" if not errors else "FAIL","validated_at_utc":datetime.now(timezone.utc).isoformat(),"checks":checks,"errors":errors,"scope":"topology, schema, provenance, and semantic-boundary validation; not detector accuracy"}
    if write_report:
        (graph_dir/"graph_validation.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    return result


def canonical_evidence_pack(case_id, nodes, edges, coverage, manifest_sha256) -> dict[str, Any]:
    if not nodes: raise ValueError(f"unknown case_id: {case_id}")
    groups=defaultdict(list)
    mapping={"SemanticClaim":"semantic_claims","Operation":"code_operations","StaticFlow":"static_flows","IOCOccurrence":"ioc_evidence","ThreatIntelReport":"threat_intelligence"}
    def export_record(r: dict[str, Any]) -> dict[str, Any]:
        result = {k:v for k,v in r.items() if k not in {"attributes_json","uncertainty_flags_json"}}
        result["attributes"] = json.loads(r["attributes_json"])
        result["uncertainty_flags"] = json.loads(r["uncertainty_flags_json"])
        return result
    for r in nodes:
        if r["node_type"] in mapping:
            groups[mapping[r["node_type"]]].append(export_record(r))
    cross=[export_record(r) for r in edges if r["edge_type"] in {"CLAIM_OPERATION_CANDIDATE_LINK","CLAIM_FLOW_CANDIDATE_LINK","IOC_LINKED_TO_OPERATION","IOC_LINKED_TO_FLOW","THREAT_INTEL_ENRICHES_IOC"}]
    return {"schema_version":"risk_evidence_pack_v1","case_id":case_id,"semantic_claims":groups["semantic_claims"],"code_operations":groups["code_operations"],"static_flows":groups["static_flows"],"ioc_evidence":groups["ioc_evidence"],"threat_intelligence":groups["threat_intelligence"],"cross_view_links":cross,"coverage":coverage,"provenance":{"graph_manifest_sha256":manifest_sha256,"source_content_included":False,"labels_included":False}}


def inspect_canonical(graph_dir: Path, case_id: str, output: Path | None = None) -> dict[str, Any]:
    nodes=[r for r in _rows(graph_dir/"canonical_nodes.parquet") if r["case_id"]==case_id]
    if not nodes: raise ValueError(f"unknown case_id: {case_id}")
    edges=[r for r in _rows(graph_dir/"canonical_edges.parquet") if r["case_id"]==case_id]
    coverage=next(r for r in _rows(graph_dir/"canonical_case_coverage.parquet") if r["case_id"]==case_id)
    pack=canonical_evidence_pack(case_id, nodes, edges, coverage, _sha(graph_dir/"graph_manifest.json"))
    if output:
        output.parent.mkdir(parents=True,exist_ok=True); output.write_text(json.dumps(pack,ensure_ascii=False,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    return pack
