"""Independent SEM2 artifact and linkage validation."""
from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from auditor.graph.p1_adapter import sha256_file
from ..redaction import secret_findings

from .contracts import CLAIM_CATEGORIES, MODALITIES, POLARITIES, REQUIRED_FILES, SEM2_SCHEMA_VERSION, TABLE_SCHEMAS
from .loader import load_documents


def validate_sem2_run(run_dir: Path, *, benchmark_root: Path | None = None, mg2_integration_dir: Path | None = None, require_validation_file: bool = True) -> dict[str, Any]:
    root = run_dir.expanduser().resolve()
    errors: list[str] = []
    required = REQUIRED_FILES if require_validation_file else tuple(name for name in REQUIRED_FILES if name != "run_validation.json")
    missing = [name for name in required if not (root / name).is_file()]
    if missing: errors.append("missing_files:" + ",".join(missing))
    manifest: dict[str, Any] = {}
    contract: dict[str, Any] = {}
    try: manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    except Exception: errors.append("invalid_manifest")
    try: contract = json.loads((root / "sem3_input_contract.json").read_text(encoding="utf-8"))
    except Exception: errors.append("invalid_sem3_contract")
    if manifest and manifest.get("schema_version") != SEM2_SCHEMA_VERSION: errors.append("schema_version_mismatch")
    for name, metadata in (manifest.get("auxiliary_files", {}).items() if manifest else ()):
        path = root / name
        if not path.is_file():
            errors.append(f"missing_auxiliary_file:{name}")
        elif metadata.get("sha256") != sha256_file(path) or metadata.get("size_bytes") != path.stat().st_size:
            errors.append(f"auxiliary_file_mismatch:{name}")
    rows: dict[str, list[dict[str, Any]]] = {}
    for name, schema in TABLE_SCHEMAS.items():
        path = root / name
        if not path.is_file(): continue
        try:
            table = pq.read_table(path)
            rows[name] = table.to_pylist()
            if not table.schema.equals(schema, check_metadata=False): errors.append(f"schema_mismatch:{name}")
            metadata = manifest.get("files", {}).get(name, {}) if manifest else {}
            if metadata.get("sha256") != sha256_file(path) or metadata.get("size_bytes") != path.stat().st_size or metadata.get("row_count") != table.num_rows:
                errors.append(f"manifest_mismatch:{name}")
            contract_meta = contract.get("tables", {}).get(name, {}) if contract else {}
            if contract_meta.get("sha256") != sha256_file(path) or contract_meta.get("row_count") != table.num_rows:
                errors.append(f"contract_mismatch:{name}")
        except Exception:
            errors.append(f"invalid_parquet:{name}")
    documents = {row["case_id"]: row for row in rows.get("document_inventory.parquet", [])}
    selected_cases = manifest.get("selection", {}).get("case_ids", []) if manifest else []
    if len(selected_cases) != len(set(selected_cases)) or set(selected_cases) != set(documents):
        errors.append("manifest_document_selection_mismatch")
    claims = rows.get("semantic_claims.parquet", [])
    evidence = rows.get("evidence_candidates.parquet", [])
    links = rows.get("claim_evidence_candidates.parquet", [])
    claim_ids = [row["claim_id"] for row in claims]
    evidence_ids = [row["evidence_candidate_id"] for row in evidence]
    run_rows = rows.get("extraction_runs.parquet", [])
    if manifest.get("completion_status") == "COMPLETED" and any(row["status"] != "SUCCEEDED" for row in run_rows):
        errors.append("false_complete_status")
    if len(claim_ids) != len(set(claim_ids)): errors.append("duplicate_claim_id")
    if len(evidence_ids) != len(set(evidence_ids)): errors.append("duplicate_evidence_candidate_id")
    claim_by_id = {row["claim_id"]: row for row in claims}
    evidence_keys = {(row["evidence_kind"], row.get("operation_id"), row.get("flow_id"), row.get("evidence_id"), row["case_id"]) for row in evidence}
    for claim in claims:
        if claim["case_id"] not in documents: errors.append("claim_orphan_document")
        if claim["claim_category"] not in CLAIM_CATEGORIES or claim["modality"] not in MODALITIES or claim["polarity"] not in POLARITIES: errors.append("invalid_claim_value")
        if secret_findings(claim["claim_text"]) or (claim.get("normalized_target") and "ngrok" in claim["normalized_target"].casefold()): errors.append("credential_or_tunnel_material")
        document = documents.get(claim["case_id"])
        if document and (claim["source_line_start"] < 1 or claim["source_line_end"] < claim["source_line_start"] or (document["line_count"] is not None and claim["source_line_end"] > document["line_count"])):
            errors.append("invalid_claim_span")
    ranks: dict[str, list[int]] = {}
    for link in links:
        claim = claim_by_id.get(link["claim_id"])
        if claim is None or claim["case_id"] != link["case_id"]: errors.append("cross_case_or_orphan_claim_link")
        if link["evidence_kind"] != "NO_RETRIEVED_EVIDENCE":
            key = (link["evidence_kind"], link.get("operation_id"), link.get("flow_id"), link.get("evidence_id"), link["case_id"])
            if key not in evidence_keys: errors.append("orphan_evidence_link")
        elif link["analysis_status"] != "NO_RETRIEVED_EVIDENCE": errors.append("invalid_no_match_status")
        ranks.setdefault(link["claim_id"], []).append(link["rank"])
    if any(sorted(values) != list(range(1, len(values) + 1)) for values in ranks.values()): errors.append("noncontiguous_candidate_ranks")
    if benchmark_root is not None and documents:
        selected = sorted(documents)
        loaded = {doc.case_id: doc for doc in load_documents(benchmark_root, selected)}
        for case_id, inventory in documents.items():
            source = loaded.get(case_id)
            if source is None or source.document_sha256 != inventory.get("document_sha256"):
                errors.append("source_document_hash_mismatch")
        for claim in claims:
            doc = loaded.get(claim["case_id"])
            if doc is None or doc.content is None: errors.append("source_document_unavailable"); continue
            lines = doc.content.splitlines(); excerpt = "\n".join(lines[claim["source_line_start"] - 1:claim["source_line_end"]])
            import hashlib
            if hashlib.sha256(excerpt.encode("utf-8")).hexdigest() != claim["source_excerpt_sha256"]: errors.append("source_excerpt_hash_mismatch")
    if mg2_integration_dir is not None and manifest.get("mg2_provenance", {}).get("status") != "not_used":
        try:
            from .evidence_retriever import verify_mg2_integration
            expected = manifest["mg2_provenance"]
            fixture = bool(expected.get("fixture_mode"))
            observed = verify_mg2_integration(mg2_integration_dir, require_upstream=not fixture, fixture_mode=fixture)
            for field in ("schema_version", "interface_version", "integration_manifest_sha256", "mg3_contract_sha256"):
                if observed.get(field) != expected.get(field): errors.append("mg2_provenance_mismatch")
        except Exception:
            errors.append("mg2_provenance_validation_failed")
    errors = sorted(set(errors))
    return {
        "schema_version": SEM2_SCHEMA_VERSION, "status": "valid" if not errors else "invalid",
        "checks": {
            "required_files_present": not missing,
            "schemas_and_hashes_valid": not any(item.startswith(("schema_", "manifest_", "contract_", "invalid_parquet")) for item in errors),
            "claim_spans_valid": not any("claim_span" in item or "source_excerpt" in item for item in errors),
            "case_linkage_valid": not any("cross_case" in item or "orphan" in item for item in errors),
            "uncertainty_semantics_preserved": not any(item == "invalid_no_match_status" for item in errors),
            "mg2_provenance_valid": not any(item.startswith("mg2_provenance") for item in errors),
            "secret_and_endpoint_scan_clean": "credential_or_tunnel_material" not in errors,
        },
        "errors": errors,
        "row_counts": {name: len(value) for name, value in rows.items()},
        "flow_status_counts": dict(sorted(Counter(row["analysis_status"] for row in evidence if row["evidence_kind"] == "FLOW").items())),
    }
