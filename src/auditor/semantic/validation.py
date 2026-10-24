"""Independent validation for an immutable SEM1 run directory."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .contracts import (
    ENDPOINT_HEALTH_SCHEMA,
    LLM_CALL_SCHEMA,
    REQUIRED_FILES,
    SCHEMA_VERSION,
    WORKFLOW_RUN_SCHEMA,
)
from .redaction import secret_findings


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_run(run_dir: Path, *, require_validation_file: bool = True) -> dict[str, Any]:
    run_dir = run_dir.resolve()
    errors: list[str] = []
    required = REQUIRED_FILES if require_validation_file else REQUIRED_FILES[:-1]
    missing = [name for name in required if not (run_dir / name).is_file()]
    if missing:
        errors.append("missing_files:" + ",".join(missing))
    manifest: dict[str, Any] = {}
    manifest_path = run_dir / "manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            errors.append("invalid_manifest_json")
    if manifest and manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append("schema_version_mismatch")
    expected_tables = {
        "workflow_runs.parquet": WORKFLOW_RUN_SCHEMA,
        "llm_calls.parquet": LLM_CALL_SCHEMA,
        "endpoint_health.parquet": ENDPOINT_HEALTH_SCHEMA,
    }
    rows: dict[str, list[dict[str, Any]]] = {}
    for name, schema in expected_tables.items():
        path = run_dir / name
        if not path.is_file():
            continue
        try:
            table = pq.read_table(path)
            rows[name] = table.to_pylist()
            if not table.schema.equals(schema, check_metadata=False):
                errors.append(f"schema_mismatch:{name}")
        except Exception:
            errors.append(f"invalid_parquet:{name}")
    hashes = manifest.get("files", {}) if isinstance(manifest.get("files"), dict) else {}
    for name in expected_tables:
        path = run_dir / name
        record = hashes.get(name)
        if path.is_file() and (not isinstance(record, dict) or record.get("sha256") != sha256_file(path)):
            errors.append(f"hash_mismatch:{name}")
    run_rows = rows.get("workflow_runs.parquet", [])
    call_rows = rows.get("llm_calls.parquet", [])
    health_rows = rows.get("endpoint_health.parquet", [])
    if len(run_rows) != 1 or len(call_rows) != 1 or len(health_rows) != 1:
        errors.append("unexpected_row_counts")
    if run_rows:
        run_id = run_rows[0].get("run_id")
        if manifest.get("run_id") != run_id:
            errors.append("manifest_run_id_mismatch")
        for table_rows in (call_rows, health_rows):
            if table_rows and table_rows[0].get("run_id") != run_id:
                errors.append("table_run_id_mismatch")
    column_names = {field.name for schema in expected_tables.values() for field in schema}
    if column_names & {"prompt", "messages", "request_content", "response_content", "api_key", "base_url"}:
        errors.append("unsafe_content_column")
    scan_findings: dict[str, list[str]] = {}
    for path in run_dir.iterdir() if run_dir.is_dir() else []:
        if path.suffix.lower() in {".json", ".txt", ".log"}:
            findings = secret_findings(path.read_text(encoding="utf-8", errors="replace"))
            if findings:
                scan_findings[path.name] = findings
    if scan_findings:
        errors.append("potential_secret_material")
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "valid" if not errors else "invalid",
        "checks": {
            "required_files_present": not missing,
            "schemas_valid": not any(item.startswith(("schema_mismatch", "invalid_parquet")) for item in errors),
            "hashes_valid": not any(item.startswith("hash_mismatch") for item in errors),
            "row_linkage_valid": not any("run_id_mismatch" in item for item in errors),
            "secret_scan_clean": not scan_findings,
            "raw_content_absent": "unsafe_content_column" not in errors,
        },
        "errors": errors,
        "row_counts": {name: len(value) for name, value in rows.items()},
        "secret_findings": scan_findings,
    }
