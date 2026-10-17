from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq


REQUIRED_ARTIFACTS = {
    "case_features.parquet": {"case_id", "judgment", "source", "case_fingerprint_sha256", "leakage_cluster_id", "leakage_cluster_size", "family_id"},
    "file_features.parquet": {"case_id", "archive_path", "is_case_root_skill_md", "normalized_sha256"},
    "security_features.parquet": {"case_id", "archive_path", "finding_id"},
    "case_label_links.parquet": {"case_id", "label_type", "label"},
    "leakage_clusters.parquet": {"case_id", "leakage_cluster_id", "cluster_size"},
    "near_duplicate_root_skills.parquet": {"case_id_a", "case_id_b", "method", "similarity", "threshold"},
    "exact_duplicate_files.parquet": {"sha256", "case_ids", "paths", "is_empty"},
}

REQUIRED_JSON = (
    "leakage_cluster_evidence.json",
    "dataset_manifest.json",
    "data_quality_report.json",
    "static_analysis_report.json",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parquet_rows(path: Path, columns: list[str] | None = None) -> list[dict[str, Any]]:
    return pq.read_table(path, columns=columns).to_pylist()


def validate_case_rows(rows: list[dict[str, Any]], labels: tuple[str, ...] | None = None) -> None:
    ids = [row.get("case_id") for row in rows]
    if any(not isinstance(case_id, str) or not case_id for case_id in ids):
        raise ValueError("Every case row must have a non-empty case_id")
    if len(ids) != len(set(ids)):
        raise ValueError("Case artifact contains duplicate case_id rows")
    for field in ("judgment", "source"):
        if any(row.get(field) is None for row in rows):
            raise ValueError(f"Case artifact contains NULL {field}")
    if labels is not None:
        unknown = sorted({str(row["judgment"]) for row in rows} - set(labels))
        if unknown:
            raise ValueError(f"Unknown judgment labels: {', '.join(unknown)}")


def validate_finding_joins(
    files: list[dict[str, Any]], findings: list[dict[str, Any]]
) -> None:
    file_keys = [(str(row["case_id"]), str(row["archive_path"])) for row in files]
    if len(file_keys) != len(set(file_keys)):
        raise ValueError("file_features.parquet contains duplicate (case_id, archive_path) keys")
    finding_ids = [str(row["finding_id"]) for row in findings]
    if len(finding_ids) != len(set(finding_ids)):
        raise ValueError("security_features.parquet contains duplicate finding_id values")
    known = set(file_keys)
    for row in findings:
        key = (str(row["case_id"]), str(row["archive_path"]))
        if key not in known:
            raise ValueError(
                "security_features.parquet has an orphan file key: "
                f"({key[0]}, {key[1]})"
            )


def load_inputs(input_dir: Path, labels: tuple[str, ...]) -> dict[str, Any]:
    schemas: dict[str, list[str]] = {}
    hashes: dict[str, str] = {}
    data: dict[str, Any] = {}
    for name, required in REQUIRED_ARTIFACTS.items():
        path = input_dir / name
        if not path.is_file():
            raise ValueError(f"Missing required P1 artifact: {path}")
        schema = pq.read_schema(path)
        columns = set(schema.names)
        missing = sorted(required - columns)
        if missing:
            raise ValueError(f"{name} is missing columns: {', '.join(missing)}")
        schemas[name] = schema.names
        hashes[name] = sha256_file(path)
        data[name] = parquet_rows(path)
    for name in REQUIRED_JSON:
        path = input_dir / name
        if not path.is_file():
            raise ValueError(f"Missing required P1 artifact: {path}")
        hashes[name] = sha256_file(path)
        data[name] = json.loads(path.read_text(encoding="utf-8"))

    cases = data["case_features.parquet"]
    validate_case_rows(cases, labels)
    case_ids = {row["case_id"] for row in cases}
    for name, key in (
        ("file_features.parquet", "case_id"),
        ("security_features.parquet", "case_id"),
        ("case_label_links.parquet", "case_id"),
        ("leakage_clusters.parquet", "case_id"),
    ):
        orphaned = sorted({row[key] for row in data[name]} - case_ids)
        if orphaned:
            raise ValueError(f"{name} has orphan case IDs; first: {orphaned[0]}")
    validate_finding_joins(
        data["file_features.parquet"], data["security_features.parquet"]
    )
    leakage_ids = [row["case_id"] for row in data["leakage_clusters.parquet"]]
    if len(leakage_ids) != len(set(leakage_ids)) or set(leakage_ids) != case_ids:
        raise ValueError("leakage_clusters.parquet must contain exactly one row per case")
    for row in data["near_duplicate_root_skills.parquet"]:
        if row["case_id_a"] not in case_ids or row["case_id_b"] not in case_ids:
            raise ValueError("near_duplicate_root_skills.parquet contains an orphan pair")
    data["schemas"] = schemas
    data["hashes"] = hashes
    return data


def assert_hashes_unchanged(input_dir: Path, original_hashes: dict[str, str]) -> None:
    changed = []
    for name, expected in original_hashes.items():
        actual = sha256_file(input_dir / name)
        if actual != expected:
            changed.append(name)
    if changed:
        raise RuntimeError(f"P1 artifacts changed during P1.5: {', '.join(sorted(changed))}")


def load_verified_ground_truth(dataset_manifest: dict[str, Any]) -> tuple[Path, str, dict[str, Any]]:
    inputs = dataset_manifest.get("inputs", {})
    path_value = inputs.get("ground_truth_path")
    expected_hash = inputs.get("ground_truth_sha256")
    if not path_value or not expected_hash:
        raise ValueError("P1 dataset manifest lacks ground-truth path or SHA-256")
    path = Path(path_value).expanduser().resolve()
    if not path.is_file():
        raise ValueError(f"Ground-truth file does not exist: {path}")
    actual_hash = sha256_file(path)
    if actual_hash != expected_hash:
        raise ValueError("Ground-truth SHA-256 does not match the P1 dataset manifest")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("test_cases"), list):
        raise ValueError("Ground truth must be an object containing a test_cases list")
    return path, actual_hash, payload

