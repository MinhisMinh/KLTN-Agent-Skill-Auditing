"""Validation for MG5 feature, training-gate, and evaluated baseline artifacts."""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .mg3_contracts import CANDIDATE_EVIDENCE_SCHEMA, CANDIDATE_SCHEMA
from .mg3_validation import _load_mg2_tables, validate_mg3_directory
from .mg4_annotation import load_split_map
from .mg4_contracts import EDGE_DATASET_SCHEMA
from .mg4_validation import validate_mg4_edge_dataset_directory
from .mg5_contracts import (
    BASELINE_PREDICTION_SCHEMA,
    CANDIDATE_FEATURE_SCHEMA,
    FEATURE_ALLOWLIST,
    FORBIDDEN_PREDICTOR_NAMES,
    MG5_EVALUATION_SCHEMA_VERSION,
    MG5_FEATURE_SCHEMA_VERSION,
    MG5_MG6_INTERFACE_VERSION,
)
from .mg5_evaluation import evaluate_baseline_predictions
from .mg5_features import build_candidate_features, feature_audit, validate_feature_rows
from .mg5_rules import rule_coverage
from .p1_adapter import sha256_file


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return value


def _check_hashes(directory: Path, artifacts: dict[str, Any]) -> None:
    for name, metadata in artifacts.items():
        path = directory / name
        if not path.is_file():
            raise FileNotFoundError(f"Missing declared MG5 artifact: {path}")
        if sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"):
            raise ValueError(f"MG5 artifact hash/size mismatch: {name}")


def _coverage(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def validate_mg5_feature_directory(
    output_dir: Path, *, mg3_dir: Path | None = None,
    mg2_integration_dir: Path | None = None, policy_file: Path | None = None,
) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    manifest = _load_json(output_dir / "feature_manifest.json")
    if manifest.get("artifact_kind") != "mg5_label_free_candidate_features":
        raise ValueError("Not an MG5 feature directory")
    if manifest.get("schema_version") != MG5_FEATURE_SCHEMA_VERSION:
        raise ValueError("Unsupported MG5 feature schema")
    resolved_mg3 = (mg3_dir or Path(manifest["input_directories"]["mg3"])).resolve()
    resolved_integration = (
        mg2_integration_dir or Path(manifest["input_directories"]["mg2_integration"])
    ).resolve()
    policy_metadata = manifest.get("input_files", {}).get("trusted_policy")
    resolved_policy = policy_file
    if resolved_policy is None and policy_metadata is not None:
        resolved_policy = Path(policy_metadata["path"])
    if policy_metadata is not None and sha256_file(Path(policy_metadata["path"])) != policy_metadata["sha256"]:
        raise ValueError("MG5 trusted policy source is stale")
    validate_mg3_directory(resolved_mg3, resolved_integration, resolved_policy)
    _check_hashes(output_dir, manifest.get("output_artifacts", {}))
    source_paths = {
        "risk_edge_candidates": resolved_mg3 / "risk_edge_candidates.parquet",
        "candidate_evidence": resolved_mg3 / "candidate_evidence.parquet",
        "candidate_coverage": resolved_mg3 / "candidate_coverage.csv",
        "mg3_input_contract": resolved_integration / "mg3_input_contract.json",
    }
    for name, path in source_paths.items():
        if sha256_file(path) != manifest["source_artifacts"][name]["sha256"]:
            raise ValueError(f"MG5 source artifact is stale: {name}")
    candidate_path = resolved_mg3 / "risk_edge_candidates.parquet"
    evidence_path = resolved_mg3 / "candidate_evidence.parquet"
    if not pq.ParquetFile(candidate_path).schema_arrow.equals(CANDIDATE_SCHEMA):
        raise ValueError("MG3 candidate schema mismatch")
    if not pq.ParquetFile(evidence_path).schema_arrow.equals(CANDIDATE_EVIDENCE_SCHEMA):
        raise ValueError("MG3 evidence schema mismatch")
    feature_path = output_dir / "candidate_features.parquet"
    if not pq.ParquetFile(feature_path).schema_arrow.equals(CANDIDATE_FEATURE_SCHEMA):
        raise ValueError("MG5 candidate feature schema mismatch")
    candidates = pq.read_table(candidate_path).to_pylist()
    evidence = pq.read_table(evidence_path).to_pylist()
    contract = _load_json(resolved_integration / "mg3_input_contract.json")
    operations, flows, assessments = _load_mg2_tables(contract)
    mg3_manifest = _load_json(resolved_mg3 / "candidate_manifest.json")
    expected = build_candidate_features(
        candidates, evidence, operations, flows, assessments,
        _coverage(resolved_mg3 / "candidate_coverage.csv"),
        trusted_policy_available=mg3_manifest.get("policy_binding", {}).get("status") == "provided",
    )
    stored = pq.read_table(feature_path).to_pylist()
    if stored != expected:
        raise ValueError("MG5 features differ from deterministic regeneration")
    report = validate_feature_rows(stored, candidates)
    if report["status"] != "valid":
        raise ValueError("Stored MG5 features are invalid: " + "; ".join(report["errors"]))
    stored_audit = _load_json(output_dir / "dataset_audit.json")
    expected_audit = feature_audit(stored)
    for key, value in expected_audit.items():
        if stored_audit.get(key) != value:
            raise ValueError(f"MG5 dataset audit differs for {key}")
    if _load_json(output_dir / "rule_coverage.json") != rule_coverage(stored):
        raise ValueError("MG5 rule coverage differs from deterministic regeneration")
    schema = _load_json(output_dir / "feature_schema.json")
    if schema.get("schema_version") != MG5_FEATURE_SCHEMA_VERSION:
        raise ValueError("MG5 feature schema document version mismatch")
    if tuple(schema.get("predictive_feature_allowlist", [])) != FEATURE_ALLOWLIST:
        raise ValueError("MG5 feature allowlist differs from the contract")
    if set(FEATURE_ALLOWLIST) & FORBIDDEN_PREDICTOR_NAMES:
        raise ValueError("MG5 feature allowlist contains forbidden leakage fields")
    mg6 = _load_json(output_dir / "mg6_feature_contract.json")
    if mg6.get("interface_version") != MG5_MG6_INTERFACE_VERSION or mg6.get("labels_included") is not False:
        raise ValueError("MG6 feature contract is invalid")
    return {
        "status": "valid", "artifact_kind": "mg5_label_free_candidate_features",
        "feature_row_count": len(stored), "candidate_count": len(candidates),
        "predictive_feature_count": len(FEATURE_ALLOWLIST),
        "contains_labels": False, "forbidden_feature_count": 0,
    }


def validate_mg5_training_directory(output_dir: Path) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    manifest = _load_json(output_dir / "training_manifest.json")
    if manifest.get("schema_version") != MG5_EVALUATION_SCHEMA_VERSION:
        raise ValueError("Unsupported MG5 training/evaluation schema")
    features_dir = Path(manifest["input_directories"]["features"]).resolve()
    validate_mg5_feature_directory(features_dir)
    split_path = Path(manifest["split_manifest"]["path"]).resolve()
    split_map, split_metadata = load_split_map(split_path)
    if split_metadata["sha256"] != manifest["split_manifest"]["sha256"]:
        raise ValueError("MG5 split manifest is stale")
    _check_hashes(output_dir, manifest.get("output_artifacts", {}))
    source_artifacts = manifest.get("source_artifacts", {})
    for name, path in (
        ("feature_manifest", features_dir / "feature_manifest.json"),
        ("candidate_features", features_dir / "candidate_features.parquet"),
    ):
        metadata = source_artifacts.get(name)
        if metadata is not None and (
            sha256_file(path) != metadata.get("sha256")
            or path.stat().st_size != metadata.get("size_bytes")
        ):
            raise ValueError(f"MG5 training source is stale: {name}")
    artifact_kind = manifest.get("artifact_kind")
    if artifact_kind == "mg5_training_gate":
        for name, filename in (
            ("mg4_annotation_validation", "annotation_validation.json"),
            ("mg4_sampling_manifest", "sampling_manifest.json"),
        ):
            metadata = source_artifacts.get(name)
            path = Path(manifest["input_directories"]["mg4_dataset"]) / filename
            if metadata is not None and (
                not path.is_file() or sha256_file(path) != metadata.get("sha256")
                or path.stat().st_size != metadata.get("size_bytes")
            ):
                raise ValueError(f"MG5 MG4 source is stale: {name}")
        eligibility = _load_json(output_dir / "training_eligibility.json")
        if eligibility.get("status") != "insufficient_ground_truth":
            raise ValueError("MG5 training gate does not record insufficient ground truth")
        unexpected_predictions = int((output_dir / "baseline_predictions.parquet").exists())
        unexpected_models = len(list(output_dir.glob("models_*.pkl")))
        if unexpected_predictions or unexpected_models:
            raise ValueError("Insufficient-ground-truth output contains predictions or models")
        return {
            "status": "valid_insufficient_ground_truth_gate",
            "artifact_kind": artifact_kind,
            "eligible_label_count": int(eligibility.get("eligible_label_count", 0)),
            "unexpected_prediction_artifact_count": unexpected_predictions,
            "unexpected_model_artifact_count": unexpected_models,
        }
    if artifact_kind != "mg5_supervised_baselines":
        raise ValueError("Not a recognized MG5 training directory")
    mg4_dir = Path(manifest["input_directories"]["mg4_dataset"]).resolve()
    feature_manifest = _load_json(features_dir / "feature_manifest.json")
    mg3_dir = Path(feature_manifest["input_directories"]["mg3"])
    validate_mg4_edge_dataset_directory(mg4_dir, mg3_dir=mg3_dir)
    labels_path = mg4_dir / "edge_dataset.parquet"
    if not pq.ParquetFile(labels_path).schema_arrow.equals(EDGE_DATASET_SCHEMA):
        raise ValueError("MG4 edge dataset schema mismatch")
    prediction_path = output_dir / "baseline_predictions.parquet"
    if not pq.ParquetFile(prediction_path).schema_arrow.equals(BASELINE_PREDICTION_SCHEMA):
        raise ValueError("MG5 prediction schema mismatch")
    features = {str(row["candidate_id"]): row for row in pq.read_table(features_dir / "candidate_features.parquet").to_pylist()}
    labels = {str(row["candidate_id"]): row for row in pq.read_table(labels_path).to_pylist()}
    predictions = pq.read_table(prediction_path).to_pylist()
    for row in predictions:
        feature = features.get(str(row["candidate_id"]))
        label = labels.get(str(row["candidate_id"]))
        if feature is None or label is None:
            raise ValueError("MG5 prediction has no feature/label join")
        split = split_map.get(str(row["case_id"]))
        if split is None or row["partition"] != split["partition"] or row["partition"] != label["partition"]:
            raise ValueError("MG5 prediction violates the grouped split")
        if int(row["binary_target"]) != int(label["binary_target"]):
            raise ValueError("MG5 prediction target differs from MG4")
    expected_metrics, _ = evaluate_baseline_predictions(
        predictions, seed=int(manifest["seed"]),
        bootstrap_repetitions=int(manifest["bootstrap_repetitions"]),
    )
    if _load_json(output_dir / "baseline_metrics.json") != expected_metrics:
        raise ValueError("MG5 metrics differ from deterministic regeneration")
    return {
        "status": "valid", "artifact_kind": artifact_kind,
        "prediction_row_count": len(predictions),
        "labeled_candidate_count": len(labels), "crossing_group_count": 0,
    }


def validate_mg5_directory(output_dir: Path, **kwargs: Any) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    if (output_dir / "feature_manifest.json").is_file():
        return validate_mg5_feature_directory(output_dir, **kwargs)
    if (output_dir / "training_manifest.json").is_file():
        return validate_mg5_training_directory(output_dir)
    raise FileNotFoundError("No recognized MG5 manifest found")
