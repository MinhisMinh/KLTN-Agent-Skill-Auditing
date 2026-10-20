"""Validation for MG4 queue, reviewer, adjudication, and dataset artifacts."""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq

from .mg3_contracts import CANDIDATE_EVIDENCE_SCHEMA, CANDIDATE_SCHEMA
from .mg3_validation import validate_mg3_directory
from .mg4_annotation import (
    adjudicate_annotations,
    annotation_template_rows,
    build_edge_dataset,
    build_queue_rows,
    load_split_map,
    sample_candidates,
    evaluate_candidates,
    agreement_metrics,
    validate_annotations,
)
from .mg4_contracts import (
    ADJUDICATED_SCHEMA,
    ANNOTATION_FIELDS,
    ANNOTATION_SCHEMA,
    EDGE_DATASET_SCHEMA,
    QUEUE_COLUMNS,
    MG4_ANNOTATION_SCHEMA_VERSION,
    MG4_EVALUATION_SCHEMA_VERSION,
    RiskVerdict,
)
from .p1_adapter import sha256_file


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return value


def _load_mg3(mg3_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    candidate_path = mg3_dir / "risk_edge_candidates.parquet"
    evidence_path = mg3_dir / "candidate_evidence.parquet"
    if not pq.ParquetFile(candidate_path).schema_arrow.equals(CANDIDATE_SCHEMA):
        raise ValueError("MG3 candidate schema mismatch")
    if not pq.ParquetFile(evidence_path).schema_arrow.equals(CANDIDATE_EVIDENCE_SCHEMA):
        raise ValueError("MG3 evidence schema mismatch")
    return (
        pq.read_table(candidate_path).to_pylist(),
        pq.read_table(evidence_path).to_pylist(),
        sha256_file(candidate_path),
    )


def _load_case_profiles(mg3_dir: Path) -> dict[str, dict[str, Any]]:
    with (mg3_dir / "candidate_coverage.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    return {str(row["case_id"]): row for row in rows}


def _check_hashes(directory: Path, artifacts: dict[str, Any]) -> None:
    for name, metadata in artifacts.items():
        path = directory / name
        if not path.is_file():
            raise FileNotFoundError(f"Missing declared MG4 artifact: {path}")
        if sha256_file(path) != metadata.get("sha256") or path.stat().st_size != metadata.get("size_bytes"):
            raise ValueError(f"MG4 artifact hash/size mismatch: {name}")


def validate_mg4_prepare_directory(
    output_dir: Path, mg3_dir: Path | None = None,
    mg2_integration_dir: Path | None = None, policy_file: Path | None = None,
) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    manifest = _load_json(output_dir / "mg4_manifest.json")
    if manifest.get("artifact_kind") != "annotation_queue":
        raise ValueError("Not an MG4 annotation queue directory")
    resolved_mg3 = (mg3_dir or Path(manifest["input_directories"]["mg3"])).expanduser().resolve()
    validate_mg3_directory(resolved_mg3, mg2_integration_dir, policy_file)
    candidates, evidence, candidate_hash = _load_mg3(resolved_mg3)
    case_profiles = _load_case_profiles(resolved_mg3)
    if candidate_hash != manifest.get("source_artifacts", {}).get("risk_edge_candidates", {}).get("sha256"):
        raise ValueError("MG4 candidate source hash mismatch")
    _check_hashes(output_dir, manifest.get("output_artifacts", {}))
    with (output_dir / "annotation_queue.csv").open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        queue = list(reader)
        if reader.fieldnames != list(QUEUE_COLUMNS):
            raise ValueError("MG4 annotation queue schema mismatch")
    with (output_dir / "annotation_template.csv").open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        template = list(reader)
        if reader.fieldnames != list(ANNOTATION_FIELDS):
            raise ValueError("MG4 annotation template schema mismatch")
    if len({row["candidate_id"] for row in queue}) != len(queue):
        raise ValueError("MG4 queue has duplicate candidates")
    split_map = None
    sampling = _load_json(output_dir / "sampling_manifest.json")
    split_metadata = sampling.get("split_manifest")
    if split_metadata is not None:
        split_path = Path(split_metadata["path"])
        if sha256_file(split_path) != split_metadata["sha256"]:
            raise ValueError("MG4 split manifest is stale")
        split_map, regenerated_metadata = load_split_map(split_path)
        if regenerated_metadata != split_metadata:
            raise ValueError("MG4 split metadata differs from source")
    selected, regenerated_sampling = sample_candidates(
        candidates,
        sample_size=int(sampling["requested_sample_size"]),
        seed=int(sampling["seed"]), mode=str(sampling["sampling_mode"]),
        split_map=split_map, family_aware=bool(sampling["family_aware"]),
        case_profiles=case_profiles,
    )
    regenerated_sampling["split_manifest"] = split_metadata
    if regenerated_sampling != sampling:
        raise ValueError("MG4 sampling manifest differs from deterministic regeneration")
    expected_queue = build_queue_rows(
        selected, evidence, candidate_hash=candidate_hash, split_map=split_map,
        case_profiles=case_profiles,
    )
    normalized_queue = [
        {key: "" if value is None else str(value) for key, value in row.items()}
        for row in expected_queue
    ]
    if queue != normalized_queue:
        raise ValueError("MG4 annotation queue differs from deterministic regeneration")
    expected_template = annotation_template_rows(expected_queue)
    normalized_template = [
        {key: "" if value is None else str(value) for key, value in row.items()}
        for row in expected_template
    ]
    if template != normalized_template:
        raise ValueError("MG4 annotation template differs from queue")
    schema_document = _load_json(output_dir / "annotation_schema.json")
    if schema_document.get("schema_version") != MG4_ANNOTATION_SCHEMA_VERSION:
        raise ValueError("Unsupported MG4 annotation schema document")
    validation = _load_json(output_dir / "annotation_validation.json")
    if validation.get("status") != "valid" or validation.get("real_annotation_count") != 0:
        raise ValueError("Prepared MG4 queue must not claim real annotations")
    return {
        "status": "valid", "artifact_kind": "annotation_queue",
        "population_candidate_count": len(candidates), "queue_count": len(queue),
        "real_annotation_count": 0, "source_candidate_hash": candidate_hash,
    }


def validate_mg4_adjudication_directory(
    output_dir: Path, *, mg3_dir: Path | None = None,
) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    manifest = _load_json(output_dir / "adjudication_manifest.json")
    if manifest.get("artifact_kind") != "reviewer_annotations_and_adjudication":
        raise ValueError("Not an MG4 adjudication directory")
    resolved_mg3 = (mg3_dir or Path(manifest["input_directories"]["mg3"])).expanduser().resolve()
    candidates, _, candidate_hash = _load_mg3(resolved_mg3)
    if candidate_hash != manifest.get("source_artifacts", {}).get("risk_edge_candidates", {}).get("sha256"):
        raise ValueError("Adjudication candidate source hash mismatch")
    _check_hashes(output_dir, manifest.get("output_artifacts", {}))
    annotations_path = output_dir / "reviewer_annotations.parquet"
    adjudicated_path = output_dir / "adjudicated_labels.parquet"
    if not pq.ParquetFile(annotations_path).schema_arrow.equals(ANNOTATION_SCHEMA):
        raise ValueError("Reviewer annotation schema mismatch")
    if not pq.ParquetFile(adjudicated_path).schema_arrow.equals(ADJUDICATED_SCHEMA):
        raise ValueError("Adjudicated label schema mismatch")
    annotations = pq.read_table(annotations_path).to_pylist()
    adjudicated = pq.read_table(adjudicated_path).to_pylist()
    annotation_report = validate_annotations(annotations, candidates, candidate_hash=candidate_hash)
    if annotation_report["status"] != "valid":
        raise ValueError("Stored annotations are invalid: " + "; ".join(annotation_report["errors"]))
    expected = adjudicate_annotations(annotations, candidates, candidate_hash=candidate_hash)
    if adjudicated != expected:
        raise ValueError("Adjudicated labels differ from deterministic regeneration")
    if _load_json(output_dir / "annotation_validation.json") != annotation_report:
        raise ValueError("Stored annotation validation differs from deterministic regeneration")
    if _load_json(output_dir / "agreement_metrics.json") != agreement_metrics(annotations):
        raise ValueError("Stored agreement metrics differ from deterministic regeneration")
    return {
        "status": "valid", "artifact_kind": "reviewer_annotations_and_adjudication",
        "annotation_count": len(annotations), "adjudicated_candidate_count": len(adjudicated),
        "binary_eligible_count": sum(row["binary_target"] in {0, 1} for row in adjudicated),
    }


def validate_mg4_edge_dataset_directory(output_dir: Path, *, mg3_dir: Path | None = None) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    manifest = _load_json(output_dir / "edge_dataset_manifest.json")
    if manifest.get("artifact_kind") != "edge_dataset":
        raise ValueError("Not an MG4 edge dataset directory")
    _check_hashes(output_dir, manifest.get("output_artifacts", {}))
    resolved_mg3 = (mg3_dir or Path(manifest["input_directories"]["mg3"])).expanduser().resolve()
    candidates, _, _ = _load_mg3(resolved_mg3)
    adjudication_dir = Path(manifest["input_directories"]["adjudication"]).resolve()
    validate_mg4_adjudication_directory(adjudication_dir, mg3_dir=resolved_mg3)
    adjudicated = pq.read_table(adjudication_dir / "adjudicated_labels.parquet").to_pylist()
    split_path = Path(manifest["input_files"]["split_manifest"]).resolve()
    split_map, split_metadata = load_split_map(split_path)
    if split_metadata["sha256"] != manifest["source_artifacts"]["split_manifest"]["sha256"]:
        raise ValueError("Edge dataset split hash mismatch")
    dataset_path = output_dir / "edge_dataset.parquet"
    if not pq.ParquetFile(dataset_path).schema_arrow.equals(EDGE_DATASET_SCHEMA):
        raise ValueError("Edge dataset schema mismatch")
    rows = pq.read_table(dataset_path).to_pylist()
    expected = build_edge_dataset(candidates, adjudicated, split_map)
    if rows != expected:
        raise ValueError("Edge dataset differs from deterministic regeneration")
    if any(row["binary_target"] == 0 and not row["verified_negative"] for row in rows):
        raise ValueError("Edge dataset contains an unverified negative")
    expected_validation = {
        "status": "valid", "row_count": len(rows),
        "positive_count": sum(row["binary_target"] == 1 for row in rows),
        "verified_negative_count": sum(row["binary_target"] == 0 for row in rows),
        "crossing_group_count": 0,
        "case_partition_count": len({row["case_id"] for row in rows}),
        "unannotated_edges_used_as_negative": False,
    }
    if _load_json(output_dir / "edge_dataset_validation.json") != expected_validation:
        raise ValueError("Edge dataset validation summary differs from regenerated values")
    return {
        "status": "valid", "artifact_kind": "edge_dataset", "row_count": len(rows),
        "positive_count": sum(row["binary_target"] == 1 for row in rows),
        "verified_negative_count": sum(row["binary_target"] == 0 for row in rows),
        "crossing_group_count": 0,
    }


def _load_reference(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {"case_id", "candidate_type", "source_entity_id", "target_entity_id", "risk_verdict"}
        if reader.fieldnames is None or not required <= set(reader.fieldnames):
            raise ValueError("Independent reference file schema is incomplete")
        rows = list(reader)
    keys = [
        (row["case_id"], row["candidate_type"], row["source_entity_id"], row["target_entity_id"])
        for row in rows
    ]
    if len(keys) != len(set(keys)):
        raise ValueError("Independent reference file contains duplicate operation pairs")
    allowed_risk = {item.value for item in RiskVerdict}
    if any(row["risk_verdict"] not in allowed_risk for row in rows):
        raise ValueError("Independent reference file contains an unsupported risk verdict")
    return rows


def validate_mg4_evaluation_directory(
    output_dir: Path, *, mg3_dir: Path | None = None,
) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    manifest = _load_json(output_dir / "evaluation_manifest.json")
    if manifest.get("artifact_kind") != "edge_evaluation":
        raise ValueError("Not an MG4 evaluation directory")
    if manifest.get("schema_version") != MG4_EVALUATION_SCHEMA_VERSION:
        raise ValueError("Unsupported MG4 evaluation schema")
    _check_hashes(output_dir, manifest.get("output_artifacts", {}))
    resolved_mg3 = (mg3_dir or Path(manifest["input_directories"]["mg3"])).resolve()
    adjudication_dir = Path(manifest["input_directories"]["adjudication"]).resolve()
    validate_mg4_adjudication_directory(adjudication_dir, mg3_dir=resolved_mg3)
    candidates, _, _ = _load_mg3(resolved_mg3)
    adjudicated = pq.read_table(adjudication_dir / "adjudicated_labels.parquet").to_pylist()
    annotations = pq.read_table(adjudication_dir / "reviewer_annotations.parquet").to_pylist()
    reference_path = (
        Path(manifest["reference_file"]).resolve()
        if manifest.get("reference_file") else None
    )
    if reference_path is not None:
        if sha256_file(reference_path) != manifest.get("reference_file_sha256"):
            raise ValueError("MG4 independent reference file is stale")
        reference = _load_reference(reference_path)
    else:
        reference = None
    expected_metrics, expected_categories = evaluate_candidates(
        candidates, adjudicated, reference_rows=reference,
        reference_complete=bool(manifest["reference_complete_declared"]),
        seed=int(manifest["seed"]),
        bootstrap_repetitions=int(manifest["bootstrap_repetitions"]),
    )
    expected_metrics["agreement"] = agreement_metrics(annotations)
    expected_metrics["policy_verdict_agreement"] = expected_metrics["agreement"]["dimensions"]["policy_verdict"]
    expected_metrics["metric_scope"] = "candidate_quality_against_reviewed_edge_labels"
    if _load_json(output_dir / "edge_evaluation.json") != expected_metrics:
        raise ValueError("MG4 evaluation metrics differ from deterministic regeneration")
    with (output_dir / "edge_evaluation_by_category.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        stored_categories = list(csv.DictReader(handle))
    normalized_expected = [
        {key: "" if value is None else str(value) for key, value in row.items()}
        for row in expected_categories
    ]
    if stored_categories != normalized_expected:
        raise ValueError("MG4 category metrics differ from deterministic regeneration")
    return {
        "status": "valid", "artifact_kind": "edge_evaluation",
        "reviewed_candidate_count": expected_metrics["reviewed_candidate_count"],
        "recall_status": expected_metrics["recall_status"],
    }


def validate_mg4_directory(output_dir: Path, **kwargs: Any) -> dict[str, Any]:
    output_dir = output_dir.expanduser().resolve()
    if (output_dir / "mg4_manifest.json").is_file():
        return validate_mg4_prepare_directory(output_dir, **kwargs)
    if (output_dir / "adjudication_manifest.json").is_file():
        return validate_mg4_adjudication_directory(output_dir, mg3_dir=kwargs.get("mg3_dir"))
    if (output_dir / "edge_dataset_manifest.json").is_file():
        return validate_mg4_edge_dataset_directory(output_dir, mg3_dir=kwargs.get("mg3_dir"))
    if (output_dir / "evaluation_manifest.json").is_file():
        return validate_mg4_evaluation_directory(output_dir, mg3_dir=kwargs.get("mg3_dir"))
    raise FileNotFoundError("No recognized MG4 manifest found")
