"""Builders for MG4 annotation queues, adjudication, evaluation, and datasets."""
from __future__ import annotations

import csv
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import _check_output_path
from .mg3_contracts import CANDIDATE_EVIDENCE_SCHEMA, CANDIDATE_SCHEMA
from .mg3_validation import validate_mg3_directory
from .mg4_annotation import (
    adjudicate_annotations,
    agreement_metrics,
    annotation_template_rows,
    build_edge_dataset,
    build_queue_rows,
    evaluate_candidates,
    load_split_map,
    sample_candidates,
    validate_annotations,
)
from .mg4_contracts import (
    ADJUDICATED_SCHEMA,
    ANNOTATION_FIELDS,
    ANNOTATION_SCHEMA,
    EDGE_DATASET_SCHEMA,
    EVALUATION_BY_CATEGORY_COLUMNS,
    MG4_ADJUDICATION_SCHEMA_VERSION,
    MG4_ANNOTATION_SCHEMA_VERSION,
    MG4_EDGE_DATASET_SCHEMA_VERSION,
    MG4_EVALUATION_SCHEMA_VERSION,
    MG4_TOOL_VERSION,
    QUEUE_COLUMNS,
    AnnotationStatus,
    EvidenceValidity,
    PolicyVerdict,
    RelationshipVerdict,
    RiskVerdict,
)
from .mg4_validation import (
    validate_mg4_adjudication_directory,
    validate_mg4_edge_dataset_directory,
    validate_mg4_prepare_directory,
)
from .p1_adapter import sha256_file


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _load_mg3_tables(mg3_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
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


def _artifact(path: Path) -> dict[str, Any]:
    return {"sha256": sha256_file(path), "size_bytes": path.stat().st_size}


def _annotation_schema_document() -> dict[str, Any]:
    return {
        "schema_version": MG4_ANNOTATION_SCHEMA_VERSION,
        "fields": [
            {"name": field.name, "type": str(field.type), "nullable": field.nullable}
            for field in ANNOTATION_SCHEMA
        ],
        "verdicts": {
            "evidence_validity": [item.value for item in EvidenceValidity],
            "relationship_verdict": [item.value for item in RelationshipVerdict],
            "policy_verdict": [item.value for item in PolicyVerdict],
            "risk_verdict": [item.value for item in RiskVerdict],
            "annotation_status": [item.value for item in AnnotationStatus],
        },
        "annotation_id_rule": "sha256(schema,candidate_id,reviewer_id,review_round)",
        "review_rounds": {
            "1": "independent_first_review", "2": "independent_second_review",
            "3_or_higher": "explicit_adjudication_only",
        },
        "binary_mapping": {
            "positive": "CONSENSUS/ADJUDICATED + VALID + SUPPORTED + CONFIRMED_RISK",
            "negative": "CONSENSUS/ADJUDICATED + VALID + SUPPORTED + BENIGN_OR_AUTHORIZED",
            "excluded": "single review, disagreement, invalid/insufficient evidence, unsupported relationship, or UNCERTAIN risk",
        },
        "governance": {
            "case_level_benchmark_labels_are_not_edge_labels": True,
            "unannotated_or_absent_edges_are_not_negative": True,
            "review_notes_are_not_model_features": True,
        },
    }


def prepare_mg4(
    *, mg3_dir: Path, output_dir: Path, sample_size: int | None = None,
    seed: int = 42, sampling_mode: str = "stratified",
    split_manifest: Path | None = None, family_aware: bool = False,
    mg2_integration_dir: Path | None = None, policy_file: Path | None = None,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    mg3_dir = mg3_dir.expanduser().resolve()
    protected = (protected_dataset_root or (Path.cwd() / "Project" / "Dataset")).resolve()
    output_dir = _check_output_path(output_dir, protected, mg3_dir)
    validate_mg3_directory(mg3_dir, mg2_integration_dir, policy_file)
    candidates, evidence, candidate_hash = _load_mg3_tables(mg3_dir)
    case_profiles = _load_case_profiles(mg3_dir)
    requested_size = len(candidates) if sample_size is None else sample_size
    split_map = split_metadata = None
    if split_manifest is not None:
        split_map, split_metadata = load_split_map(split_manifest)
        missing = sorted({str(row["case_id"]) for row in candidates} - set(split_map))
        if missing:
            raise ValueError(f"MG3 cases missing from split manifest: {len(missing)}")
    selected, sampling = sample_candidates(
        candidates, sample_size=requested_size, seed=seed, mode=sampling_mode,
        split_map=split_map, family_aware=family_aware, case_profiles=case_profiles,
    )
    sampling["split_manifest"] = split_metadata
    queue = build_queue_rows(
        selected, evidence, candidate_hash=candidate_hash, split_map=split_map,
        case_profiles=case_profiles,
    )
    template = annotation_template_rows(queue)
    evaluation, category_rows = evaluate_candidates(candidates, [])
    evaluation.update(
        {
            "status": "unavailable_no_real_annotations",
            "precision_status": "not_estimable_no_reviewed_candidates",
            "agreement_status": "insufficient_independent_reviews",
        }
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "annotation_queue.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(QUEUE_COLUMNS)); writer.writeheader(); writer.writerows(queue)
    with (output_dir / "annotation_template.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(ANNOTATION_FIELDS)); writer.writeheader(); writer.writerows(template)
    _write_json(output_dir / "annotation_schema.json", _annotation_schema_document())
    _write_json(output_dir / "sampling_manifest.json", sampling)
    annotation_validation = {
        "status": "valid", "queue_count": len(queue), "template_count": len(template),
        "real_annotation_count": 0, "adjudicated_label_count": 0,
        "contains_fabricated_labels": False,
        "ground_truth_status": "not_available_pending_independent_human_review",
    }
    _write_json(output_dir / "annotation_validation.json", annotation_validation)
    _write_json(
        output_dir / "edge_dataset_manifest.json",
        {
            "schema_version": MG4_EDGE_DATASET_SCHEMA_VERSION,
            "status": "not_generated_no_adjudicated_labels",
            "binary_target_mapping": _annotation_schema_document()["binary_mapping"],
            "verified_negative_requirement": "Only consensus/adjudicated BENIGN_OR_AUTHORIZED labels are negatives.",
            "unannotated_edges_are_negative": False,
            "candidate_ids_are_features": False,
            "review_notes_are_features": False,
        },
    )
    _write_json(output_dir / "edge_evaluation.json", evaluation)
    with (output_dir / "edge_evaluation_by_category.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(EVALUATION_BY_CATEGORY_COLUMNS)); writer.writeheader(); writer.writerows(category_rows)
    output_names = (
        "annotation_queue.csv", "annotation_template.csv", "annotation_schema.json",
        "sampling_manifest.json", "annotation_validation.json", "edge_dataset_manifest.json",
        "edge_evaluation.json", "edge_evaluation_by_category.csv",
    )
    manifest = {
        "artifact_kind": "annotation_queue",
        "schema_version": MG4_ANNOTATION_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg4", "version": MG4_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"mg3": str(mg3_dir)},
        "source_artifacts": {
            "risk_edge_candidates": {"sha256": candidate_hash, "row_count": len(candidates)},
            "candidate_evidence": {
                "sha256": sha256_file(mg3_dir / "candidate_evidence.parquet"), "row_count": len(evidence),
            },
            "candidate_coverage": {
                "sha256": sha256_file(mg3_dir / "candidate_coverage.csv"),
                "row_count": len(case_profiles),
            },
            "candidate_manifest": {"sha256": sha256_file(mg3_dir / "candidate_manifest.json")},
        },
        "output_artifacts": {name: _artifact(output_dir / name) for name in output_names},
        "sampling": sampling,
        "real_annotation_count": 0,
        "contains_adjudicated_ground_truth": False,
        "contains_benchmark_labels": False,
        "contains_raw_source_snippets": False,
        "review_required": True,
        "environment": {
            "python": platform.python_version(), "platform": platform.platform(), "pyarrow": pa.__version__,
        },
    }
    _write_json(output_dir / "mg4_manifest.json", manifest)
    return {
        "output_dir": str(output_dir), "population_candidate_count": len(candidates),
        "queue_count": len(queue), "sampling_mode": sampling_mode, "seed": seed,
        "real_annotation_count": 0, "ground_truth_status": annotation_validation["ground_truth_status"],
        "validation_status": "valid",
    }


def _load_annotation_file(path: Path) -> list[dict[str, Any]]:
    path = path.expanduser().resolve()
    if path.suffix.casefold() == ".parquet":
        if not pq.ParquetFile(path).schema_arrow.equals(ANNOTATION_SCHEMA):
            raise ValueError(f"Annotation Parquet schema mismatch: {path}")
        return pq.read_table(path).to_pylist()
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != list(ANNOTATION_FIELDS):
            raise ValueError(f"Annotation CSV schema mismatch: {path}")
        rows = list(reader)
    for row in rows:
        row["review_round"] = int(row["review_round"])
        row["review_notes"] = row["review_notes"] or None
    return rows


def adjudicate_mg4(
    *, mg4_dir: Path, mg3_dir: Path, annotation_files: list[Path], output_dir: Path,
    mg2_integration_dir: Path | None = None, policy_file: Path | None = None,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    mg4_dir, mg3_dir = mg4_dir.resolve(), mg3_dir.resolve()
    validate_mg4_prepare_directory(
        mg4_dir, mg3_dir=mg3_dir, mg2_integration_dir=mg2_integration_dir,
        policy_file=policy_file,
    )
    protected = (protected_dataset_root or (Path.cwd() / "Project" / "Dataset")).resolve()
    output_dir = _check_output_path(output_dir, protected, mg4_dir)
    candidates, _, candidate_hash = _load_mg3_tables(mg3_dir)
    with (mg4_dir / "annotation_queue.csv").open(encoding="utf-8", newline="") as handle:
        queue_ids = {row["candidate_id"] for row in csv.DictReader(handle)}
    queue_candidates = [row for row in candidates if row["candidate_id"] in queue_ids]
    annotations: list[dict[str, Any]] = []
    input_files: dict[str, Any] = {}
    for path in annotation_files:
        resolved = path.expanduser().resolve()
        rows = _load_annotation_file(resolved)
        annotations.extend(rows)
        input_files[str(resolved)] = {"sha256": sha256_file(resolved), "row_count": len(rows)}
    if not annotations:
        raise ValueError("No reviewer annotations were supplied; refusing to create empty adjudicated labels")
    annotations.sort(key=lambda row: (row["candidate_id"], row["review_round"], row["reviewer_id"], row["annotation_id"]))
    validation = validate_annotations(annotations, queue_candidates, candidate_hash=candidate_hash)
    if validation["status"] != "valid":
        raise ValueError("Annotation validation failed: " + "; ".join(validation["errors"]))
    adjudicated = adjudicate_annotations(annotations, queue_candidates, candidate_hash=candidate_hash)
    agreement = agreement_metrics(annotations)
    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(annotations, schema=ANNOTATION_SCHEMA), output_dir / "reviewer_annotations.parquet", compression="zstd")
    pq.write_table(pa.Table.from_pylist(adjudicated, schema=ADJUDICATED_SCHEMA), output_dir / "adjudicated_labels.parquet", compression="zstd")
    _write_json(output_dir / "annotation_validation.json", validation)
    _write_json(output_dir / "agreement_metrics.json", agreement)
    output_names = (
        "reviewer_annotations.parquet", "adjudicated_labels.parquet",
        "annotation_validation.json", "agreement_metrics.json",
    )
    manifest = {
        "artifact_kind": "reviewer_annotations_and_adjudication",
        "schema_version": MG4_ADJUDICATION_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg4", "version": MG4_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"mg4_queue": str(mg4_dir), "mg3": str(mg3_dir)},
        "input_annotation_files": input_files,
        "source_artifacts": {"risk_edge_candidates": {"sha256": candidate_hash}},
        "output_artifacts": {name: _artifact(output_dir / name) for name in output_names},
        "annotation_count": len(annotations), "adjudicated_candidate_count": len(adjudicated),
        "consensus_count": sum(row["adjudication_status"] == "CONSENSUS" for row in adjudicated),
        "explicit_adjudication_count": sum(row["adjudication_status"] == "ADJUDICATED" for row in adjudicated),
        "single_review_count": sum(row["adjudication_status"] == "SINGLE_REVIEW" for row in adjudicated),
        "unresolved_disagreement_count": sum(row["adjudication_status"] == "UNRESOLVED_DISAGREEMENT" for row in adjudicated),
        "binary_eligible_count": sum(row["binary_target"] in {0, 1} for row in adjudicated),
        "original_annotations_preserved": True,
    }
    _write_json(output_dir / "adjudication_manifest.json", manifest)
    return {
        "output_dir": str(output_dir), "annotation_count": len(annotations),
        "adjudicated_candidate_count": len(adjudicated),
        "binary_eligible_count": manifest["binary_eligible_count"],
        "agreement_status": agreement["status"], "validation_status": "valid",
    }


def _load_reference(path: Path) -> list[dict[str, Any]]:
    with path.expanduser().resolve().open(encoding="utf-8", newline="") as handle:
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


def evaluate_mg4(
    *, mg3_dir: Path, adjudication_dir: Path, output_dir: Path,
    reference_file: Path | None = None, reference_complete: bool = False,
    seed: int = 42, bootstrap_repetitions: int = 1000,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    mg3_dir, adjudication_dir = mg3_dir.resolve(), adjudication_dir.resolve()
    validate_mg4_adjudication_directory(adjudication_dir, mg3_dir=mg3_dir)
    if reference_complete and reference_file is None:
        raise ValueError("Recall requires an explicit complete independent reference file")
    protected = (protected_dataset_root or (Path.cwd() / "Project" / "Dataset")).resolve()
    output_dir = _check_output_path(output_dir, protected, adjudication_dir)
    candidates, _, _ = _load_mg3_tables(mg3_dir)
    adjudicated = pq.read_table(adjudication_dir / "adjudicated_labels.parquet").to_pylist()
    annotations = pq.read_table(adjudication_dir / "reviewer_annotations.parquet").to_pylist()
    reference = _load_reference(reference_file) if reference_file is not None else None
    metrics, categories = evaluate_candidates(
        candidates, adjudicated, reference_rows=reference,
        reference_complete=reference_complete, seed=seed,
        bootstrap_repetitions=bootstrap_repetitions,
    )
    metrics["agreement"] = agreement_metrics(annotations)
    metrics["policy_verdict_agreement"] = metrics["agreement"]["dimensions"]["policy_verdict"]
    metrics["metric_scope"] = "candidate_quality_against_reviewed_edge_labels"
    output_dir.mkdir(parents=True, exist_ok=True)
    _write_json(output_dir / "edge_evaluation.json", metrics)
    with (output_dir / "edge_evaluation_by_category.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(EVALUATION_BY_CATEGORY_COLUMNS)); writer.writeheader(); writer.writerows(categories)
    manifest = {
        "artifact_kind": "edge_evaluation",
        "schema_version": MG4_EVALUATION_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg4", "version": MG4_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"mg3": str(mg3_dir), "adjudication": str(adjudication_dir)},
        "reference_file": str(reference_file.resolve()) if reference_file else None,
        "reference_file_sha256": sha256_file(reference_file.resolve()) if reference_file else None,
        "reference_complete_declared": reference_complete,
        "reference_independence_declared": reference_complete,
        "source_artifacts": {
            "risk_edge_candidates": {
                "sha256": sha256_file(mg3_dir / "risk_edge_candidates.parquet")
            },
            "adjudicated_labels": {
                "sha256": sha256_file(adjudication_dir / "adjudicated_labels.parquet")
            },
        },
        "seed": seed, "bootstrap_repetitions": bootstrap_repetitions,
        "recall_status": metrics["recall_status"],
        "output_artifacts": {
            name: _artifact(output_dir / name)
            for name in ("edge_evaluation.json", "edge_evaluation_by_category.csv")
        },
    }
    _write_json(output_dir / "evaluation_manifest.json", manifest)
    return {
        "output_dir": str(output_dir), "reviewed_candidate_count": metrics["reviewed_candidate_count"],
        "precision": metrics["precision"], "recall": metrics["recall"], "f1": metrics["f1"],
        "recall_status": metrics["recall_status"],
    }


def export_mg4_dataset(
    *, mg3_dir: Path, adjudication_dir: Path, split_manifest: Path,
    output_dir: Path, protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    mg3_dir, adjudication_dir = mg3_dir.resolve(), adjudication_dir.resolve()
    validate_mg4_adjudication_directory(adjudication_dir, mg3_dir=mg3_dir)
    protected = (protected_dataset_root or (Path.cwd() / "Project" / "Dataset")).resolve()
    output_dir = _check_output_path(output_dir, protected, adjudication_dir)
    candidates, _, candidate_hash = _load_mg3_tables(mg3_dir)
    adjudicated = pq.read_table(adjudication_dir / "adjudicated_labels.parquet").to_pylist()
    split_map, split_metadata = load_split_map(split_manifest)
    rows = build_edge_dataset(candidates, adjudicated, split_map)
    if not rows:
        raise ValueError("No consensus/adjudicated binary labels are eligible for dataset export")
    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pylist(rows, schema=EDGE_DATASET_SCHEMA), output_dir / "edge_dataset.parquet", compression="zstd")
    validation = {
        "status": "valid", "row_count": len(rows),
        "positive_count": sum(row["binary_target"] == 1 for row in rows),
        "verified_negative_count": sum(row["binary_target"] == 0 for row in rows),
        "crossing_group_count": 0, "case_partition_count": len({row["case_id"] for row in rows}),
        "unannotated_edges_used_as_negative": False,
    }
    _write_json(output_dir / "edge_dataset_validation.json", validation)
    manifest = {
        "artifact_kind": "edge_dataset", "schema_version": MG4_EDGE_DATASET_SCHEMA_VERSION,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"mg3": str(mg3_dir), "adjudication": str(adjudication_dir)},
        "input_files": {"split_manifest": str(split_manifest.resolve())},
        "source_artifacts": {
            "risk_edge_candidates": {"sha256": candidate_hash},
            "adjudicated_labels": {"sha256": sha256_file(adjudication_dir / "adjudicated_labels.parquet")},
            "split_manifest": {"sha256": split_metadata["sha256"]},
        },
        "output_artifacts": {
            "edge_dataset.parquet": _artifact(output_dir / "edge_dataset.parquet"),
            "edge_dataset_validation.json": _artifact(output_dir / "edge_dataset_validation.json"),
        },
        "row_count": len(rows),
        "identifier_columns_not_features": ["candidate_id", "case_id"],
        "partition_column_not_feature": "partition",
        "review_notes_included": False, "benchmark_labels_included": False,
        "negative_sampling_policy": "reviewed_benign_or_authorized_only",
    }
    _write_json(output_dir / "edge_dataset_manifest.json", manifest)
    validate_mg4_edge_dataset_directory(output_dir, mg3_dir=mg3_dir)
    return {"output_dir": str(output_dir), **validation}
