"""Builders for MG5 label-free features and leakage-safe non-GNN baselines."""
from __future__ import annotations

import csv
import json
import pickle
import platform
import time
import tracemalloc
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import _check_output_path
from .mg3_contracts import CANDIDATE_EVIDENCE_SCHEMA, CANDIDATE_SCHEMA
from .mg3_validation import _load_mg2_tables, validate_mg3_directory
from .mg4_annotation import load_split_map
from .mg4_contracts import EDGE_DATASET_SCHEMA
from .mg4_validation import validate_mg4_edge_dataset_directory
from .mg5_contracts import (
    ABLATION_FEATURES,
    ABLATION_METRICS_COLUMNS,
    BASELINE_PREDICTION_SCHEMA,
    CANDIDATE_FEATURE_SCHEMA,
    FEATURE_ALLOWLIST,
    FEATURE_GROUPS,
    FORBIDDEN_PREDICTOR_NAMES,
    IDENTIFIER_COLUMNS,
    METRICS_BY_GROUP_COLUMNS,
    MG5_EVALUATION_SCHEMA_VERSION,
    MG5_FEATURE_SCHEMA_VERSION,
    MG5_MG6_INTERFACE_VERSION,
    MG5_PREDICTION_SCHEMA_VERSION,
    MG5_TOOL_VERSION,
    NON_PREDICTIVE_COLUMNS,
)
from .mg5_evaluation import evaluate_baseline_predictions
from .mg5_features import build_candidate_features, feature_audit, validate_feature_rows
from .mg5_models import (
    MODEL_CONFIGS,
    ModelDependencyUnavailable,
    feature_view_applicability,
    fit_predict_models,
    sklearn_availability,
    training_eligibility,
)
from .mg5_rules import RULE_DEFINITIONS, apply_rule_baselines, rule_coverage
from .p1_adapter import sha256_file


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _artifact(path: Path) -> dict[str, Any]:
    return {"sha256": sha256_file(path), "size_bytes": path.stat().st_size}


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} is not a JSON object")
    return value


def _load_coverage(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _feature_schema_document() -> dict[str, Any]:
    return {
        "schema_version": MG5_FEATURE_SCHEMA_VERSION,
        "fields": [
            {"name": field.name, "type": str(field.type), "nullable": field.nullable}
            for field in CANDIDATE_FEATURE_SCHEMA
        ],
        "predictive_feature_allowlist": list(FEATURE_ALLOWLIST),
        "feature_groups": {name: list(values) for name, values in FEATURE_GROUPS.items()},
        "identifier_columns_not_features": list(IDENTIFIER_COLUMNS),
        "non_predictive_columns": list(NON_PREDICTIVE_COLUMNS),
        "forbidden_predictor_names": sorted(FORBIDDEN_PREDICTOR_NAMES),
        "missing_value_policy": "Arrow null is distinct from observed zero; categorical null becomes an explicit training category.",
        "feature_time_boundary": "All predictive features exist before MG4 human adjudication.",
        "frequency_feature_warning": "Case counts are pre-label structural context and require ablation/audit for shortcut behavior.",
    }


def _load_feature_inputs(
    mg3_dir: Path, mg2_integration_dir: Path, policy_file: Path | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    validate_mg3_directory(mg3_dir, mg2_integration_dir, policy_file)
    candidate_path = mg3_dir / "risk_edge_candidates.parquet"
    evidence_path = mg3_dir / "candidate_evidence.parquet"
    if not pq.ParquetFile(candidate_path).schema_arrow.equals(CANDIDATE_SCHEMA):
        raise ValueError("MG3 candidate schema mismatch")
    if not pq.ParquetFile(evidence_path).schema_arrow.equals(CANDIDATE_EVIDENCE_SCHEMA):
        raise ValueError("MG3 candidate evidence schema mismatch")
    contract = _load_json(mg2_integration_dir / "mg3_input_contract.json")
    operations, flows, assessments = _load_mg2_tables(contract)
    return (
        pq.read_table(candidate_path).to_pylist(),
        pq.read_table(evidence_path).to_pylist(),
        operations, flows, assessments,
        _load_coverage(mg3_dir / "candidate_coverage.csv"),
        contract,
    )


def build_mg5_features(
    *, mg3_dir: Path, mg2_integration_dir: Path, output_dir: Path,
    policy_file: Path | None = None, protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    mg3_dir = mg3_dir.expanduser().resolve()
    mg2_integration_dir = mg2_integration_dir.expanduser().resolve()
    protected = (protected_dataset_root or (Path.cwd() / "Project" / "Dataset")).resolve()
    output_dir = _check_output_path(output_dir, protected, mg3_dir)
    if output_dir == mg2_integration_dir or mg2_integration_dir in output_dir.parents:
        raise ValueError("MG5 output must not overwrite MG2 integration artifacts")
    tracemalloc.start()
    started = time.perf_counter()
    candidates, evidence, operations, flows, assessments, coverage, contract = _load_feature_inputs(
        mg3_dir, mg2_integration_dir, policy_file
    )
    mg3_manifest = _load_json(mg3_dir / "candidate_manifest.json")
    trusted_policy = mg3_manifest.get("policy_binding", {}).get("status") == "provided"
    rows = build_candidate_features(
        candidates, evidence, operations, flows, assessments, coverage,
        trusted_policy_available=trusted_policy,
    )
    validation = validate_feature_rows(rows, candidates)
    if validation["status"] != "valid":
        raise ValueError("MG5 feature validation failed: " + "; ".join(validation["errors"]))
    audit = feature_audit(rows)
    audit.update(
        {
            "status": "valid_label_free_features",
            "feature_schema_version": MG5_FEATURE_SCHEMA_VERSION,
            "source_forbidden_fields_exported": [],
            "identifiers_are_predictors": False,
            "split_or_family_features_included": False,
            "review_or_label_features_included": False,
            "policy_baseline_applicability": (
                "applicable_trusted_policy_bound" if trusted_policy
                else "not_applicable_no_trusted_policy"
            ),
        }
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(
        pa.Table.from_pylist(rows, schema=CANDIDATE_FEATURE_SCHEMA),
        output_dir / "candidate_features.parquet", compression="zstd",
    )
    _write_json(output_dir / "feature_schema.json", _feature_schema_document())
    _write_json(output_dir / "dataset_audit.json", audit)
    _write_json(output_dir / "rule_coverage.json", rule_coverage(rows))
    mg6_contract = {
        "interface_version": MG5_MG6_INTERFACE_VERSION,
        "status": "label_free_feature_interface_ready",
        "candidate_feature_schema_version": MG5_FEATURE_SCHEMA_VERSION,
        "candidate_features": {
            "path": str(output_dir / "candidate_features.parquet"),
            "row_count": len(rows),
            **_artifact(output_dir / "candidate_features.parquet"),
        },
        "join_key": "candidate_id",
        "case_scope_key": "case_id",
        "predictive_feature_allowlist": list(FEATURE_ALLOWLIST),
        "identifier_columns_not_features": list(IDENTIFIER_COLUMNS),
        "labels_included": False,
        "labels_must_be_joined_from": "validated mg4_edge_dataset_v1 only",
        "grouped_partition_required": True,
        "gnn_training_performed": False,
    }
    _write_json(output_dir / "mg6_feature_contract.json", mg6_contract)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    runtime = time.perf_counter() - started
    output_names = (
        "candidate_features.parquet", "feature_schema.json", "dataset_audit.json",
        "rule_coverage.json", "mg6_feature_contract.json",
    )
    manifest = {
        "artifact_kind": "mg5_label_free_candidate_features",
        "schema_version": MG5_FEATURE_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg5", "version": MG5_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {"mg3": str(mg3_dir), "mg2_integration": str(mg2_integration_dir)},
        "input_files": {
            "trusted_policy": (
                {"path": str(policy_file.expanduser().resolve()), "sha256": sha256_file(policy_file.expanduser().resolve())}
                if policy_file is not None else None
            )
        },
        "source_artifacts": {
            "risk_edge_candidates": _artifact(mg3_dir / "risk_edge_candidates.parquet"),
            "candidate_evidence": _artifact(mg3_dir / "candidate_evidence.parquet"),
            "candidate_coverage": _artifact(mg3_dir / "candidate_coverage.csv"),
            "mg3_input_contract": _artifact(mg2_integration_dir / "mg3_input_contract.json"),
            "operations": {"sha256": contract["tables"]["operations"]["sha256"]},
            "dataflow_candidates": {"sha256": contract["tables"]["dataflow_candidates"]["sha256"]},
            "policy_assessments": {"sha256": contract["tables"]["policy_assessments"]["sha256"]},
        },
        "output_artifacts": {name: _artifact(output_dir / name) for name in output_names},
        "candidate_count": len(candidates), "feature_row_count": len(rows),
        "predictive_feature_count": len(FEATURE_ALLOWLIST),
        "contains_labels": False, "contains_model_predictions": False,
        "contains_benchmark_case_labels": False,
        "trusted_policy_available": trusted_policy,
        "performance": {
            "runtime_seconds": runtime,
            "python_tracemalloc_peak_bytes": peak,
            "memory_measurement_limitation": "Python allocator only; excludes some native PyArrow allocations.",
        },
        "environment": {
            "python": platform.python_version(), "platform": platform.platform(),
            "pyarrow": pa.__version__, **{"scikit_learn": sklearn_availability()},
        },
    }
    _write_json(output_dir / "feature_manifest.json", manifest)
    from .mg5_validation import validate_mg5_feature_directory

    validation = validate_mg5_feature_directory(
        output_dir, mg3_dir=mg3_dir, mg2_integration_dir=mg2_integration_dir,
        policy_file=policy_file,
    )
    _write_json(output_dir / "mg5_validation.json", validation)
    return {
        "output_dir": str(output_dir), "status": "valid",
        "candidate_count": len(candidates), "feature_row_count": len(rows),
        "predictive_feature_count": len(FEATURE_ALLOWLIST),
        "trusted_policy_available": trusted_policy,
        "supervised_training_performed": False,
    }


def _sampling_context(mg4_dir: Path) -> tuple[Path | None, dict[str, Any] | None]:
    direct = mg4_dir / "sampling_manifest.json"
    if direct.is_file():
        return direct, _load_json(direct)
    edge_manifest_path = mg4_dir / "edge_dataset_manifest.json"
    if not edge_manifest_path.is_file():
        return None, None
    edge_manifest = _load_json(edge_manifest_path)
    adjudication = edge_manifest.get("input_directories", {}).get("adjudication")
    if not adjudication:
        return None, None
    adjudication_manifest = _load_json(Path(adjudication) / "adjudication_manifest.json")
    queue_dir = adjudication_manifest.get("input_directories", {}).get("mg4_queue")
    if not queue_dir:
        return None, None
    path = Path(queue_dir) / "sampling_manifest.json"
    return (path, _load_json(path)) if path.is_file() else (None, None)


def _distribution(rows: list[dict[str, Any]], field: str) -> dict[str, int]:
    return dict(sorted(Counter(str(row.get(field)) for row in rows).items()))


def _dataset_audit(
    features: list[dict[str, Any]], labeled: list[dict[str, Any]],
    mg4_dir: Path,
) -> dict[str, Any]:
    labeled_ids = {str(row["candidate_id"]) for row in labeled}
    reviewed = [row for row in features if str(row["candidate_id"]) in labeled_ids]
    unreviewed = [row for row in features if str(row["candidate_id"]) not in labeled_ids]
    sampling_path, sampling = _sampling_context(mg4_dir)
    return {
        "population_candidate_count": len(features),
        "binary_eligible_reviewed_count": len(reviewed),
        "reviewed_fraction": len(reviewed) / len(features) if features else None,
        "unreviewed_candidate_count": len(unreviewed),
        "annotation_sampling_manifest": (
            {"path": str(sampling_path), "sha256": sha256_file(sampling_path), "content": sampling}
            if sampling_path is not None else None
        ),
        "selection_probabilities_available": False,
        "design_weights_used": False,
        "population_metrics_claimed": False,
        "unweighted_metrics_scope": "conditional_on_binary_eligible_reviewed_candidates",
        "distributions": {
            field: {
                "population": _distribution(features, field),
                "eligible_reviewed": _distribution(reviewed, field),
                "unreviewed_or_ineligible": _distribution(unreviewed, field),
            }
            for field in ("candidate_type", "uncertainty_flags", "evidence_completeness")
        },
    }


def _write_training_gate(
    output_dir: Path, *, features_dir: Path, mg4_dir: Path, split_manifest: Path,
    eligibility: dict[str, Any], audit: dict[str, Any], seed: int,
    performance: dict[str, Any],
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    _write_json(output_dir / "training_eligibility.json", eligibility)
    _write_json(output_dir / "dataset_audit.json", audit)
    manifest = {
        "artifact_kind": "mg5_training_gate",
        "schema_version": MG5_EVALUATION_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg5", "version": MG5_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": eligibility["status"],
        "input_directories": {"features": str(features_dir), "mg4_dataset": str(mg4_dir)},
        "split_manifest": {"path": str(split_manifest), "sha256": sha256_file(split_manifest)},
        "source_artifacts": {
            "feature_manifest": _artifact(features_dir / "feature_manifest.json"),
            "candidate_features": _artifact(features_dir / "candidate_features.parquet"),
            "mg4_annotation_validation": (
                _artifact(mg4_dir / "annotation_validation.json")
                if (mg4_dir / "annotation_validation.json").is_file() else None
            ),
            "mg4_sampling_manifest": (
                _artifact(Path(audit["annotation_sampling_manifest"]["path"]))
                if audit.get("annotation_sampling_manifest") is not None else None
            ),
        },
        "seed": seed,
        "supervised_models_trained": False,
        "predictions_generated": False,
        "synthetic_labels_used": False,
        "performance": performance,
        "output_artifacts": {
            name: _artifact(output_dir / name)
            for name in ("training_eligibility.json", "dataset_audit.json")
        },
    }
    _write_json(output_dir / "training_manifest.json", manifest)
    validation = {
        "status": "valid_insufficient_ground_truth_gate",
        "training_status": eligibility["status"],
        "unexpected_prediction_artifact_count": 0,
        "unexpected_model_artifact_count": 0,
        "errors": [],
    }
    _write_json(output_dir / "mg5_validation.json", validation)
    return {
        "output_dir": str(output_dir), "status": eligibility["status"],
        "eligible_label_count": eligibility["eligible_label_count"],
        "reasons": eligibility["reasons"], "supervised_models_trained": False,
    }


def train_mg5_baselines(
    *, features_dir: Path, mg4_dataset_dir: Path, split_manifest: Path,
    output_dir: Path, seed: int = 42, bootstrap_repetitions: int = 500,
    policy_file: Path | None = None,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    from .mg5_validation import validate_mg5_feature_directory

    tracemalloc.start()
    started = time.perf_counter()
    features_dir = features_dir.expanduser().resolve()
    mg4_dataset_dir = mg4_dataset_dir.expanduser().resolve()
    split_manifest = split_manifest.expanduser().resolve()
    validate_mg5_feature_directory(features_dir, policy_file=policy_file)
    protected = (protected_dataset_root or (Path.cwd() / "Project" / "Dataset")).resolve()
    output_dir = _check_output_path(output_dir, protected, features_dir)
    if output_dir == mg4_dataset_dir or mg4_dataset_dir in output_dir.parents:
        raise ValueError("MG5 output must not overwrite MG4 artifacts")
    features = pq.read_table(features_dir / "candidate_features.parquet").to_pylist()
    split_map, split_metadata = load_split_map(split_manifest)
    labels: list[dict[str, Any]] = []
    edge_path = mg4_dataset_dir / "edge_dataset.parquet"
    if edge_path.is_file():
        feature_manifest = _load_json(features_dir / "feature_manifest.json")
        mg3_dir = Path(feature_manifest["input_directories"]["mg3"])
        validate_mg4_edge_dataset_directory(mg4_dataset_dir, mg3_dir=mg3_dir)
        if not pq.ParquetFile(edge_path).schema_arrow.equals(EDGE_DATASET_SCHEMA):
            raise ValueError("MG4 edge dataset schema mismatch")
        labels = pq.read_table(edge_path).to_pylist()
    feature_by_id = {str(row["candidate_id"]): row for row in features}
    labeled_rows: list[dict[str, Any]] = []
    for label in labels:
        feature = feature_by_id.get(str(label["candidate_id"]))
        if feature is None:
            raise ValueError("MG4 label references a candidate absent from MG5 features")
        if label["binary_target"] == 0 and label["verified_negative"] is not True:
            raise ValueError("MG5 refuses an unverified negative label")
        case_split = split_map.get(str(feature["case_id"]))
        if case_split is None or case_split["partition"] != label["partition"]:
            raise ValueError("MG4 label partition differs from the frozen grouped split")
        if label["case_id"] != feature["case_id"] or label["candidate_type"] != feature["candidate_type"]:
            raise ValueError("MG4 label identity differs from MG5 feature identity")
        labeled_rows.append({**feature, "partition": label["partition"], "binary_target": int(label["binary_target"]), "verified_negative": bool(label["verified_negative"])})
    eligibility = training_eligibility(labeled_rows)
    eligibility.update(
        {
            "split_manifest": split_metadata,
            "scikit_learn": sklearn_availability(),
            "mg4_edge_dataset_present": edge_path.is_file(),
            "mg4_input_annotation_validation": (
                _load_json(mg4_dataset_dir / "annotation_validation.json")
                if (mg4_dataset_dir / "annotation_validation.json").is_file() else None
            ),
        }
    )
    audit = _dataset_audit(features, labeled_rows, mg4_dataset_dir)
    if eligibility["status"] != "eligible":
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return _write_training_gate(
            output_dir, features_dir=features_dir, mg4_dir=mg4_dataset_dir,
            split_manifest=split_manifest, eligibility=eligibility,
            audit=audit, seed=seed,
            performance={
                "runtime_seconds": time.perf_counter() - started,
                "python_tracemalloc_peak_bytes": peak,
                "memory_measurement_limitation": "Python allocator only; excludes native library allocations.",
            },
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    predictions: list[dict[str, Any]] = []
    rule_lookup = {
        (row["candidate_id"], row["baseline_name"]): row
        for row in apply_rule_baselines(labeled_rows)
    }
    for row in labeled_rows:
        for name in RULE_DEFINITIONS:
            decision = rule_lookup[(row["candidate_id"], name)]
            predictions.append(
                {
                    "candidate_id": row["candidate_id"], "case_id": row["case_id"],
                    "candidate_type": row["candidate_type"], "evidence_strength": row["evidence_strength"],
                    "partition": row["partition"], "binary_target": row["binary_target"],
                    "baseline_name": name, "ablation_name": None,
                    "predicted_label": decision["predicted_label"],
                    "predicted_probability": None, "abstained": decision["abstained"],
                    "applicability": decision["applicability"],
                    "decision_reason": decision["decision_reason"],
                    "schema_version": MG5_PREDICTION_SCHEMA_VERSION,
                }
            )
    train_rows = [row for row in labeled_rows if row["partition"] == "train"]
    model_statuses: list[dict[str, Any]] = []
    model_artifacts: dict[str, dict[str, Any]] = {}
    ablation_rows: list[dict[str, Any]] = []
    for ablation_name, feature_names in ABLATION_FEATURES.items():
        applicable, reason = feature_view_applicability(train_rows, feature_names)
        if not applicable:
            model_statuses.append({"ablation_name": ablation_name, "status": "not_applicable", "reason": reason})
            for model_name in MODEL_CONFIGS:
                ablation_rows.append({"model_name": model_name, "ablation_name": ablation_name, "status": "not_applicable", "reason": reason, "feature_count": len(feature_names), "train_support": len(train_rows), "validation_support": sum(row["partition"] == "validation" for row in labeled_rows), "test_support": sum(row["partition"] == "test" for row in labeled_rows), **{name: None for name in ("test_precision", "test_recall", "test_f1", "test_macro_f1", "test_balanced_accuracy", "test_pr_auc", "test_roc_auc")}})
            continue
        try:
            model_predictions, fitted = fit_predict_models(
                train_rows, labeled_rows, feature_names=feature_names, seed=seed
            )
        except ModelDependencyUnavailable as exc:
            reason = str(exc)
            model_statuses.append({"ablation_name": ablation_name, "status": "dependency_unavailable", "reason": reason})
            for model_name in MODEL_CONFIGS:
                ablation_rows.append({"model_name": model_name, "ablation_name": ablation_name, "status": "dependency_unavailable", "reason": reason, "feature_count": len(feature_names), "train_support": len(train_rows), "validation_support": sum(row["partition"] == "validation" for row in labeled_rows), "test_support": sum(row["partition"] == "test" for row in labeled_rows), **{name: None for name in ("test_precision", "test_recall", "test_f1", "test_macro_f1", "test_balanced_accuracy", "test_pr_auc", "test_roc_auc")}})
            continue
        artifact_name = f"models_{ablation_name}.pkl"
        with (output_dir / artifact_name).open("xb") as handle:
            pickle.dump(fitted, handle, protocol=pickle.HIGHEST_PROTOCOL)
        model_artifacts[artifact_name] = _artifact(output_dir / artifact_name)
        model_statuses.append({"ablation_name": ablation_name, "status": "trained", "reason": None, "encoded_feature_count": len(fitted["encoded_feature_names"])})
        for model_name in MODEL_CONFIGS:
            ablation_rows.append({"model_name": model_name, "ablation_name": ablation_name, "status": "trained", "reason": None, "feature_count": len(feature_names), "train_support": len(train_rows), "validation_support": sum(row["partition"] == "validation" for row in labeled_rows), "test_support": sum(row["partition"] == "test" for row in labeled_rows), **{name: None for name in ("test_precision", "test_recall", "test_f1", "test_macro_f1", "test_balanced_accuracy", "test_pr_auc", "test_roc_auc")}})
        by_candidate = {str(row["candidate_id"]): row for row in labeled_rows}
        for decision in model_predictions:
            row = by_candidate[str(decision["candidate_id"])]
            predictions.append(
                {
                    "candidate_id": row["candidate_id"], "case_id": row["case_id"],
                    "candidate_type": row["candidate_type"], "evidence_strength": row["evidence_strength"],
                    "partition": row["partition"], "binary_target": row["binary_target"],
                    "baseline_name": decision["baseline_name"], "ablation_name": ablation_name,
                    "predicted_label": decision["predicted_label"],
                    "predicted_probability": decision["predicted_probability"],
                    "abstained": False, "applicability": "applicable",
                    "decision_reason": decision["decision_reason"],
                    "schema_version": MG5_PREDICTION_SCHEMA_VERSION,
                }
            )
    predictions.sort(key=lambda row: (row["baseline_name"], str(row["ablation_name"]), row["partition"], row["candidate_id"]))
    pq.write_table(pa.Table.from_pylist(predictions, schema=BASELINE_PREDICTION_SCHEMA), output_dir / "baseline_predictions.parquet", compression="zstd")
    metrics, group_rows = evaluate_baseline_predictions(
        predictions, seed=seed, bootstrap_repetitions=bootstrap_repetitions
    )
    _write_json(output_dir / "baseline_metrics.json", metrics)
    with (output_dir / "baseline_metrics_by_category.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(METRICS_BY_GROUP_COLUMNS)); writer.writeheader(); writer.writerows(group_rows)
    # Populate ablation result summaries from the evaluated test metrics.
    metric_lookup = metrics["baselines"]
    for row in ablation_rows:
        key = f"{row['model_name']}:{row['ablation_name']}"
        test = metric_lookup.get(key, {}).get("test", {})
        for source, target in (("precision", "test_precision"), ("recall", "test_recall"), ("f1", "test_f1"), ("macro_f1", "test_macro_f1"), ("balanced_accuracy", "test_balanced_accuracy"), ("pr_auc", "test_pr_auc"), ("roc_auc", "test_roc_auc")):
            row[target] = test.get(source)
    with (output_dir / "ablation_metrics.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(ABLATION_METRICS_COLUMNS)); writer.writeheader(); writer.writerows(ablation_rows)
    _write_json(output_dir / "training_eligibility.json", eligibility)
    _write_json(output_dir / "dataset_audit.json", audit)
    model_manifest = {
        "schema_version": MG5_EVALUATION_SCHEMA_VERSION,
        "seed": seed, "threshold": 0.5, "threshold_tuned_on_test": False,
        "preprocessing_fit_partition": "train",
        "model_configs": MODEL_CONFIGS, "ablation_statuses": model_statuses,
        "model_artifacts": model_artifacts,
    }
    _write_json(output_dir / "model_manifest.json", model_manifest)
    output_names = (
        "baseline_predictions.parquet", "baseline_metrics.json",
        "baseline_metrics_by_category.csv", "ablation_metrics.csv",
        "training_eligibility.json", "dataset_audit.json", "model_manifest.json",
    )
    manifest = {
        "artifact_kind": "mg5_supervised_baselines",
        "schema_version": MG5_EVALUATION_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg5", "version": MG5_TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "evaluated_on_binary_eligible_reviewed_candidates",
        "input_directories": {"features": str(features_dir), "mg4_dataset": str(mg4_dataset_dir)},
        "split_manifest": split_metadata, "seed": seed,
        "source_artifacts": {
            "feature_manifest": _artifact(features_dir / "feature_manifest.json"),
            "candidate_features": _artifact(features_dir / "candidate_features.parquet"),
            "mg4_edge_dataset": _artifact(mg4_dataset_dir / "edge_dataset.parquet"),
            "mg4_edge_dataset_manifest": _artifact(mg4_dataset_dir / "edge_dataset_manifest.json"),
            "mg4_sampling_manifest": (
                _artifact(Path(audit["annotation_sampling_manifest"]["path"]))
                if audit.get("annotation_sampling_manifest") is not None else None
            ),
        },
        "bootstrap_repetitions": bootstrap_repetitions,
        "output_artifacts": {name: _artifact(output_dir / name) for name in output_names} | model_artifacts,
        "synthetic_labels_used": False,
    }
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    manifest["performance"] = {
        "runtime_seconds": time.perf_counter() - started,
        "python_tracemalloc_peak_bytes": peak,
        "memory_measurement_limitation": "Python allocator only; excludes native library allocations.",
    }
    _write_json(output_dir / "training_manifest.json", manifest)
    _write_json(output_dir / "mg5_validation.json", {"status": "valid", "errors": []})
    return {
        "output_dir": str(output_dir), "status": "evaluated",
        "eligible_label_count": len(labeled_rows),
        "prediction_row_count": len(predictions),
        "supervised_models_trained": any(row["status"] == "trained" for row in model_statuses),
    }
