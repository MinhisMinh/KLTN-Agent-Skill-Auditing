"""Optional scikit-learn MG5 tabular baselines; imports remain lazy."""
from __future__ import annotations

import importlib.util
from typing import Any


class ModelDependencyUnavailable(RuntimeError):
    pass


MODEL_CONFIGS: dict[str, dict[str, Any]] = {
    "LOGISTIC_REGRESSION": {
        "class": "sklearn.linear_model.LogisticRegression",
        "parameters": {
            "C": 1.0, "class_weight": "balanced", "max_iter": 1000,
            "solver": "liblinear", "threshold": 0.5,
        },
    },
    "RANDOM_FOREST": {
        "class": "sklearn.ensemble.RandomForestClassifier",
        "parameters": {
            "n_estimators": 200, "class_weight": "balanced",
            "max_features": "sqrt", "n_jobs": 1, "threshold": 0.5,
        },
    },
}


def sklearn_availability() -> dict[str, Any]:
    available = importlib.util.find_spec("sklearn") is not None
    if not available:
        return {"available": False, "version": None, "reason": "scikit_learn_not_installed"}
    import sklearn

    return {"available": True, "version": sklearn.__version__, "reason": None}


def training_eligibility(
    labeled_rows: list[dict[str, Any]], *, require_evaluation_partitions: bool = True,
) -> dict[str, Any]:
    partitions = {name: [row for row in labeled_rows if row.get("partition") == name] for name in ("train", "validation", "test")}
    counts = {
        name: {
            "total": len(rows),
            "positive": sum(int(row["binary_target"]) == 1 for row in rows),
            "verified_negative": sum(int(row["binary_target"]) == 0 for row in rows),
            "classes": sorted({int(row["binary_target"]) for row in rows}),
        }
        for name, rows in partitions.items()
    }
    reasons: list[str] = []
    if not labeled_rows:
        reasons.append("no_binary_eligible_mg4_labels")
    if not partitions["train"]:
        reasons.append("empty_train_partition")
    elif len(counts["train"]["classes"]) < 2:
        reasons.append("train_partition_has_one_target_class")
    if require_evaluation_partitions:
        if not partitions["validation"]:
            reasons.append("empty_validation_partition")
        if not partitions["test"]:
            reasons.append("empty_test_partition")
    return {
        "status": "eligible" if not reasons else "insufficient_ground_truth",
        "eligible_label_count": len(labeled_rows),
        "partition_label_counts": counts,
        "reasons": reasons,
        "row_level_random_split_substituted": False,
    }


def prepare_model_records(
    rows: list[dict[str, Any]], feature_names: tuple[str, ...] | list[str],
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for row in rows:
        record: dict[str, Any] = {}
        for name in feature_names:
            value = row.get(name)
            if isinstance(value, bool):
                record[name] = float(value)
                record[f"{name}__missing"] = 0.0
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                record[name] = float(value)
                record[f"{name}__missing"] = 0.0
            elif value is None:
                record[name] = "__MISSING__"
            else:
                record[name] = str(value)
        records.append(record)
    return records


def feature_view_applicability(
    rows: list[dict[str, Any]], feature_names: tuple[str, ...] | list[str],
) -> tuple[bool, str | None]:
    if not feature_names:
        return False, "empty_feature_view"
    if set(feature_names) == {
        "policy_assessment", "policy_target_status", "policy_rule_count", "trusted_policy_available"
    } and not any(bool(row.get("trusted_policy_available")) for row in rows):
        return False, "not_applicable_no_trusted_policy"
    if all(all(row.get(name) in {None, 0, False, "", "[]"} for name in feature_names) for row in rows):
        return False, "all_features_missing_or_zero"
    return True, None


def fit_predict_models(
    train_rows: list[dict[str, Any]], predict_rows: list[dict[str, Any]],
    *, feature_names: tuple[str, ...] | list[str], seed: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    availability = sklearn_availability()
    if not availability["available"]:
        raise ModelDependencyUnavailable(str(availability["reason"]))
    targets = [int(row["binary_target"]) for row in train_rows]
    if len(set(targets)) < 2:
        raise ValueError("Classical MG5 models require both target classes in train")
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_extraction import DictVectorizer
    from sklearn.linear_model import LogisticRegression

    vectorizer = DictVectorizer(sparse=True, sort=True)
    train_matrix = vectorizer.fit_transform(prepare_model_records(train_rows, feature_names))
    predict_matrix = vectorizer.transform(prepare_model_records(predict_rows, feature_names))
    models = {
        "LOGISTIC_REGRESSION": LogisticRegression(
            C=1.0, class_weight="balanced", max_iter=1000,
            solver="liblinear", random_state=seed,
        ),
        "RANDOM_FOREST": RandomForestClassifier(
            n_estimators=200, class_weight="balanced", max_features="sqrt",
            n_jobs=1, random_state=seed,
        ),
    }
    predictions: list[dict[str, Any]] = []
    fitted: dict[str, Any] = {"vectorizer": vectorizer, "models": {}}
    for name, model in models.items():
        model.fit(train_matrix, targets)
        probabilities = model.predict_proba(predict_matrix)[:, 1]
        fitted["models"][name] = model
        for row, probability in zip(predict_rows, probabilities):
            predictions.append(
                {
                    "candidate_id": row["candidate_id"],
                    "baseline_name": name,
                    "predicted_label": int(probability >= 0.5),
                    "predicted_probability": float(probability),
                    "abstained": False,
                    "applicability": "applicable",
                    "decision_reason": "fixed_probability_threshold_0.5",
                }
            )
    fitted["feature_names"] = list(feature_names)
    fitted["encoded_feature_names"] = list(vectorizer.get_feature_names_out())
    fitted["sklearn_version"] = availability["version"]
    return predictions, fitted
