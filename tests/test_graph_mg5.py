from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from auditor.graph.mg3_builder import build_mg3_candidates
from auditor.graph.mg3_candidates import generate_candidates
from auditor.graph.mg4_annotation import load_split_map
from auditor.graph.mg5_builder import build_mg5_features, train_mg5_baselines
from auditor.graph.mg5_contracts import CANDIDATE_FEATURE_SCHEMA, FEATURE_ALLOWLIST, FORBIDDEN_PREDICTOR_NAMES
from auditor.graph.mg5_evaluation import classification_metrics, grouped_bootstrap_intervals
from auditor.graph.mg5_features import build_candidate_features, validate_feature_rows
from auditor.graph.mg5_models import (
    feature_view_applicability, fit_predict_models, prepare_model_records,
    sklearn_availability, training_eligibility,
)
from auditor.graph.mg5_rules import rule_decision
from auditor.graph.mg5_validation import validate_mg5_feature_directory, validate_mg5_training_directory
from tests import test_graph_mg3


def fixture_inputs() -> tuple[list[dict[str, object]], ...]:
    operations = [
        test_graph_mg3.operation("source", "FILE_READ"),
        test_graph_mg3.operation("sink", "NETWORK_SEND", line=2),
    ]
    flows = [test_graph_mg3.flow("flow", status="STATICALLY_SUPPORTED")]
    assessments = [
        test_graph_mg3.assessment("a-source", "source", "FILE_READ", state="UNRESOLVED"),
        test_graph_mg3.assessment("a-sink", "sink", "NETWORK_SEND", state="UNRESOLVED"),
    ]
    candidates, evidence, _ = generate_candidates(operations, flows, assessments)
    coverage = [{
        "case_id": "case_1", "operation_count": "2", "flow_count": "1",
        "policy_assessment_count": "2", "candidate_count": str(len(candidates)),
        "upstream_unsupported_construct_count": "3",
        "upstream_budget_exceeded_file_count": "0",
        "upstream_not_observed_scope_count": "1",
    }]
    return candidates, evidence, operations, flows, assessments, coverage


def feature_rows() -> list[dict[str, object]]:
    return build_candidate_features(*fixture_inputs(), trusted_policy_available=False)


class MG5FeatureTests(unittest.TestCase):
    def test_deterministic_features_schema_and_forbidden_field_exclusion(self) -> None:
        inputs = fixture_inputs()
        injected = copy.deepcopy(inputs[0])
        for row in injected:
            row.update({"judgment": "malicious", "source": "fixture", "family_id": "leak", "reviewer_id": "reviewer"})
        first = build_candidate_features(injected, *inputs[1:], trusted_policy_available=False)
        second = build_candidate_features(injected, *inputs[1:], trusted_policy_available=False)
        self.assertEqual(first, second)
        self.assertEqual(list(first[0]), [field.name for field in CANDIDATE_FEATURE_SCHEMA])
        self.assertFalse(set(first[0]) & {"judgment", "source", "family_id", "reviewer_id"})
        self.assertFalse(set(FEATURE_ALLOWLIST) & FORBIDDEN_PREDICTOR_NAMES)
        self.assertEqual(validate_feature_rows(first, injected)["status"], "valid")

    def test_endpoint_and_evidence_lineage(self) -> None:
        rows = feature_rows()
        flow = next(row for row in rows if row["candidate_type"] == "SENSITIVE_READ_TO_NETWORK_CANDIDATE")
        self.assertEqual(flow["source_operation_type"], "FILE_READ")
        self.assertEqual(flow["sink_operation_type"], "NETWORK_SEND")
        self.assertEqual(flow["flow_status"], "STATICALLY_SUPPORTED")
        self.assertTrue(flow["complete_source_sink_spans"])
        self.assertEqual(flow["matching_flow_count"], 1)
        unresolved = next(row for row in rows if row["candidate_type"] == "UNRESOLVED_HIGH_IMPACT_OPERATION")
        self.assertIsNone(unresolved["source_operation_type"])
        self.assertEqual(unresolved["sink_operation_type"], "NETWORK_SEND")
        self.assertFalse(unresolved["trusted_policy_available"])

    def test_cross_case_operation_reference_is_rejected(self) -> None:
        candidates, evidence, operations, flows, assessments, coverage = fixture_inputs()
        operations = copy.deepcopy(operations)
        operations[0]["case_id"] = "other_case"
        with self.assertRaisesRegex(ValueError, "cross-case operation"):
            build_candidate_features(
                candidates, evidence, operations, flows, assessments, coverage,
                trusted_policy_available=False,
            )

    def test_preprocessing_receives_allowlisted_features_only(self) -> None:
        rows = feature_rows()
        records = prepare_model_records(rows, FEATURE_ALLOWLIST)
        joined_keys = set().union(*(record.keys() for record in records))
        self.assertNotIn("candidate_id", joined_keys)
        self.assertNotIn("case_id", joined_keys)
        self.assertNotIn("binary_target", joined_keys)
        self.assertNotIn("partition", joined_keys)


class MG5RuleAndEvaluationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rows = feature_rows()
        self.flow = next(row for row in self.rows if row["candidate_type"] == "SENSITIVE_READ_TO_NETWORK_CANDIDATE")
        self.unresolved = next(row for row in self.rows if row["candidate_type"] == "UNRESOLVED_HIGH_IMPACT_OPERATION")

    def test_rules_do_not_equate_uncertainty_or_candidate_type_with_ground_truth(self) -> None:
        self.assertEqual(rule_decision("R0_CANDIDATE_ONLY", self.unresolved)["predicted_label"], 1)
        self.assertTrue(rule_decision("R1_STATIC_FLOW", self.unresolved)["abstained"])
        self.assertEqual(rule_decision("R1_STATIC_FLOW", self.flow)["predicted_label"], 1)
        policy = rule_decision("R3_POLICY_AWARE", self.unresolved)
        self.assertTrue(policy["abstained"])
        self.assertEqual(policy["applicability"], "not_applicable_no_trusted_policy")
        self.assertTrue(rule_decision("R5_CANDIDATE_TYPE_ONLY", self.unresolved)["abstained"])

    def test_metrics_use_null_for_undefined_values(self) -> None:
        all_positive = [
            {"binary_target": 1, "predicted_label": 1, "predicted_probability": 0.8},
            {"binary_target": 1, "predicted_label": 1, "predicted_probability": 0.9},
        ]
        metrics = classification_metrics(all_positive)
        self.assertEqual(metrics["precision"], 1.0)
        self.assertEqual(metrics["recall"], 1.0)
        self.assertIsNone(metrics["balanced_accuracy"])
        self.assertIsNone(metrics["roc_auc"])
        abstained = classification_metrics([
            {"binary_target": 0, "predicted_label": None, "predicted_probability": None}
        ])
        self.assertIsNone(abstained["precision"])
        self.assertEqual(abstained["coverage"], 0.0)

    def test_grouped_bootstrap_is_deterministic(self) -> None:
        rows = [
            {"case_id": "a", "binary_target": 1, "predicted_label": 1, "predicted_probability": 0.8},
            {"case_id": "b", "binary_target": 0, "predicted_label": 0, "predicted_probability": 0.2},
            {"case_id": "c", "binary_target": 1, "predicted_label": 0, "predicted_probability": 0.4},
        ]
        first = grouped_bootstrap_intervals(rows, seed=42, repetitions=50)
        second = grouped_bootstrap_intervals(rows, seed=42, repetitions=50)
        self.assertEqual(first, second)
        self.assertEqual(first["group_field"], "case_id")

    def test_training_gates_empty_and_single_class_labels(self) -> None:
        empty = training_eligibility([])
        self.assertEqual(empty["status"], "insufficient_ground_truth")
        self.assertIn("no_binary_eligible_mg4_labels", empty["reasons"])
        one_class = training_eligibility([
            {"partition": "train", "binary_target": 1},
            {"partition": "validation", "binary_target": 1},
            {"partition": "test", "binary_target": 1},
        ])
        self.assertIn("train_partition_has_one_target_class", one_class["reasons"])

    def test_policy_ablation_is_not_applicable_without_policy(self) -> None:
        applicable, reason = feature_view_applicability(
            self.rows,
            ("policy_assessment", "policy_target_status", "policy_rule_count", "trusted_policy_available"),
        )
        self.assertFalse(applicable)
        self.assertEqual(reason, "not_applicable_no_trusted_policy")

    @unittest.skipUnless(sklearn_availability()["available"], "scikit-learn is not installed")
    def test_classical_models_fit_train_only_on_synthetic_rows(self) -> None:
        train = [
            {**self.flow, "binary_target": 1},
            {**self.unresolved, "binary_target": 0},
        ]
        predictions, fitted = fit_predict_models(
            train, train, feature_names=("candidate_type", "uncertainty_count"), seed=42
        )
        self.assertEqual(len(predictions), 4)
        self.assertEqual(set(fitted["models"]), {"LOGISTIC_REGRESSION", "RANDOM_FOREST"})

    def test_crossing_leakage_group_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            split = Path(temporary) / "split.csv"
            split.write_text(
                "case_id,leakage_cluster_id,cluster_grouped_split\n"
                "case_1,g1,train\ncase_2,g1,test\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "crossing leakage groups"):
                load_split_map(split)


class MG5BuilderTests(unittest.TestCase):
    def test_feature_builder_validation_and_empty_ground_truth_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            integration = test_graph_mg3.MG3BuilderTests()._build_mg2(root)
            mg3 = root / "mg3"
            build_mg3_candidates(
                mg2_integration_dir=integration, output_dir=mg3,
                policy_file=test_graph_mg3.POLICY_PATH,
                protected_dataset_root=root / "protected",
            )
            features = root / "features"
            result = build_mg5_features(
                mg3_dir=mg3, mg2_integration_dir=integration, output_dir=features,
                policy_file=test_graph_mg3.POLICY_PATH,
                protected_dataset_root=root / "protected",
            )
            self.assertEqual(result["status"], "valid")
            self.assertEqual(result["feature_row_count"], 2)
            self.assertEqual(
                validate_mg5_feature_directory(
                    features, policy_file=test_graph_mg3.POLICY_PATH
                )["status"],
                "valid",
            )
            mg4_empty = root / "mg4-empty"
            mg4_empty.mkdir()
            (mg4_empty / "annotation_validation.json").write_text(
                json.dumps({"real_annotation_count": 0, "adjudicated_label_count": 0}),
                encoding="utf-8",
            )
            (mg4_empty / "sampling_manifest.json").write_text(
                json.dumps({"sample_size": 2, "population_size": 2, "seed": 42}),
                encoding="utf-8",
            )
            split = root / "split.csv"
            split.write_text(
                "case_id,leakage_cluster_id,cluster_grouped_split\n"
                "case_1,g1,train\ncase_2,g2,test\n",
                encoding="utf-8",
            )
            gated = root / "gated"
            gate_result = train_mg5_baselines(
                features_dir=features, mg4_dataset_dir=mg4_empty,
                split_manifest=split, output_dir=gated, seed=42,
                policy_file=test_graph_mg3.POLICY_PATH,
                protected_dataset_root=root / "protected",
            )
            self.assertEqual(gate_result["status"], "insufficient_ground_truth")
            self.assertFalse((gated / "baseline_predictions.parquet").exists())
            self.assertEqual(validate_mg5_training_directory(gated)["status"], "valid_insufficient_ground_truth_gate")
            (mg4_empty / "sampling_manifest.json").write_text(
                json.dumps({"sample_size": 1, "population_size": 2, "seed": 42}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "MG4 source is stale"):
                validate_mg5_training_directory(gated)
            with (features / "candidate_features.parquet").open("ab") as handle:
                handle.write(b"tamper")
            with self.assertRaisesRegex(ValueError, "hash/size mismatch"):
                validate_mg5_feature_directory(features, policy_file=test_graph_mg3.POLICY_PATH)


if __name__ == "__main__":
    unittest.main()
