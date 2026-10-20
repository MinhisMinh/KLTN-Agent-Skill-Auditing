from __future__ import annotations

import copy
import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from auditor.graph.mg3_builder import build_mg3_candidates
from auditor.graph.mg4_annotation import (
    adjudicate_annotations,
    agreement_metrics,
    annotation_id,
    build_edge_dataset,
    evaluate_candidates,
    load_split_map,
    sample_candidates,
    validate_annotations,
)
from auditor.graph.mg4_builder import prepare_mg4
from auditor.graph.mg4_contracts import MG4_ANNOTATION_SCHEMA_VERSION
from auditor.graph.mg4_validation import validate_mg4_prepare_directory
from auditor.graph.p1_adapter import sha256_file
from tests import test_graph_mg3


HASH = "a" * 64


def candidate(
    candidate_id: str, *, case_id: str = "case_1",
    candidate_type: str = "SOURCE_TO_SINK_CANDIDATE",
    analysis_status: str = "SUPPORTED", policy: str | None = None,
) -> dict[str, object]:
    return {
        "candidate_id": candidate_id, "case_id": case_id,
        "candidate_type": candidate_type,
        "source_entity_id": f"source-{candidate_id}",
        "target_entity_id": f"target-{candidate_id}",
        "supporting_evidence_ids": json.dumps([f"evidence-{candidate_id}"]),
        "source_spans": '[{"relative_path":"main.py","line_start":1,"line_end":1}]',
        "sink_spans": '[{"relative_path":"main.py","line_start":2,"line_end":2}]',
        "inference_method": "synthetic_fixture", "provenance_level": "STATIC_DATAFLOW_CANDIDATE",
        "analysis_status": analysis_status, "evidence_strength": "STATICALLY_SUPPORTED",
        "uncertainty_reasons": "[]", "policy_rule_id": None,
        "policy_rule_refs": "[]", "policy_assessment": policy,
        "candidate_status": "UNREVIEWED", "schema_version": "mg3_risk_candidates_v1",
    }


def annotation(
    row: dict[str, object], reviewer: str, round_number: int, *,
    risk: str = "CONFIRMED_RISK", evidence: str = "VALID",
    relationship: str = "SUPPORTED", policy: str = "NOT_APPLICABLE",
    final: bool = False,
) -> dict[str, object]:
    return {
        "annotation_id": annotation_id(str(row["candidate_id"]), reviewer, round_number),
        "candidate_id": row["candidate_id"], "case_id": row["case_id"],
        "candidate_type": row["candidate_type"],
        "annotation_schema_version": MG4_ANNOTATION_SCHEMA_VERSION,
        "evidence_validity": evidence, "relationship_verdict": relationship,
        "policy_verdict": policy, "risk_verdict": risk,
        "reviewer_id": reviewer, "review_timestamp": "2026-10-20T00:00:00+00:00",
        "review_round": round_number, "review_notes": None,
        "supporting_evidence_ids": row["supporting_evidence_ids"],
        "source_artifact_hash": HASH,
        "annotation_status": "FINAL_ADJUDICATION" if final else "COMPLETED",
    }


def split_map() -> dict[str, dict[str, str]]:
    return {
        "case_1": {"case_id": "case_1", "leakage_group_id": "g1", "partition": "train"},
        "case_2": {"case_id": "case_2", "leakage_group_id": "g2", "partition": "test"},
        "case_3": {"case_id": "case_3", "leakage_group_id": "g3", "partition": "validation"},
    }


class MG4AnnotationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.candidates = [
            candidate("c1", case_id="case_1"),
            candidate("c2", case_id="case_2", candidate_type="POLICY_CONFLICT_CANDIDATE", policy="PROHIBITED"),
            candidate("c3", case_id="case_3", analysis_status="UNRESOLVED"),
        ]

    def test_sampling_is_reproducible_stratified_and_family_aware(self) -> None:
        profiles = {
            "case_1": {"operation_count": 1, "flow_count": 1, "policy_assessment_count": 0},
            "case_2": {"operation_count": 25, "flow_count": 5, "policy_assessment_count": 25},
            "case_3": {"operation_count": 2, "flow_count": 0, "policy_assessment_count": 2},
        }
        first = sample_candidates(
            self.candidates, sample_size=2, seed=42, mode="stratified",
            split_map=split_map(), family_aware=True, case_profiles=profiles,
        )
        second = sample_candidates(
            self.candidates, sample_size=2, seed=42, mode="stratified",
            split_map=split_map(), family_aware=True, case_profiles=profiles,
        )
        self.assertEqual(first, second)
        self.assertEqual(first[1]["sample_size"], 2)
        self.assertTrue(any("LARGE_GE_50" in key for key in first[1]["population_distribution"]))

    def test_validation_rejects_unknown_duplicate_bad_reference_and_stale_hash(self) -> None:
        valid = annotation(self.candidates[0], "reviewer-a", 1)
        unknown = copy.deepcopy(valid)
        unknown["candidate_id"] = "unknown"
        duplicate = copy.deepcopy(valid)
        bad_reference = annotation(self.candidates[1], "reviewer-b", 1)
        bad_reference["supporting_evidence_ids"] = '["not-candidate-evidence"]'
        stale = annotation(self.candidates[2], "reviewer-c", 1)
        stale["source_artifact_hash"] = "b" * 64
        report = validate_annotations(
            [valid, unknown, duplicate, bad_reference, stale], self.candidates,
            candidate_hash=HASH,
        )
        self.assertEqual(report["status"], "invalid")
        self.assertEqual(report["unknown_candidate_count"], 1)
        self.assertEqual(report["duplicate_review_count"], 1)
        self.assertEqual(report["invalid_evidence_reference_count"], 1)
        self.assertEqual(report["stale_artifact_hash_count"], 1)

    def test_repeated_reviewer_is_not_independent(self) -> None:
        rows = [
            annotation(self.candidates[0], "same-reviewer", 1),
            annotation(self.candidates[0], "same-reviewer", 2),
        ]
        report = validate_annotations(rows, self.candidates, candidate_hash=HASH)
        self.assertEqual(report["status"], "invalid")
        self.assertEqual(report["repeated_independent_reviewer_count"], 1)

    def test_duplicate_review_round_and_premature_adjudication_are_rejected(self) -> None:
        duplicate_round = [
            annotation(self.candidates[0], "a", 1),
            annotation(self.candidates[0], "b", 1),
        ]
        report = validate_annotations(duplicate_round, self.candidates, candidate_hash=HASH)
        self.assertEqual(report["duplicate_independent_round_count"], 1)
        self.assertEqual(report["status"], "invalid")
        premature = [
            annotation(self.candidates[0], "a", 1),
            annotation(self.candidates[0], "judge", 3, final=True),
        ]
        report = validate_annotations(premature, self.candidates, candidate_hash=HASH)
        self.assertEqual(report["invalid_final_adjudication_context_count"], 1)
        self.assertEqual(report["status"], "invalid")

    def test_adjudication_preserves_reviews_and_binary_mapping(self) -> None:
        rows = [
            annotation(self.candidates[0], "a", 1),
            annotation(self.candidates[0], "b", 2),
            annotation(self.candidates[1], "a", 1),
            annotation(self.candidates[1], "b", 2, risk="BENIGN_OR_AUTHORIZED"),
            annotation(self.candidates[1], "judge", 3, risk="BENIGN_OR_AUTHORIZED", final=True),
            annotation(self.candidates[2], "a", 1, risk="UNCERTAIN"),
        ]
        original = copy.deepcopy(rows)
        labels = adjudicate_annotations(rows, self.candidates, candidate_hash=HASH)
        self.assertEqual(rows, original)
        by_id = {row["candidate_id"]: row for row in labels}
        self.assertEqual(by_id["c1"]["adjudication_status"], "CONSENSUS")
        self.assertEqual(by_id["c1"]["binary_target"], 1)
        self.assertEqual(by_id["c2"]["adjudication_status"], "ADJUDICATED")
        self.assertEqual(by_id["c2"]["binary_target"], 0)
        self.assertTrue(by_id["c2"]["verified_negative"])
        self.assertEqual(by_id["c3"]["adjudication_status"], "SINGLE_REVIEW")
        self.assertIsNone(by_id["c3"]["binary_target"])

    def test_agreement_metrics_have_known_values(self) -> None:
        rows = []
        risks = (("CONFIRMED_RISK", "CONFIRMED_RISK"), ("CONFIRMED_RISK", "BENIGN_OR_AUTHORIZED"))
        for candidate_row, pair in zip(self.candidates[:2], risks):
            rows.append(annotation(candidate_row, "a", 1, risk=pair[0]))
            rows.append(annotation(candidate_row, "b", 2, risk=pair[1]))
        metrics = agreement_metrics(rows)
        self.assertEqual(metrics["paired_candidate_count"], 2)
        self.assertEqual(metrics["dimensions"]["risk_verdict"]["raw_agreement"], 0.5)
        self.assertEqual(metrics["dimensions"]["risk_verdict"]["cohen_kappa"], 0.0)

    def test_evaluation_precision_and_recall_suppression(self) -> None:
        reviews = [
            annotation(self.candidates[0], "a", 1), annotation(self.candidates[0], "b", 2),
            annotation(self.candidates[1], "a", 1, risk="BENIGN_OR_AUTHORIZED"),
            annotation(self.candidates[1], "b", 2, risk="BENIGN_OR_AUTHORIZED"),
        ]
        labels = adjudicate_annotations(reviews, self.candidates, candidate_hash=HASH)
        metrics, categories = evaluate_candidates(self.candidates, labels)
        self.assertEqual(metrics["precision"], 0.5)
        self.assertIsNone(metrics["recall"])
        self.assertIsNone(metrics["f1"])
        self.assertEqual(metrics["confusion_matrix"]["true_positive_reviewed"], 1)
        self.assertTrue(all(row["recall"] is None for row in categories))
        reference = [
            {"case_id": "case_1", "candidate_type": "SOURCE_TO_SINK_CANDIDATE", "source_entity_id": "source-c1", "target_entity_id": "target-c1", "risk_verdict": "CONFIRMED_RISK"},
            {"case_id": "case_x", "candidate_type": "SOURCE_TO_SINK_CANDIDATE", "source_entity_id": "missing-source", "target_entity_id": "missing-target", "risk_verdict": "CONFIRMED_RISK"},
        ]
        complete, complete_categories = evaluate_candidates(
            self.candidates, labels, reference_rows=reference, reference_complete=True
        )
        self.assertEqual(complete["recall"], 0.5)
        self.assertEqual(complete["f1"], 0.5)
        source_sink = next(row for row in complete_categories if row["candidate_type"] == "SOURCE_TO_SINK_CANDIDATE")
        self.assertEqual(source_sink["recall"], 0.5)

    def test_empty_annotations_and_verified_negative_requirement(self) -> None:
        metrics, _ = evaluate_candidates(self.candidates, [])
        self.assertIsNone(metrics["precision"])
        self.assertEqual(metrics["reviewed_candidate_count"], 0)
        unsafe_negative = [{
            "candidate_id": "c1", "binary_target": 0, "verified_negative": False,
        }]
        with self.assertRaisesRegex(ValueError, "verified-negative"):
            build_edge_dataset(self.candidates, unsafe_negative, split_map())

    def test_group_split_projection_no_case_leakage_and_no_label_leakage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "split.csv"
            with path.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["case_id", "judgment", "attack_pattern", "leakage_cluster_id", "cluster_grouped_split"])
                writer.writeheader()
                writer.writerow({"case_id": "case_1", "judgment": "malicious", "attack_pattern": "hidden", "leakage_cluster_id": "g1", "cluster_grouped_split": "train"})
                writer.writerow({"case_id": "case_2", "judgment": "normal", "attack_pattern": "none", "leakage_cluster_id": "g2", "cluster_grouped_split": "test"})
            mapping, metadata = load_split_map(path)
            self.assertEqual(metadata["columns_used"], ["case_id", "cluster_grouped_split", "leakage_cluster_id"])
            self.assertNotIn("judgment", mapping["case_1"])
            self.assertNotIn("attack_pattern", mapping["case_1"])
            self.assertEqual(mapping["case_1"]["partition"], "train")

    def test_crossing_group_is_rejected_and_export_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "split.csv"
            path.write_text(
                "case_id,leakage_cluster_id,cluster_grouped_split\n"
                "case_1,g1,train\ncase_2,g1,test\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "crossing leakage groups"):
                load_split_map(path)
        reviews = [
            annotation(self.candidates[0], "a", 1), annotation(self.candidates[0], "b", 2),
            annotation(self.candidates[1], "a", 1, risk="BENIGN_OR_AUTHORIZED"),
            annotation(self.candidates[1], "b", 2, risk="BENIGN_OR_AUTHORIZED"),
        ]
        labels = adjudicate_annotations(reviews, self.candidates, candidate_hash=HASH)
        first = build_edge_dataset(self.candidates, labels, split_map())
        second = build_edge_dataset(list(reversed(self.candidates)), list(reversed(labels)), split_map())
        self.assertEqual(first, second)
        self.assertNotIn("judgment", first[0])
        self.assertNotIn("review_notes", first[0])


class MG4BuilderTests(unittest.TestCase):
    def test_prepare_is_reproducible_label_free_and_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            integration = test_graph_mg3.MG3BuilderTests()._build_mg2(root)
            mg3 = root / "mg3"
            build_mg3_candidates(
                mg2_integration_dir=integration, output_dir=mg3,
                policy_file=test_graph_mg3.POLICY_PATH,
                protected_dataset_root=root / "protected",
            )
            first, second = root / "mg4-first", root / "mg4-second"
            result = prepare_mg4(
                mg3_dir=mg3, output_dir=first, seed=42,
                policy_file=test_graph_mg3.POLICY_PATH,
                protected_dataset_root=root / "protected",
            )
            prepare_mg4(
                mg3_dir=mg3, output_dir=second, seed=42,
                policy_file=test_graph_mg3.POLICY_PATH,
                protected_dataset_root=root / "protected",
            )
            self.assertEqual(result["real_annotation_count"], 0)
            self.assertEqual(
                validate_mg4_prepare_directory(
                    first, mg3_dir=mg3, policy_file=test_graph_mg3.POLICY_PATH
                )["status"],
                "valid",
            )
            for name in ("annotation_queue.csv", "annotation_template.csv", "sampling_manifest.json"):
                self.assertEqual(sha256_file(first / name), sha256_file(second / name))
            with (first / "annotation_queue.csv").open("a", encoding="utf-8") as handle:
                handle.write("tampered\n")
            with self.assertRaisesRegex(ValueError, "hash/size mismatch"):
                validate_mg4_prepare_directory(
                    first, mg3_dir=mg3, policy_file=test_graph_mg3.POLICY_PATH
                )


if __name__ == "__main__":
    unittest.main()
