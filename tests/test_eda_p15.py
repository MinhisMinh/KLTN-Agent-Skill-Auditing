from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from eda.p15.bias import (
    contingency_statistics,
    source_label_rows,
    summarize_leakage_clusters,
)
from eda.p15.config import P15Config
from eda.p15.io import validate_case_rows, validate_finding_joins
from eda.p15.security import (
    RULE_SPECS,
    analyze_security_signals,
    security_by_size,
    security_by_source,
)
from eda.p15.context import context_budget_rows, context_distribution_rows
from eda.p15.labels import label_quality_rows, risk_label_cooccurrence
from eda.p15.integration import verified_copy
from eda.p15.parser_coverage import parser_coverage_rows
from eda.p15.splits import (
    assign_cluster_grouped_split,
    assign_random_stratified_split,
    evaluate_source_only_baseline,
    find_source_holdout,
    validate_no_cluster_leakage,
)


LABELS = ("normal", "suspicious", "malicious")


def synthetic_cases() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    labels = ["normal"] * 8 + ["malicious"] * 2
    for index, label in enumerate(labels):
        rows.append(
            {
                "case_id": f"a_{index:02d}",
                "judgment": label,
                "source": "source_a",
                "leakage_cluster_id": "cluster_a" if index < 2 else f"cluster_a_{index}",
                "case_fingerprint_sha256": f"hash_a_{index}",
                "family_id": None,
            }
        )
    for index, label in enumerate(LABELS):
        rows.append(
            {
                "case_id": f"b_{index:02d}",
                "judgment": label,
                "source": "source_b",
                "leakage_cluster_id": "cluster_mixed" if index < 2 else "cluster_b_2",
                "case_fingerprint_sha256": f"hash_b_{index}",
                "family_id": "family_fixture" if index < 2 else None,
            }
        )
    return rows


class BiasTests(unittest.TestCase):
    def test_source_rows_include_zero_cells_entropy_and_denominators(self) -> None:
        rows = source_label_rows(synthetic_cases(), LABELS, confidence=0.95)
        target = next(
            row for row in rows if row["source"] == "source_a" and row["judgment"] == "suspicious"
        )
        self.assertEqual(target["case_count"], 0)
        self.assertEqual(target["source_total"], 10)
        self.assertEqual(target["percentage_within_source"], 0.0)
        self.assertTrue(target["zero_cell_warning"])
        entropy_values = {
            row["conditional_label_entropy_bits"]
            for row in rows
            if row["source"] == "source_a"
        }
        self.assertEqual(len(entropy_values), 1)

    def test_cramers_v_perfect_two_by_two(self) -> None:
        stats = contingency_statistics([[10, 0], [0, 10]])
        self.assertAlmostEqual(stats["cramers_v"], 1.0)
        self.assertEqual(stats["n"], 20)

    def test_mixed_cluster_and_transitive_evidence(self) -> None:
        cases = synthetic_cases()
        evidence = [
            {"case_ids": ["b_00", "b_01"], "evidence_type": "normalized_root_skill_sha256", "value": "x"},
            {"case_ids": ["b_01", "b_02"], "evidence_type": "near_root_skill", "value": "0.9"},
        ]
        summaries, mixed = summarize_leakage_clusters(cases, evidence)
        row = next(item for item in summaries if item["leakage_cluster_id"] == "cluster_mixed")
        self.assertTrue(row["mixed_label"])
        self.assertEqual(row["cluster_size"], 2)
        self.assertIn("normalized_root_skill_sha256", row["evidence_types"])
        self.assertEqual(len(mixed), 1)


class SplitTests(unittest.TestCase):
    def test_random_split_is_deterministic(self) -> None:
        cases = synthetic_cases()
        first = assign_random_stratified_split(cases, LABELS, 42, (0.7, 0.15, 0.15))
        second = assign_random_stratified_split(cases, LABELS, 42, (0.7, 0.15, 0.15))
        self.assertEqual(first, second)
        self.assertEqual(set(first), {row["case_id"] for row in cases})

    def test_grouped_split_has_no_cluster_leakage(self) -> None:
        cases = synthetic_cases()
        assignment = assign_cluster_grouped_split(cases, LABELS, 42, (0.7, 0.15, 0.15))
        validation = validate_no_cluster_leakage(cases, assignment)
        self.assertTrue(validation["valid"])
        self.assertEqual(validation["crossing_cluster_count"], 0)

    def test_source_holdout_reports_infeasible(self) -> None:
        cases = [
            {"case_id": "n", "judgment": "normal", "source": "only_normal"},
            {"case_id": "s", "judgment": "suspicious", "source": "only_suspicious"},
            {"case_id": "m", "judgment": "malicious", "source": "only_malicious"},
        ]
        assignment, details = find_source_holdout(cases, LABELS, (0.7, 0.15, 0.15))
        self.assertIsNone(assignment)
        self.assertFalse(details["feasible"])
        self.assertIn("class coverage", details["reason"])

    def test_source_only_metrics_keep_zero_classes(self) -> None:
        cases = synthetic_cases()
        split = assign_random_stratified_split(cases, LABELS, 7, (0.7, 0.15, 0.15))
        rows = evaluate_source_only_baseline(cases, split, LABELS, evaluation_split="test")
        class_rows = [row for row in rows if row["metric_scope"] == "class"]
        self.assertEqual({row["judgment"] for row in class_rows}, set(LABELS))
        self.assertTrue(all("predicted_count" in row and "support" in row for row in class_rows))
        self.assertTrue(
            all(row["precision"] is None or 0.0 <= row["precision"] <= 1.0 for row in class_rows)
        )


class ValidationTests(unittest.TestCase):
    def test_duplicate_case_ids_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "duplicate case_id"):
            validate_case_rows(
                [
                    {"case_id": "case_1", "judgment": "normal", "source": "x"},
                    {"case_id": "case_1", "judgment": "malicious", "source": "y"},
                ]
            )

    def test_output_collision_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            input_dir = root / "input"
            output_dir = root / "output"
            input_dir.mkdir()
            output_dir.mkdir()
            config = P15Config(input_dir=input_dir, output_dir=output_dir).resolved()
            with self.assertRaisesRegex(ValueError, "existing output directory"):
                config.validate_paths(require_inputs=False)

    def test_orphan_finding_file_join_is_rejected(self) -> None:
        files = [{"case_id": "c1", "archive_path": "c1/main.py"}]
        findings = [{"finding_id": "f1", "case_id": "c1", "archive_path": "c1/missing.py"}]
        with self.assertRaisesRegex(ValueError, "orphan file key"):
            validate_finding_joins(files, findings)


def synthetic_security_inputs() -> tuple[
    list[dict[str, object]], list[dict[str, object]], list[dict[str, object]]
]:
    cases = [
        {"case_id": "c1", "judgment": "normal", "source": "source_a", "total_code_lines": 100},
        {"case_id": "c2", "judgment": "malicious", "source": "source_b", "total_code_lines": 0},
        {"case_id": "c3", "judgment": "suspicious", "source": "source_a", "total_code_lines": 50},
    ]
    files = [
        {"case_id": "c1", "archive_path": "c1/main.py", "static_analysis_status": "python_ast_parsed", "code_lines": 100},
        {"case_id": "c2", "archive_path": "c2/SKILL.md", "static_analysis_status": "encoding_scan_only", "code_lines": None},
        {"case_id": "c3", "archive_path": "c3/main.js", "static_analysis_status": "lexical_only", "code_lines": 50},
    ]
    findings = [
        {"finding_id": "f1", "case_id": "c1", "archive_path": "c1/main.py", "rule_id": "API_NETWORK", "category": "network_access", "matcher": "python_ast_call"},
        {"finding_id": "f2", "case_id": "c3", "archive_path": "c3/main.js", "rule_id": "API_NETWORK", "category": "network_access", "matcher": "lexical_regex_v1"},
        {"finding_id": "f3", "case_id": "c2", "archive_path": "c2/SKILL.md", "rule_id": "ENC_LONG_LINE", "category": "encoding_indicator", "matcher": "lexical_encoding_v1"},
    ]
    return cases, files, findings


class SecuritySignalTests(unittest.TestCase):
    def test_rule_analysis_keeps_zero_rules_and_eligible_denominators(self) -> None:
        cases, files, findings = synthetic_security_inputs()
        rows = analyze_security_signals(cases, files, findings, LABELS, confidence=0.95)
        network = next(
            row for row in rows
            if row["signal_scope"] == "rule" and row["signal_id"] == "API_NETWORK"
            and row["stratum_type"] == "overall"
        )
        self.assertEqual(network["finding_count"], 2)
        self.assertEqual(network["eligible_case_count"], 2)
        self.assertEqual(network["eligible_code_lines"], 150)
        self.assertAlmostEqual(network["findings_per_1000_eligible_code_lines"], 2 / 150 * 1000)
        persistence = next(
            row for row in rows
            if row["signal_scope"] == "rule" and row["signal_id"] == "API_PERSISTENCE"
            and row["stratum_type"] == "overall"
        )
        self.assertEqual(persistence["finding_count"], 0)
        self.assertEqual(persistence["eligible_case_count"], 1)
        self.assertEqual(persistence["case_prevalence_eligible"], 0.0)

    def test_encoding_signal_has_no_code_loc_rate(self) -> None:
        cases, files, findings = synthetic_security_inputs()
        rows = analyze_security_signals(cases, files, findings, LABELS, confidence=0.95)
        encoding = next(
            row for row in rows
            if row["signal_scope"] == "rule" and row["signal_id"] == "ENC_LONG_LINE"
            and row["stratum_type"] == "overall"
        )
        self.assertEqual(encoding["eligible_case_count"], 3)
        self.assertIsNone(encoding["eligible_code_lines"])
        self.assertIsNone(encoding["findings_per_1000_eligible_code_lines"])
        self.assertEqual(encoding["loc_denominator_status"], "not_applicable_non_code_scanner")

    def test_source_and_size_strata_keep_empty_cells(self) -> None:
        cases, files, findings = synthetic_security_inputs()
        source_rows = security_by_source(cases, files, findings, RULE_SPECS, confidence=0.95)
        empty = next(
            row for row in source_rows
            if row["signal_id"] == "API_NETWORK" and row["source"] == "source_b"
        )
        self.assertEqual(empty["finding_count"], 0)
        self.assertEqual(empty["eligible_case_count"], 0)
        self.assertIsNone(empty["case_prevalence_eligible"])
        size_rows, thresholds = security_by_size(cases, files, findings, RULE_SPECS, confidence=0.95)
        self.assertIn("no_code", {row["code_size_stratum"] for row in size_rows})
        self.assertEqual(thresholds["positive_case_count"], 2)


class ContextTests(unittest.TestCase):
    def test_proxy_budget_uses_nonmissing_denominator_and_strict_overflow(self) -> None:
        cases = [
            {"case_id": "c1", "judgment": "normal", "source": "a", "base_category": "x", "total_tokens": 100, "root_skill_md_tokens": 10},
            {"case_id": "c2", "judgment": "malicious", "source": "b", "base_category": "y", "total_tokens": 101, "root_skill_md_tokens": None},
        ]
        rows = context_budget_rows(cases, (100,), LABELS, confidence=0.95, tokenizer="toy_proxy")
        total = next(row for row in rows if row["metric"] == "total_tokens" and row["group_type"] == "overall")
        self.assertEqual(total["eligible_case_count"], 2)
        self.assertEqual(total["overflow_case_count"], 1)
        self.assertEqual(total["overflow_proportion"], 0.5)
        root = next(row for row in rows if row["metric"] == "root_skill_md_tokens" and row["group_type"] == "overall")
        self.assertEqual(root["eligible_case_count"], 1)
        self.assertEqual(root["missing_case_count"], 1)
        self.assertEqual(root["overflow_case_count"], 0)

    def test_distribution_reports_all_missing_group(self) -> None:
        cases = [
            {"case_id": "c1", "judgment": "normal", "source": "a", "base_category": "x", "total_tokens": 10, "root_skill_md_tokens": None}
        ]
        rows = context_distribution_rows(cases, LABELS, tokenizer="toy_proxy")
        root = next(row for row in rows if row["metric"] == "root_skill_md_tokens" and row["group_type"] == "overall")
        self.assertEqual(root["observed_count"], 0)
        self.assertEqual(root["missing_count"], 1)
        self.assertIsNone(root["median"])


class ParserCoverageTests(unittest.TestCase):
    def test_python_denominator_and_case_coverage(self) -> None:
        cases = [
            {"case_id": "c1", "judgment": "normal", "source": "a"},
            {"case_id": "c2", "judgment": "malicious", "source": "a"},
            {"case_id": "c3", "judgment": "suspicious", "source": "b"},
        ]
        files = [
            {"case_id": "c1", "extension": ".py", "static_analysis_status": "python_ast_parsed", "ast_parse_error_type": None},
            {"case_id": "c2", "extension": ".py", "static_analysis_status": "python_ast_parse_error", "ast_parse_error_type": "SyntaxError"},
            {"case_id": "c3", "extension": ".js", "static_analysis_status": "lexical_only", "ast_parse_error_type": None},
        ]
        rows = parser_coverage_rows(cases, files, LABELS)
        overall = next(row for row in rows if row["analysis_type"] == "python_ast_summary" and row["group_type"] == "overall")
        self.assertEqual(overall["eligible_file_count"], 2)
        self.assertEqual(overall["success_file_count"], 1)
        self.assertEqual(overall["error_file_count"], 1)
        self.assertEqual(overall["success_rate"], 0.5)
        case_row = next(row for row in rows if row["analysis_type"] == "case_ast_coverage" and row["group_type"] == "overall")
        self.assertEqual(case_row["cases_without_python_files"], 1)
        self.assertEqual(case_row["cases_without_successful_ast"], 2)


class LabelQualityTests(unittest.TestCase):
    def test_review_availability_and_multilabel_denominators(self) -> None:
        cases = [
            {"case_id": "c1", "judgment": "normal", "source": "a", "risk_labels": ["T1", "T2"]},
            {"case_id": "c2", "judgment": "malicious", "source": "b", "risk_labels": ["T1"]},
            {"case_id": "c3", "judgment": "suspicious", "source": "a", "risk_labels": []},
        ]
        metadata = [
            {"id": "c1", "judgment": "normal", "manual_review_required": True, "label_rationale": "reviewed"},
            {"id": "c2", "judgment": "malicious", "manual_review_required": False, "previous_judgment": "suspicious"},
            {"id": "c3", "judgment": "suspicious"},
        ]
        links = [
            {"case_id": "c1", "label_type": "risk_labels", "label": "T1"},
            {"case_id": "c1", "label_type": "risk_labels", "label": "T2"},
            {"case_id": "c2", "label_type": "risk_labels", "label": "T1"},
        ]
        rows = label_quality_rows(cases, metadata, links, LABELS)
        availability = next(row for row in rows if row["analysis_type"] == "field_availability" and row["field"] == "manual_review_required" and row["group_type"] == "overall")
        self.assertEqual(availability["available_case_count"], 2)
        self.assertEqual(availability["denominator_case_count"], 3)
        pairs = risk_label_cooccurrence(cases, links)
        pair = next(row for row in pairs if row["label_a"] == "T1" and row["label_b"] == "T2")
        self.assertEqual(pair["cooccurring_case_count"], 1)
        self.assertEqual(pair["case_denominator"], 3)
        self.assertAlmostEqual(pair["jaccard"], 0.5)
        self.assertAlmostEqual(pair["lift"], 1.5)


class IntegrationTests(unittest.TestCase):
    def test_verified_copy_checks_expected_hash(self) -> None:
        import hashlib

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.txt"
            destination = root / "nested" / "copied.txt"
            source.write_text("evidence", encoding="utf-8")
            expected = hashlib.sha256(source.read_bytes()).hexdigest()
            result = verified_copy(source, destination, expected)
            self.assertEqual(result["sha256"], expected)
            self.assertEqual(destination.read_text(encoding="utf-8"), "evidence")
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                verified_copy(source, root / "bad.txt", "0" * 64)


if __name__ == "__main__":
    unittest.main()
