from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from scripts.analyze_rsa_mg1_full import (
    callsite_coverage_rows,
    ensure_same_dataset,
    require_columns,
    require_file,
    safe_ratio,
)


class RSAFullAnalysisContractTests(unittest.TestCase):
    def test_zero_denominator_is_unknown_not_zero(self) -> None:
        self.assertIsNone(safe_ratio(0, 0))
        self.assertIsNone(safe_ratio(7, 0))
        self.assertEqual(safe_ratio(1, 4), 0.25)

    def test_missing_file_fails_clearly(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing.parquet"
            with self.assertRaisesRegex(FileNotFoundError, "required input artifact is missing"):
                require_file(missing)

    def test_incorrect_parquet_schema_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fixture.parquet"
            pq.write_table(pa.table({"wrong": [1]}), path)
            with self.assertRaisesRegex(ValueError, "missing columns: case_id"):
                require_columns(path, {"case_id"})

    def test_mismatched_dataset_or_case_count_is_rejected(self) -> None:
        inventory = {"dataset_tree_sha256": "a"}
        baseline = {"dataset_tree_sha256": "a", "selected_case_count": 100}
        with self.assertRaisesRegex(ValueError, "dataset_tree_sha256"):
            ensure_same_dataset(inventory, baseline, {"dataset_tree_sha256": "b", "selected_case_count": 100})
        with self.assertRaisesRegex(ValueError, "selected_case_count"):
            ensure_same_dataset(inventory, baseline, {"dataset_tree_sha256": "a", "selected_case_count": 99})

    def test_multiple_arguments_and_target_absence_use_callsite_denominator(self) -> None:
        calls = [
            {"callsite_id": "c1", "language_id": "python", "native_ast_kind": "Call", "resolution_status": "SYNTACTIC_DOTTED_NAME"},
            {"callsite_id": "c2", "language_id": "python", "native_ast_kind": "Call", "resolution_status": "UNRESOLVED_DYNAMIC"},
            {"callsite_id": "c3", "language_id": "python", "native_ast_kind": "Call", "resolution_status": "SYNTACTIC_DOTTED_NAME"},
        ]
        # Repeated values and same callsite remain two facts but one covered callsite.
        arguments = [
            {"callsite_id": "c1", "normalized_value": "same"},
            {"callsite_id": "c1", "normalized_value": "same"},
            {"callsite_id": "c2", "normalized_value": None},
        ]
        targets = [{"callsite_id": "c2", "target_type": "FILE_PATH"}]
        rows = callsite_coverage_rows(calls, arguments, targets)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["callsite_count"], 3)
        self.assertEqual(row["with_argument_count"], 2)
        self.assertEqual(row["with_target_count"], 1)
        self.assertEqual(row["without_argument_or_target_count"], 1)
        self.assertEqual(row["unresolved_callsite_count"], 1)


if __name__ == "__main__":
    unittest.main()
