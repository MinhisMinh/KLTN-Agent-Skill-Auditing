from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

import pyarrow.parquet as pq

from auditor.graph.rsa_adapter import (
    build_mg1_rsa, compare_mg1_rsa, inventory_rsa_dataset, validate_mg1_rsa,
)


class RSAAdapterTests(unittest.TestCase):
    def _dataset(self, root: Path) -> Path:
        dataset = root / "rsa"
        benign = dataset / "data" / "skills" / "benign" / "same_name"
        malicious = dataset / "data" / "skills" / "malicious" / "same_name"
        benign.mkdir(parents=True); malicious.mkdir(parents=True)
        (benign / "SKILL.md").write_text("# harmless fixture\n", encoding="utf-8")
        (benign / "main.py").write_text("open('input.txt')\n", encoding="utf-8")
        (benign / "broken.py").write_text("def broken(:\n", encoding="utf-8")
        (benign / "README.txt").write_text("document only\n", encoding="utf-8")
        (malicious / "SKILL.md").write_text("# second harmless fixture\n", encoding="utf-8")
        (malicious / "main.py").write_text("open(dynamic_name)\n", encoding="utf-8")
        (malicious / "_meta.json").write_text(json.dumps({"label": "must_not_be_a_feature"}), encoding="utf-8")
        try:
            os.symlink(benign / "main.py", benign / "linked.py")
        except (OSError, NotImplementedError):
            pass
        return dataset

    def test_inventory_build_validate_compare_and_case_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); dataset = self._dataset(root); inventory = root / "inventory"
            inventory_rsa_dataset(dataset, inventory)
            files = pq.read_table(inventory / "files.parquet").to_pylist()
            main_rows = [row for row in files if row["relative_path"] == "main.py"]
            self.assertEqual(len(main_rows), 2)
            self.assertNotEqual(main_rows[0]["case_id"], main_rows[1]["case_id"])
            skipped = (inventory / "skipped_paths.csv").read_text(encoding="utf-8")
            if (dataset / "data" / "skills" / "benign" / "same_name" / "linked.py").is_symlink():
                self.assertIn("symlink_not_followed", skipped)

            baseline = root / "baseline"; extended = root / "extended"
            build_mg1_rsa(inventory_dir=inventory, mode="baseline", output_dir=baseline)
            build_mg1_rsa(inventory_dir=inventory, mode="extended", output_dir=extended)
            repeated = root / "extended_repeated"
            build_mg1_rsa(inventory_dir=inventory, mode="extended", output_dir=repeated)
            self.assertEqual(validate_mg1_rsa(baseline, inventory)["status"], "valid")
            self.assertEqual(validate_mg1_rsa(extended, inventory)["status"], "valid")
            self.assertEqual(pq.read_table(baseline / "argument_facts.parquet").num_rows, 0)
            self.assertGreater(pq.read_table(extended / "argument_facts.parquet").num_rows, 0)
            argument_rows = pq.read_table(extended / "argument_facts.parquet").to_pylist()
            callsite_ids = {row["callsite_id"] for row in pq.read_table(extended / "callsites.parquet").to_pylist()}
            ast_ids = {row["ast_entity_id"] for row in pq.read_table(extended / "ast_entities.parquet").to_pylist()}
            self.assertTrue(all(row["schema_version"] == "mg1_security_structure_v2" for row in argument_rows))
            self.assertTrue(all(row["syntactic_occurrence"] for row in argument_rows))
            self.assertTrue(all(row["callsite_id"] in callsite_ids for row in argument_rows))
            self.assertTrue(all(row["ast_entity_id"] in ast_ids for row in argument_rows))
            for filename, id_field in (
                ("argument_facts.parquet", "argument_fact_id"),
                ("binding_facts.parquet", "binding_fact_id"),
            ):
                first_ids = [row[id_field] for row in pq.read_table(extended / filename).to_pylist()]
                repeated_ids = [row[id_field] for row in pq.read_table(repeated / filename).to_pylist()]
                self.assertEqual(first_ids, repeated_ids)
            coverage = pq.read_table(extended / "file_coverage.parquet").to_pylist()
            self.assertIn("parse_error", {row["parse_status"] for row in coverage})
            meta = next(row for row in coverage if row["relative_path"] == "_meta.json")
            self.assertEqual(meta["parse_status"], "excluded_evaluation_metadata")
            comparison = compare_mg1_rsa(baseline, extended, root / "comparison")
            self.assertEqual(comparison["status"], "descriptive_only")

    def test_missing_dataset_is_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(FileNotFoundError, "does not exist"):
                inventory_rsa_dataset(root / "missing", root / "out")


if __name__ == "__main__":
    unittest.main()
