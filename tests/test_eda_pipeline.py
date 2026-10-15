from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from eda.archive import canonical_path_issues, enumerate_archive
from eda.config import PipelineConfig
from eda.pipeline import run_pipeline
from eda.static_analysis import analyze_records
from eda.text_features import build_tokenizer, extract_text_features


class TextFeatureTests(unittest.TestCase):
    def test_physical_lines_tokens_and_python_loc(self) -> None:
        tokenizer, _ = build_tokenizer("unicode_wordpunct_v1")
        result, normalized = extract_text_features(
            b"# comment\nvalue = 1\n\n", "scripts/example.py", tokenizer, 1024
        )
        self.assertEqual(result["total_lines"], 3)
        self.assertEqual(result["blank_lines"], 1)
        self.assertEqual(result["code_lines"], 1)
        self.assertEqual(result["comment_lines"], 1)
        self.assertIsNotNone(normalized)

    def test_path_safety(self) -> None:
        self.assertIn("path_traversal", canonical_path_issues("root/case_00000/../escape.py"))
        self.assertIn("windows_invalid_component", canonical_path_issues("root/case_00000/compact:before/a.js"))


class PipelineTests(unittest.TestCase):
    def make_fixture(self, root: Path) -> tuple[Path, Path, Path]:
        archive_path = root / "fixture.zip"
        extracted = root / "extracted" / "benchmark_full_v1.0"
        extracted.mkdir(parents=True)
        entries = {
            "benchmark_full_v1.0/case_00000/SKILL.md": "hello world\n",
            "benchmark_full_v1.0/case_00000/scripts/a.py": "# note\nimport subprocess\ndef demo(flag):\n    if flag:\n        subprocess.run(['echo', 'fixture'])\n",
            "benchmark_full_v1.0/case_00000/shared.txt": "duplicate fixture\n",
            "benchmark_full_v1.0/case_00001/SKILL.md": "hello brave world\n",
            "benchmark_full_v1.0/case_00001/nested/SKILL.md": "nested\n",
            "benchmark_full_v1.0/case_00001/hooks/compact:before/handler.js": "// fixture\nconst x = 1;\n",
            "benchmark_full_v1.0/case_00001/shared.txt": "duplicate fixture\n",
            "benchmark_full_v1.0/case_00001/empty.txt": "",
            "benchmark_full_v1.0/case_00001/malformed.txt": b"\xff\xfe",
            "benchmark_full_v1.0/case_00001/scripts/bad.py": "def broken(:\n    pass\n",
            "benchmark_full_v1.0/case_00001/../escape.py": "print('data only')\n",
        }
        ground_truth = {
            "metadata": {"version": "fixture-v1", "total_cases": 2},
            "risk_taxonomy": {"T01": "Fixture label"},
            "test_cases": [
                {
                    "id": "case_00000",
                    "judgment": "normal",
                    "risk_labels": [],
                    "source": "fixture",
                    "base_category": "toy",
                    "primary_pattern": None,
                    "attack_pattern": [],
                    "vuln_signals": [],
                    "skill_path": "benchmark_full_v1.0/case_00000",
                },
                {
                    "id": "case_00001",
                    "judgment": "suspicious",
                    "risk_labels": ["T01"],
                    "source": "fixture",
                    "base_category": "toy",
                    "primary_pattern": "fixture",
                    "attack_pattern": ["fixture"],
                    "vuln_signals": [],
                    "skill_path": "benchmark_full_v1.0/case_00001",
                },
            ],
        }
        entries["benchmark_full_v1.0/ground_truth.json"] = json.dumps(ground_truth)
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        for name, content in entries.items():
            if "/case_" not in name or name.endswith("case_00001/SKILL.md"):
                continue
            relative = name.split("benchmark_full_v1.0/", 1)[1]
            if ".." in relative.split("/"):
                continue
            local = extracted.joinpath(*(part.replace(":", "_") for part in relative.split("/")))
            local.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                local.write_bytes(content)
            else:
                local.write_text(content, encoding="utf-8")
        ground_truth_path = root / "ground_truth.json"
        ground_truth_path.write_text(json.dumps(ground_truth), encoding="utf-8")
        return archive_path, ground_truth_path, extracted

    def test_end_to_end_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive, ground_truth, extracted = self.make_fixture(root)
            output = root / "output"
            result = run_pipeline(
                PipelineConfig(
                    archive_path=archive,
                    ground_truth_path=ground_truth,
                    output_dir=output,
                    extracted_root=extracted,
                    protected_dataset_root=root / "protected",
                    near_duplicate_threshold=0.1,
                    static_analysis=True,
                ),
                argv=["fixture"],
            )
            self.assertEqual(result["counts"]["file_rows"], 11)
            self.assertEqual(result["counts"]["case_rows"], 2)
            self.assertGreaterEqual(result["counts"]["security_findings"], 1)
            quality = json.loads((output / "data_quality_report.json").read_text(encoding="utf-8"))
            statuses = quality["archive"]["reconciliation_status_counts"]
            self.assertEqual(statuses["missing"], 2)
            self.assertEqual(statuses["windows_normalized"], 1)
            self.assertEqual(len(quality["archive"]["unsafe_entries"]), 2)
            self.assertEqual(result["counts"]["exact_duplicate_groups"], 1)
            self.assertTrue(quality["reconciliation"]["matches"])
            for name in (
                "dataset_manifest.json",
                "file_features.parquet",
                "case_features.parquet",
                "case_label_links.parquet",
                "security_features.parquet",
                "static_analysis_report.json",
                "data_quality_report.json",
                "eda_report.md",
                "run_log.json",
            ):
                self.assertTrue((output / name).is_file(), name)

    def test_python_ast_metrics_and_indicator(self) -> None:
        record = {
            "case_id": "case_00000",
            "archive_path": "fixture/case_00000/scripts/a.py",
            "relative_path": "scripts/a.py",
            "extension": ".py",
            "normalized_text": "import subprocess\ndef f(x):\n    if x:\n        subprocess.run(['echo', 'fixture'])\n",
        }
        findings, quality = analyze_records([record], 10)
        self.assertTrue(record["ast_parse_ok"])
        self.assertGreater(record["ast_nodes"], 0)
        self.assertGreaterEqual(record["cyclomatic_complexity"], 2)
        self.assertEqual([finding["rule_id"] for finding in findings], ["API_PROCESS_EXEC"])
        self.assertEqual(quality["truncated_finding_count"], 0)

    def test_refuses_output_inside_protected_dataset(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive, ground_truth, _ = self.make_fixture(root)
            config = PipelineConfig(
                archive_path=archive,
                ground_truth_path=ground_truth,
                output_dir=root / "protected" / "results",
                protected_dataset_root=root / "protected",
            ).resolved()
            with self.assertRaisesRegex(ValueError, "protected dataset root"):
                config.validate()


if __name__ == "__main__":
    unittest.main()

