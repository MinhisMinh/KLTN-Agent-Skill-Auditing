from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from auditor.semantic.config import load_config
from auditor.semantic.sem2.loader import load_documents, rsa_skill_sources
from auditor.semantic.sem2.provenance import backfill_sem2_run
from auditor.semantic.sem2.result_management import archive_semantic_results, cleanup_inventory
from auditor.semantic.sem2.workflow import run_sem2


class SemanticProvenanceTests(unittest.TestCase):
    def _rsa(self, base: Path) -> Path:
        root = base / "rsa"
        for dataset, folder, text in (
            ("benign", "066-memory-algernon-interview", "Reads a local file.\n"),
            ("malicious", "001-network-ip-info", "Calls a remote API.\n"),
        ):
            path = root / "data" / "skills" / dataset / folder
            path.mkdir(parents=True)
            (path / "SKILL.md").write_text(text, encoding="utf-8")
        return root

    def _run(self, root: Path, output: Path) -> None:
        sources = rsa_skill_sources(root)
        assert sources is not None
        config = load_config({"KAGGLE_LLM_MODEL": "mock-model"}, mock=True)
        run_sem2(
            benchmark_root=root, case_ids=sorted(sources), output_dir=output,
            config=config, mode="claims_only", fixture_mode=True,
        )

    def test_new_claims_retain_original_provenance_and_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self._rsa(base)
            case_id = sorted(rsa_skill_sources(root) or {})[0]
            document = load_documents(root, [case_id])[0]
            self.assertTrue(document.case_id.startswith("rsa_"))
            self.assertEqual(document.original_relative_path, f"{document.original_dataset}/{document.original_folder}/SKILL.md")
            run = base / "run"; self._run(root, run)
            claims = pq.read_table(run / "semantic_claims.parquet").to_pylist()
            self.assertTrue(claims)
            self.assertTrue(all(row["case_id"].startswith("rsa_") for row in claims))
            self.assertTrue(all(row["original_folder"] and row["original_relative_path"] for row in claims))
            self.assertTrue(all(row["source_excerpt"] == row["claim_text"] for row in claims))
            self.assertTrue(all(row["review_status"] == "pending" for row in claims))

    def test_backfill_verifies_source_and_detects_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = self._rsa(base); run = base / "run"
            self._run(root, run)
            result = backfill_sem2_run(dataset_root=root, run_dir=run, output_dir=base / "current")
            self.assertGreater(result["mapping_counts"]["VERIFIED"], 0)
            first = json.loads((base / "current" / "claims.jsonl").read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(first["review_status"], "pending")
            self.assertTrue(first["original_folder"])
            source = root / "data" / "skills" / first["original_relative_path"]
            source.write_text(source.read_text(encoding="utf-8") + "changed\n", encoding="utf-8")
            changed = backfill_sem2_run(dataset_root=root, run_dir=run, output_dir=base / "changed")
            self.assertGreater(changed["mapping_counts"]["UNRESOLVED"], 0)

    def test_duplicate_source_hash_is_ambiguous_not_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); root = base / "rsa"; text = "Reads a local file.\n"
            for dataset, folder in (("benign", "same-a"), ("malicious", "same-b")):
                path = root / "data" / "skills" / dataset / folder
                path.mkdir(parents=True); (path / "SKILL.md").write_bytes(text.encode("utf-8"))
            import hashlib
            digest = hashlib.sha256(text.encode()).hexdigest()
            run = base / "run"; run.mkdir()
            pq.write_table(pa.Table.from_pylist([{
                "claim_id": "claim_x", "case_id": "unknown_case", "skill_id": None,
                "source_line_start": 1, "source_line_end": 1,
                "source_excerpt_sha256": hashlib.sha256(text.rstrip("\n").encode()).hexdigest(),
                "normalized_action": "read", "normalized_target": "file",
                "polarity": "AFFIRMED", "modality": "ASSERTED",
                "claim_category": "FILE_ACCESS", "claim_text": text.rstrip("\n"),
                "extraction_status": "VALIDATED",
            }]), run / "semantic_claims.parquet")
            pq.write_table(pa.Table.from_pylist([{
                "case_id": "unknown_case", "document_sha256": digest,
            }]), run / "document_inventory.parquet")
            (run / "manifest.json").write_text(json.dumps({"completion_status": "COMPLETED", "run_id": "r"}), encoding="utf-8")
            (run / "run_validation.json").write_text(json.dumps({"status": "valid"}), encoding="utf-8")
            result = backfill_sem2_run(dataset_root=root, run_dir=run, output_dir=base / "current")
            self.assertEqual(result["mapping_counts"], {"VERIFIED": 0, "AMBIGUOUS": 1, "UNRESOLVED": 0})


class SemanticResultManagementTests(unittest.TestCase):
    def _candidate(self, root: Path, name: str, created: str, valid: bool = True) -> None:
        final = root / name / "final"; final.mkdir(parents=True)
        (final / "manifest.json").write_text(json.dumps({
            "completion_status": "COMPLETED", "created_at_utc": created,
            "run_id": name, "extraction_fingerprint": name, "model": {"model_id": "m"},
            "merge": {"plan_id": name, "expected_case_count": 2, "merged_case_count": 2},
        }), encoding="utf-8")
        (final / "run_validation.json").write_text(json.dumps({"status": "valid" if valid else "invalid"}), encoding="utf-8")

    def test_latest_verified_metadata_selected_and_dry_run_is_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "semantic"; root.mkdir()
            self._candidate(root, "old", "2026-01-01T00:00:00+00:00")
            self._candidate(root, "new", "2026-02-01T00:00:00+00:00")
            before = sorted(path.relative_to(root).as_posix() for path in root.rglob("*"))
            result = archive_semantic_results(semantic_root=root, archive_root=Path(tmp) / "archive", dry_run=True)
            after = sorted(path.relative_to(root).as_posix() for path in root.rglob("*"))
            self.assertEqual(result["selected_production"]["directory"], "new")
            self.assertEqual(before, after)
            self.assertFalse((Path(tmp) / "archive").exists())

    def test_tied_latest_runs_stop_as_ambiguous(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "semantic"; root.mkdir()
            self._candidate(root, "a", "2026-02-01T00:00:00+00:00")
            self._candidate(root, "b", "2026-02-01T00:00:00+00:00")
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                cleanup_inventory(root)

    def test_archive_moves_without_deleting_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "semantic"; root.mkdir()
            self._candidate(root, "production", "2026-02-01T00:00:00+00:00")
            source = root / "production" / "recovery.bin"; source.write_bytes(b"recoverable")
            archive = Path(tmp) / "archive"
            result = archive_semantic_results(semantic_root=root, archive_root=archive, dry_run=False)
            self.assertTrue(result["modified"])
            self.assertFalse((root / "production").exists())
            self.assertEqual((archive / "production" / "recovery.bin").read_bytes(), b"recoverable")
