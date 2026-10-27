from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pyarrow.parquet as pq

from auditor.semantic.config import load_config
from auditor.semantic.sem2.claim_extractor import MockClaimClient
from auditor.semantic.sem2.evidence_retriever import MG2ContractError, verify_mg2_integration
from auditor.semantic.sem2.validation import validate_sem2_run
from auditor.semantic.sem2.workflow import run_sem2
from tests.semantic_sem2_helpers import make_benchmark, make_mg2


class Sem2WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.config = load_config({"KAGGLE_LLM_MODEL": "Qwen/Qwen2.5-Coder-14B-Instruct-AWQ"}, mock=True)

    def test_full_offline_workflow_and_independent_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark = make_benchmark(root); mg2 = make_mg2(root); output = root / "run"
            result = run_sem2(benchmark_root=benchmark, case_ids=["case_a", "case_b"], output_dir=output, config=self.config, mg2_integration_dir=mg2, fixture_mode=True)
            self.assertEqual(result["validation"]["status"], "valid")
            self.assertEqual(validate_sem2_run(output, benchmark_root=benchmark)["status"], "valid")

    def test_all_nine_artifacts_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); output = root / "run"
            run_sem2(benchmark_root=make_benchmark(root), case_ids=["case_a"], output_dir=output, config=self.config, mg2_integration_dir=make_mg2(root), fixture_mode=True)
            self.assertEqual(len(list(output.iterdir())), 9)
            self.assertTrue((output / "sem3_input_contract.json").is_file())

    def test_partial_document_failure_preserves_other_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); output = root / "run"
            run_sem2(benchmark_root=make_benchmark(root), case_ids=["case_a", "case_missing"], output_dir=output, config=self.config, mg2_integration_dir=make_mg2(root), fixture_mode=True)
            coverage = {row["case_id"]: row for row in pq.read_table(output / "case_coverage.parquet").to_pylist()}
            self.assertGreater(coverage["case_a"]["claim_count"], 0)
            self.assertEqual(coverage["case_missing"]["extraction_status"], "SKIPPED_DOCUMENT_ERROR")

    def test_offline_mode_never_constructs_network_client(self):
        with tempfile.TemporaryDirectory() as tmp, patch("auditor.semantic.sem2.workflow.OpenAICompatibleClient", side_effect=AssertionError("network client used")):
            root = Path(tmp)
            run_sem2(benchmark_root=make_benchmark(root), case_ids=["case_a"], output_dir=root / "run", config=self.config, mg2_integration_dir=make_mg2(root), fixture_mode=True)

    def test_checkpoint_resume_avoids_duplicate_inference(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark = make_benchmark(root); mg2 = make_mg2(root); checkpoint = root / "checkpoint.sqlite"; run_id = "11111111-1111-4111-8111-111111111111"
            first = MockClaimClient(self.config)
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "one", config=self.config, mg2_integration_dir=mg2, client=first, fixture_mode=True, checkpoint_path=checkpoint, run_id=run_id)
            second = MockClaimClient(self.config)
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "two", config=self.config, mg2_integration_dir=mg2, client=second, fixture_mode=True, checkpoint_path=checkpoint, run_id=run_id)
            self.assertGreater(first.invoke_count, 0); self.assertEqual(second.invoke_count, 0)

    def test_output_immutability(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); output = root / "run"; benchmark = make_benchmark(root); mg2 = make_mg2(root)
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=output, config=self.config, mg2_integration_dir=mg2, fixture_mode=True)
            with self.assertRaises(FileExistsError):
                run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=output, config=self.config, mg2_integration_dir=mg2, fixture_mode=True)

    def test_tampered_artifact_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); output = root / "run"
            run_sem2(benchmark_root=make_benchmark(root), case_ids=["case_a"], output_dir=output, config=self.config, mg2_integration_dir=make_mg2(root), fixture_mode=True)
            with (output / "semantic_claims.parquet").open("ab") as handle: handle.write(b"tamper")
            self.assertEqual(validate_sem2_run(output)["status"], "invalid")

    def test_claims_only_mode_requires_no_mg2(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); output = root / "claims"
            run_sem2(benchmark_root=make_benchmark(root), case_ids=["case_a"], output_dir=output, config=self.config, mode="claims_only")
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["mg2_provenance"]["status"], "not_used")

    def test_missing_upstream_provenance_is_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_mg2(Path(tmp)); missing = Path(tmp) / "missing.parquet"
            manifest_path = root / "integration_manifest.json"; manifest = json.loads(manifest_path.read_text())
            manifest["input_tables"] = {"missing": {"path": str(missing), "sha256": "0" * 64, "size_bytes": 1}}
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(MG2ContractError, "upstream artifacts are missing"):
                verify_mg2_integration(root, require_upstream=True, fixture_mode=True)

    def test_normalized_outputs_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark = make_benchmark(root); mg2 = make_mg2(root)
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "one", config=self.config, mg2_integration_dir=mg2, fixture_mode=True)
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "two", config=self.config, mg2_integration_dir=mg2, fixture_mode=True)
            for name in ("semantic_claims.parquet", "evidence_candidates.parquet", "claim_evidence_candidates.parquet", "case_coverage.parquet"):
                self.assertEqual(pq.read_table(root / "one" / name).to_pylist(), pq.read_table(root / "two" / name).to_pylist())
