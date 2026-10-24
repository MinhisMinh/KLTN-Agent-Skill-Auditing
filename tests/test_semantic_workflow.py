from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import pyarrow.parquet as pq

from auditor.semantic.config import load_config
from auditor.semantic.llm_client import MockSemanticClient
from auditor.semantic.workflow import run_smoke_test


class SemanticWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.config = load_config({}, mock=True)

    def test_mock_end_to_end_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            result = run_smoke_test(self.config, out)
            self.assertEqual(result["status"], "succeeded")
            self.assertEqual(result["validation"]["status"], "valid")

    def test_failure_routes_to_persisted_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            result = run_smoke_test(self.config, out, mock_outcome="auth")
            self.assertEqual(result["status"], "failed")
            row = pq.read_table(out / "workflow_runs.parquet").to_pylist()[0]
            self.assertEqual(row["error_category"], "authentication")

    def test_deterministic_content_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "first"; second = Path(tmp) / "second"
            run_smoke_test(self.config, first); run_smoke_test(self.config, second)
            a = pq.read_table(first / "llm_calls.parquet").to_pylist()[0]
            b = pq.read_table(second / "llm_calls.parquet").to_pylist()[0]
            self.assertEqual((a["request_sha256"], a["response_sha256"]), (b["request_sha256"], b["response_sha256"]))

    def test_resume_completed_graph_without_duplicate_invoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); checkpoint = root / "checkpoint.sqlite"; run_id = "11111111-1111-4111-8111-111111111111"
            first_client = MockSemanticClient(self.config)
            run_smoke_test(self.config, root / "one", client=first_client, run_id=run_id, checkpoint_path=checkpoint)
            second_client = MockSemanticClient(self.config)
            run_smoke_test(self.config, root / "two", client=second_client, run_id=run_id, checkpoint_path=checkpoint)
            self.assertEqual(first_client.invoke_count, 1)
            self.assertEqual(second_client.invoke_count, 0)

    def test_existing_output_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"; out.mkdir()
            with self.assertRaises(FileExistsError):
                run_smoke_test(self.config, out)

    def test_raw_response_not_stored(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"; run_smoke_test(self.config, out)
            for path in out.iterdir():
                self.assertNotIn("SEM1 benign smoke test", path.read_bytes().decode("latin1"))

    def test_non_json_model_content_rejected(self):
        class InvalidJsonClient(MockSemanticClient):
            def invoke(self, messages):
                result = super().invoke(messages); result["content"] = "plain text"; return result
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            run_smoke_test(self.config, out, client=InvalidJsonClient(self.config))
            row = pq.read_table(out / "workflow_runs.parquet").to_pylist()[0]
            self.assertEqual(row["error_category"], "invalid_model_json")

    def test_reported_model_mismatch_rejected(self):
        class WrongModelClient(MockSemanticClient):
            def invoke(self, messages):
                result = super().invoke(messages); result["model"] = "other/model"; return result
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            run_smoke_test(self.config, out, client=WrongModelClient(self.config))
            row = pq.read_table(out / "workflow_runs.parquet").to_pylist()[0]
            self.assertEqual(row["error_category"], "model_identity_mismatch")
