from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from auditor.semantic.config import load_config
from auditor.semantic.sem2.claim_extractor import (
    ClaimValidationError, MockClaimClient, extract_document, validate_claim_payload,
)
from auditor.semantic.sem2.loader import Document, load_documents, segment_document
from auditor.semantic.sem2.workflow import run_sem2
from tests.semantic_sem2_helpers import make_benchmark


class Sem2DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.config = load_config({
            "KAGGLE_LLM_MODEL": "Qwen/Qwen2.5-Coder-14B-Instruct-AWQ",
            "SEMANTIC_LLM_MAX_TOKENS": "1024",
        }, mock=True)

    def _document(self, root: Path):
        return load_documents(make_benchmark(root), ["case_a"])[0]

    def _claim(self, **changes):
        claim = {
            "claim_category": "FILE_ACCESS", "claim_text": "Reads files from ./input.txt.",
            "normalized_action": "read file", "normalized_target": "./input.txt",
            "subject_or_actor": None, "modality": "ASSERTED", "polarity": "AFFIRMED",
            "source_line_start": 2, "source_line_end": 2, "uncertainty_reason": None,
        }
        claim.update(changes)
        return claim

    def _error(self, document, payload) -> ClaimValidationError:
        segment = segment_document(document)[0]
        with self.assertRaises(ClaimValidationError) as caught:
            validate_claim_payload(payload, document, segment, model_id=self.config.model, method="mock")
        return caught.exception

    def test_invalid_json_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            error = self._error(self._document(Path(tmp)), "not json")
            self.assertEqual(error.code, "INVALID_JSON")
            self.assertEqual(error.metadata["json_error_line"], 1)

    def test_invalid_json_schema_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            error = self._error(self._document(Path(tmp)), '{"claims":{}}')
            self.assertEqual(error.code, "INVALID_JSON_SCHEMA")
            self.assertFalse(error.metadata["claims_is_array"])

    def test_invalid_claim_fields_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            claim = self._claim(); del claim["uncertainty_reason"]
            error = self._error(self._document(Path(tmp)), json.dumps({"claims": [claim]}))
            self.assertEqual(error.code, "INVALID_CLAIM_FIELDS")
            self.assertEqual(error.metadata["missing_fields"], ["uncertainty_reason"])

    def test_invalid_enum_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            error = self._error(self._document(Path(tmp)), json.dumps({"claims": [self._claim(modality="ALWAYS")]}))
            self.assertEqual(error.code, "INVALID_ENUM")
            self.assertEqual(error.metadata["field"], "modality")

    def test_invalid_source_span_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            error = self._error(self._document(Path(tmp)), json.dumps({"claims": [self._claim(source_line_start=999, source_line_end=999)]}))
            self.assertEqual(error.code, "INVALID_SOURCE_SPAN")
            self.assertEqual(error.metadata["source_line_start"], 999)

    def test_ungrounded_claim_text_diagnostic_contains_hashes_not_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            invented = "invented private material"
            error = self._error(self._document(Path(tmp)), json.dumps({"claims": [self._claim(claim_text=invented)]}))
            self.assertEqual(error.code, "UNGROUNDED_CLAIM_TEXT")
            self.assertNotIn(invented, json.dumps(error.metadata))
            self.assertEqual(len(error.metadata["claim_text_sha256"]), 64)

    def test_sensitive_content_rejected_diagnostic_does_not_persist_value(self):
        text = "# Fixture\nUse Bearer ABCDEFGH for access.\n"
        document = Document("case_sensitive", None, "case_sensitive/SKILL.md", "directory", "LOADED", text,
                            "a" * 64, len(text.encode()), len(text), 2, 10, None)
        claim = self._claim(claim_text="Use Bearer ABCDEFGH for access.", source_line_start=2, source_line_end=2,
                            normalized_target=None)
        error = self._error(document, json.dumps({"claims": [claim]}))
        self.assertEqual(error.code, "SENSITIVE_CONTENT_REJECTED")
        self.assertNotIn("ABCDEFGH", json.dumps(error.metadata))

    def test_model_id_mismatch_diagnostic(self):
        class WrongModel(MockClaimClient):
            def invoke(self, messages):
                response = super().invoke(messages); response["model"] = "other/model"; return response
        with tempfile.TemporaryDirectory() as tmp:
            claims, run = extract_document(self._document(Path(tmp)), self.config, WrongModel(self.config))
            self.assertEqual(claims, [])
            self.assertEqual(run["error_code"], "MODEL_ID_MISMATCH")
            self.assertNotIn("other/model", json.dumps(run["error_metadata"]))

    def test_output_truncated_requires_finish_reason(self):
        class TokenLimitButStopped(MockClaimClient):
            def invoke(self, messages):
                response = super().invoke(messages)
                response["usage"]["completion_tokens"] = self.config.max_tokens
                return response

        with tempfile.TemporaryDirectory() as tmp:
            document = self._document(Path(tmp))
            truncated = MockClaimClient(self.config, invalid_output="not json", finish_reason="length")
            _, truncated_run = extract_document(document, self.config, truncated)
            self.assertEqual(truncated_run["error_code"], "OUTPUT_TRUNCATED")
            limited_but_stopped = TokenLimitButStopped(self.config, invalid_output="not json", finish_reason="stop")
            _, invalid_run = extract_document(document, self.config, limited_but_stopped)
            self.assertEqual(invalid_run["completion_tokens"], self.config.max_tokens)
            self.assertEqual(invalid_run["error_code"], "INVALID_JSON")

    def test_checkpoint_and_progress_store_only_bounded_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark = make_benchmark(root); checkpoint = root / "checkpoint.sqlite"
            progress = []
            result = run_sem2(
                benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "final",
                incomplete_output_dir=root / "diagnostic", config=self.config, mode="claims_only",
                client=MockClaimClient(self.config, invalid_output="not json", finish_reason="stop"),
                checkpoint_path=checkpoint, run_id="diagnostic-pilot", resume=True, retry_failed=True,
                batch_context={"plan_id": "fixture", "batch_id": "batch_0001", "planned_case_count": 1, "executed_case_count": 1},
                progress_callback=progress.append,
            )
            self.assertEqual(result["status"], "FAILED")
            status = json.loads((root / "diagnostic" / "segment_status.json").read_text(encoding="utf-8"))
            segment = status["segments"][0]
            self.assertEqual(segment["error_code"], "INVALID_JSON")
            self.assertIn("json_error_column", segment["error_metadata"])
            self.assertEqual(progress[0]["error_code"], "INVALID_JSON")
            self.assertIn("json_error_position", progress[0]["error_metadata"])
            db = sqlite3.connect(checkpoint)
            try:
                metrics = json.loads(db.execute("SELECT metrics_json FROM segments_v2").fetchone()[0])
            finally:
                db.close()
            self.assertEqual(metrics["error_code"], "INVALID_JSON")
            self.assertNotIn("not json", json.dumps(metrics))

    def test_pre_diagnostic_success_checkpoint_remains_reusable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark = make_benchmark(root); checkpoint = root / "checkpoint.sqlite"
            run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "first",
                     config=self.config, mode="claims_only", checkpoint_path=checkpoint,
                     run_id="existing-success")
            db = sqlite3.connect(checkpoint)
            try:
                metrics = json.loads(db.execute("SELECT metrics_json FROM segments_v2").fetchone()[0])
                for key in ("error_code", "error_metadata", "finish_reason"):
                    metrics.pop(key, None)
                db.execute("UPDATE segments_v2 SET metrics_json=?", (json.dumps(metrics),))
                db.commit()
            finally:
                db.close()
            client = MockClaimClient(self.config)
            result = run_sem2(benchmark_root=benchmark, case_ids=["case_a"], output_dir=root / "second",
                              config=self.config, mode="claims_only", checkpoint_path=checkpoint,
                              run_id="existing-success", client=client, resume=True)
            self.assertEqual(result["status"], "COMPLETED")
            self.assertEqual(client.invoke_count, 0)

