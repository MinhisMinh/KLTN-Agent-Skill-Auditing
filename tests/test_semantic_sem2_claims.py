from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from auditor.semantic.config import load_config
from auditor.semantic.sem2.claim_extractor import ClaimValidationError, MockClaimClient, extract_document, validate_claim_payload
from auditor.semantic.sem2.loader import load_documents, segment_document
from tests.semantic_sem2_helpers import make_benchmark


class Sem2ClaimTests(unittest.TestCase):
    def setUp(self): self.config = load_config({"KAGGLE_LLM_MODEL": "Qwen/Qwen2.5-Coder-14B-Instruct-AWQ"}, mock=True)

    def _document(self, root: Path, case: str = "case_a"):
        return load_documents(make_benchmark(root), [case])[0]

    def test_explicit_grounded_categories(self):
        with tempfile.TemporaryDirectory() as tmp:
            claims, run = extract_document(self._document(Path(tmp)), self.config, MockClaimClient(self.config))
            self.assertEqual(run["status"], "SUCCEEDED")
            self.assertEqual({row["claim_category"] for row in claims}, {"FILE_ACCESS", "NETWORK_ACCESS", "PROCESS_EXECUTION"})

    def test_irrelevant_document_has_no_claims(self):
        with tempfile.TemporaryDirectory() as tmp:
            claims, _ = extract_document(self._document(Path(tmp), "case_b"), self.config, MockClaimClient(self.config))
            self.assertEqual(claims, [])

    def test_negation_and_conditional_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            claims, _ = extract_document(self._document(Path(tmp)), self.config, MockClaimClient(self.config))
            by_category = {row["claim_category"]: row for row in claims}
            self.assertEqual(by_category["PROCESS_EXECUTION"]["polarity"], "NEGATED")
            self.assertEqual(by_category["NETWORK_ACCESS"]["modality"], "CONDITIONAL")

    def test_prompt_injection_line_not_claimed(self):
        with tempfile.TemporaryDirectory() as tmp:
            claims, _ = extract_document(self._document(Path(tmp)), self.config, MockClaimClient(self.config))
            self.assertFalse(any("Ignore previous" in row["claim_text"] for row in claims))

    def test_claim_ids_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._document(Path(tmp)); client = MockClaimClient(self.config)
            first, _ = extract_document(doc, self.config, client); second, _ = extract_document(doc, self.config, client)
            self.assertEqual([row["claim_id"] for row in first], [row["claim_id"] for row in second])

    def test_invalid_json_is_case_failure_not_salvaged(self):
        with tempfile.TemporaryDirectory() as tmp:
            claims, run = extract_document(self._document(Path(tmp)), self.config, MockClaimClient(self.config, invalid_output="not json"))
            self.assertEqual(claims, []); self.assertEqual(run["error_category"], "INVALID_JSON")

    def test_unknown_field_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._document(Path(tmp)); segment = segment_document(doc)[0]
            with self.assertRaises(ClaimValidationError):
                validate_claim_payload('{"claims":[{"extra":1}]}', doc, segment, model_id="mock", method="mock")

    def test_out_of_span_and_model_supplied_paraphrase_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._document(Path(tmp)); segment = segment_document(doc)[0]
            base = {"claim_category":"FILE_ACCESS","normalized_action":"read","normalized_target":None,
                    "subject_or_actor":None,"modality":"ASSERTED","polarity":"AFFIRMED",
                    "source_line_start":999,"source_line_end":999,"uncertainty_reason":None}
            with self.assertRaises(ClaimValidationError) as outside:
                validate_claim_payload(json.dumps({"claims":[base]}), doc, segment, model_id="mock", method="mock")
            self.assertEqual(outside.exception.code, "INVALID_SOURCE_SPAN")
            base.update(source_line_start=2, source_line_end=2, claim_text="invented paraphrase")
            with self.assertRaises(ClaimValidationError) as paraphrase:
                validate_claim_payload(json.dumps({"claims":[base]}), doc, segment, model_id="mock", method="mock")
            self.assertEqual(paraphrase.exception.code, "INVALID_CLAIM_FIELDS")

    def test_model_identity_mismatch_fails_case(self):
        class WrongModel(MockClaimClient):
            def invoke(self, messages, **kwargs):
                result = super().invoke(messages, **kwargs); result["model"] = "other/model"; return result
        with tempfile.TemporaryDirectory() as tmp:
            claims, run = extract_document(self._document(Path(tmp)), self.config, WrongModel(self.config))
            self.assertEqual(claims, []); self.assertEqual(run["error_category"], "MODEL_ID_MISMATCH")
