from __future__ import annotations

import unittest

from auditor.semantic.redaction import redact, secret_findings


class SemanticRedactionTests(unittest.TestCase):
    def test_sensitive_mapping_value_redacted(self):
        self.assertEqual(redact({"api_key": "secret"})["api_key"], "[REDACTED]")

    def test_bearer_redacted(self):
        credential = "a" * 16
        self.assertNotIn(credential, redact("Bearer " + credential))

    def test_known_hf_token_detected(self):
        self.assertIn("known_token_prefix", secret_findings("hf_" + "a" * 16))

    def test_benign_hash_not_flagged(self):
        self.assertEqual(secret_findings("0" * 64), [])
