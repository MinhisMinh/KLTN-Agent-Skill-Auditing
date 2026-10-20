from __future__ import annotations
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from auditor.static_features import build_feature_rows
from auditor.prefilter import decide
from auditor.contracts import Action, AuditRequest, TaskPolicy

class StarterTests(unittest.TestCase):
    def test_static_features_case_level_and_no_leakage_fields(self):
        cases = [
            {"case_id": "c2", "source": "injected", "judgment": "malicious", "n_files": 1},
            {"case_id": "c1", "source": "safe_pool", "judgment": "normal", "n_files": 1},
        ]
        files = [
            {"case_id": "c1", "static_analysis_status": "python_ast_parsed"},
            {"case_id": "c2", "static_analysis_status": "lexical_only"},
        ]
        findings = [
            {"case_id": "c2", "rule_id": "API_DYNAMIC_CODE"},
            {"case_id": "c2", "rule_id": "ENC_BASE64_LONG"},
        ]
        rows = build_feature_rows(cases, files, findings)
        self.assertEqual([r["case_id"] for r in rows], ["c1", "c2"])
        self.assertNotIn("source", rows[0])
        self.assertNotIn("judgment", rows[0])
        self.assertEqual(rows[1]["has_API_DYNAMIC_CODE"], 1)
        self.assertEqual(decide(rows[1]).action, Action.REVIEW)
        self.assertEqual(decide(rows[0]).action, Action.UNKNOWN)
    def test_orphan_findings_rejected(self):
        with self.assertRaisesRegex(ValueError, "orphan"):
            build_feature_rows([{"case_id": "c1"}], [], [{"case_id":"unknown", "rule_id":"API_NETWORK"}])
    def test_budgets_validated(self):
        with self.assertRaises(ValueError):
            AuditRequest("x","pkg",TaskPolicy("t","task"), -1)

if __name__ == "__main__":
    unittest.main()
