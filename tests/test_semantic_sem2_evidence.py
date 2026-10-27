from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from auditor.semantic.sem2.candidate_linker import link_candidates
from auditor.semantic.sem2.evidence_retriever import MG2ContractError, retrieve_case_evidence, verify_mg2_integration
from tests.semantic_sem2_helpers import make_mg2


CLAIM = {"claim_id": "claim_a", "case_id": "case_a", "claim_category": "NETWORK_ACCESS", "normalized_action": "access network", "normalized_target": "https://example.test/api"}


class Sem2EvidenceTests(unittest.TestCase):
    def test_fixture_contract_and_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = verify_mg2_integration(make_mg2(Path(tmp)), fixture_mode=True)
            self.assertEqual(result["status"], "valid")

    def test_hash_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_mg2(Path(tmp)); manifest = root / "integration_manifest.json"
            data = json.loads(manifest.read_text()); data["output_artifacts"]["unified_operations.parquet"]["sha256"] = "0" * 64
            manifest.write_text(json.dumps(data))
            with self.assertRaisesRegex(MG2ContractError, "hash mismatch"): verify_mg2_integration(root, fixture_mode=True)

    def test_case_scoped_retrieval_and_status_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows, _, coverage = retrieve_case_evidence(make_mg2(Path(tmp)), ["case_a", "case_b"], fixture_mode=True)
            self.assertTrue(all(row["case_id"] == "case_a" for row in rows))
            flow = next(row for row in rows if row["evidence_kind"] == "FLOW")
            self.assertEqual(flow["analysis_status"], "POSSIBLE_BUT_UNRESOLVED")
            self.assertEqual(coverage["case_b"]["operation_count"], 0)

    def test_cross_case_flow_endpoint_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_mg2(Path(tmp)); path = root / "unified_flows.parquet"; table = pq.read_table(path); rows = table.to_pylist(); rows[0]["case_id"] = "case_b"
            pq.write_table(pa.Table.from_pylist(rows, schema=table.schema), path)
            manifest = json.loads((root / "integration_manifest.json").read_text()); from auditor.graph.p1_adapter import sha256_file
            manifest["output_artifacts"][path.name].update(sha256=sha256_file(path), size_bytes=path.stat().st_size); (root / "integration_manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(MG2ContractError, "cross-case"): retrieve_case_evidence(root, ["case_a", "case_b"], fixture_mode=True)

    def test_orphan_evidence_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_mg2(Path(tmp)); path = root / "unified_flow_evidence.parquet"; table = pq.read_table(path); rows = table.to_pylist(); rows[0]["flow_id"] = "missing"
            pq.write_table(pa.Table.from_pylist(rows, schema=table.schema), path)
            manifest = json.loads((root / "integration_manifest.json").read_text()); from auditor.graph.p1_adapter import sha256_file
            manifest["output_artifacts"][path.name].update(sha256=sha256_file(path), size_bytes=path.stat().st_size); (root / "integration_manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(MG2ContractError, "orphan"): retrieve_case_evidence(root, ["case_a"], fixture_mode=True)

    def test_ranking_is_stable_and_case_scoped(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence, _, _ = retrieve_case_evidence(make_mg2(Path(tmp)), ["case_a"], fixture_mode=True)
            first = link_candidates([CLAIM], evidence, top_k=5); second = link_candidates([CLAIM], list(reversed(evidence)), top_k=5)
            self.assertEqual(first, second); self.assertTrue(all(row["case_id"] == "case_a" for row in first))

    def test_no_match_is_not_safe(self):
        claim = {**CLAIM, "claim_id": "claim_none", "claim_category": "PERMISSION_SCOPE"}
        link = link_candidates([claim], [])[0]
        self.assertEqual(link["analysis_status"], "NO_RETRIEVED_EVIDENCE")
        self.assertIn("absence_is_not_safety_evidence", link["uncertainty_flags"])

    def test_top_k_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence, _, _ = retrieve_case_evidence(make_mg2(Path(tmp)), ["case_a"], fixture_mode=True)
            self.assertLessEqual(len(link_candidates([CLAIM], evidence, top_k=1)), 1)
