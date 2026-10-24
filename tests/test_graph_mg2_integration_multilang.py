from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from auditor.graph.mg1_ast import build_mg1_graph
from auditor.graph.mg1_multilang import build_mg1_multilang_graph
from auditor.graph.mg2_builder import build_mg2a_operations
from auditor.graph.mg2_integration import build_mg2_integration, validate_mg2_integration
from auditor.graph.mg2_integration_multilang_builder import (
    _canonical_operations,
    _policy_rows,
    build_mg2_integration_multilang,
)
from auditor.graph.mg2_integration_multilang_contracts import (
    MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION,
    MG3_MULTILANG_INPUT_INTERFACE_VERSION,
    ORIGIN_MULTILANG_V2,
    ORIGIN_PYTHON_V1,
)
from auditor.graph.mg2_integration_multilang_validation import validate_mg2_integration_multilang
from auditor.graph.mg2a_multilang_builder import build_mg2a_multilang
from auditor.graph.mg2b_builder import build_mg2b_dataflow
from auditor.graph.mg2b_multilang_builder import build_mg2b_multilang
from auditor.graph.mg2c_builder import build_mg2c_assessments
from tests.test_graph_mg1 import create_fixture
from tests.test_graph_mg2b_multilang import SOURCES


class MG2IntegrationMultilangTests(unittest.TestCase):
    """One shared harmless fixture supports focused integration-v2 semantic checks."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        cls.protected = cls.root / "protected"
        cls.p1, cls.archive, cls.mg0 = create_fixture(cls.root, SOURCES)
        cls.mg1_v1 = cls.root / "mg1_v1"
        build_mg1_graph(mg0_dir=cls.mg0, p1_dir=cls.p1, archive_path=cls.archive, output_dir=cls.mg1_v1, protected_dataset_root=cls.protected)
        cls.mg1_v2 = cls.root / "mg1_v2"
        build_mg1_multilang_graph(mg0_dir=cls.mg0, p1_dir=cls.p1, archive_path=cls.archive, output_dir=cls.mg1_v2, mg1_v1_dir=cls.mg1_v1, protected_dataset_root=cls.protected)
        cls.mg2a_v1 = cls.root / "mg2a_v1"
        build_mg2a_operations(mg1_dir=cls.mg1_v1, p1_dir=cls.p1, archive_path=cls.archive, output_dir=cls.mg2a_v1, protected_dataset_root=cls.protected)
        cls.mg2a_v2 = cls.root / "mg2a_v2"
        build_mg2a_multilang(mg1_multilang_dir=cls.mg1_v2, mg2a_v1_dir=cls.mg2a_v1, output_dir=cls.mg2a_v2, protected_dataset_root=cls.protected, review_per_stratum=2)
        cls.mg2b_v1 = cls.root / "mg2b_v1"
        build_mg2b_dataflow(mg2a_dir=cls.mg2a_v1, p1_dir=cls.p1, archive_path=cls.archive, output_dir=cls.mg2b_v1, protected_dataset_root=cls.protected)
        cls.mg2b_v2 = cls.root / "mg2b_v2"
        build_mg2b_multilang(mg1_multilang_dir=cls.mg1_v2, mg2a_multilang_dir=cls.mg2a_v2, mg2b_v1_dir=cls.mg2b_v1, output_dir=cls.mg2b_v2, protected_dataset_root=cls.protected, review_per_stratum=2)
        cls.mg2c = cls.root / "mg2c"
        build_mg2c_assessments(mg2a_dir=cls.mg2a_v1, mg2b_dir=cls.mg2b_v1, output_dir=cls.mg2c, protected_dataset_root=cls.protected)
        cls.integration = cls.root / "integration_v2"
        build_mg2_integration_multilang(
            mg1_multilang_dir=cls.mg1_v2, mg2a_multilang_dir=cls.mg2a_v2,
            mg2b_multilang_dir=cls.mg2b_v2, mg2a_v1_dir=cls.mg2a_v1,
            mg2b_v1_dir=cls.mg2b_v1, mg2c_v1_dir=cls.mg2c,
            output_dir=cls.integration, protected_dataset_root=cls.protected,
        )
        cls.operations = pq.read_table(cls.integration / "unified_operations.parquet").to_pylist()
        cls.flows = pq.read_table(cls.integration / "unified_flows.parquet").to_pylist()
        cls.evidence = pq.read_table(cls.integration / "unified_flow_evidence.parquet").to_pylist()
        cls.policies = pq.read_table(cls.integration / "unified_policy_annotations.parquet").to_pylist()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def _tampered(self, name: str) -> Path:
        target = self.root / name
        shutil.copytree(self.integration, target)
        return target

    def test_01_valid_synthetic_multilingual_merge(self) -> None:
        self.assertEqual(validate_mg2_integration_multilang(self.integration)["status"], "valid")

    def test_02_python_v1_preserved(self) -> None:
        expected = set(pq.read_table(self.mg2a_v1 / "operations.parquet", columns=["operation_id"]).column(0).to_pylist())
        observed = {row["operation_id"] for row in self.operations if row["origin_artifact"] == ORIGIN_PYTHON_V1}
        self.assertEqual(expected, observed)

    def test_03_shell_operations_integrated(self) -> None:
        self.assertTrue(any(row["language_id"] == "shell" for row in self.operations))

    def test_04_javascript_operations_integrated(self) -> None:
        self.assertTrue(any(row["language_id"] == "javascript" for row in self.operations))

    def test_05_typescript_operations_without_required_flow(self) -> None:
        source = next(row for row in pq.read_table(self.mg2a_v2 / "operations.parquet").to_pylist() if row["language_id"] == "typescript")
        merged, _, _ = _canonical_operations([], [source], {}, None)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["language_id"], "typescript")

    def test_06_python_non_python_partition_is_disjoint(self) -> None:
        python_ids = {row["operation_id"] for row in self.operations if row["language_id"] == "python"}
        other_ids = {row["operation_id"] for row in self.operations if row["language_id"] != "python"}
        self.assertFalse(python_ids & other_ids)

    def test_07_conflicting_duplicate_id_rejected(self) -> None:
        py = pq.read_table(self.mg2a_v1 / "operations.parquet").slice(0, 1).to_pylist()[0]
        nonpy = pq.read_table(self.mg2a_v2 / "operations.parquet").slice(0, 1).to_pylist()[0]
        nonpy["operation_id"] = py["operation_id"]
        mapping = {py["operation_id"]: {"mapped_ast_entity_id": "mapped", "callsite_id": "call"}}
        with self.assertRaisesRegex(ValueError, "conflicting operation IDs"):
            _canonical_operations([py], [nonpy], mapping, None)

    def test_08_missing_operation_endpoint_rejected(self) -> None:
        target = self._tampered("missing_operation_endpoint")
        table = pq.read_table(target / "unified_flows.parquet")
        rows = table.to_pylist(); rows[0]["source_operation_id"] = "missing"
        pq.write_table(pa.Table.from_pylist(rows, schema=table.schema), target / "unified_flows.parquet")
        with self.assertRaisesRegex(ValueError, "validation failed"):
            validate_mg2_integration_multilang(target, revalidate_sources=False)

    def test_09_missing_ast_endpoint_rejected(self) -> None:
        target = self._tampered("missing_ast_endpoint")
        table = pq.read_table(target / "unified_operations.parquet")
        rows = table.to_pylist(); rows[0]["ast_entity_id"] = "missing"
        pq.write_table(pa.Table.from_pylist(rows, schema=table.schema), target / "unified_operations.parquet")
        with self.assertRaisesRegex(ValueError, "validation failed"):
            validate_mg2_integration_multilang(target, revalidate_sources=False)

    def test_10_cross_case_flow_rejected(self) -> None:
        target = self._tampered("cross_case_flow")
        table = pq.read_table(target / "unified_flows.parquet")
        rows = table.to_pylist(); rows[0]["case_id"] = "other_case"
        pq.write_table(pa.Table.from_pylist(rows, schema=table.schema), target / "unified_flows.parquet")
        with self.assertRaisesRegex(ValueError, "validation failed"):
            validate_mg2_integration_multilang(target, revalidate_sources=False)

    def test_11_evidence_reference_integrity(self) -> None:
        grouped = {}
        for row in self.evidence: grouped.setdefault(row["flow_id"], []).append(row)
        for flow in self.flows:
            expected = json.loads(flow["ordered_evidence_ids"])
            actual = [row["evidence_id"] for row in sorted(grouped[flow["flow_id"]], key=lambda row: row["step_index"])]
            self.assertEqual(expected, actual)

    def test_12_unresolved_status_preserved(self) -> None:
        expected = sum(row["flow_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in pq.read_table(self.mg2b_v2 / "flow_candidates.parquet").to_pylist())
        observed = sum(row["origin_artifact"] == ORIGIN_MULTILANG_V2 and row["flow_analysis_status"] == "POSSIBLE_BUT_UNRESOLVED" for row in self.flows)
        self.assertEqual(expected, observed)

    def test_13_supported_status_preserved(self) -> None:
        expected = sum(row["flow_status"] == "STATICALLY_SUPPORTED" for row in pq.read_table(self.mg2b_v2 / "flow_candidates.parquet").to_pylist())
        observed = sum(row["origin_artifact"] == ORIGIN_MULTILANG_V2 and row["flow_analysis_status"] == "STATICALLY_SUPPORTED" for row in self.flows)
        self.assertEqual(expected, observed)

    def test_14_mg2c_annotations_attach_only_to_python_operations(self) -> None:
        self.assertTrue(self.policies)
        self.assertTrue(all(row["language_id"] == "python" for row in self.policies))

    def test_15_missing_mg2c_is_explicitly_unavailable(self) -> None:
        rows, summary = _policy_rows(None, {row["operation_id"]: row for row in self.operations}, None)
        self.assertEqual(rows, [])
        self.assertEqual(summary["mode"], "unavailable_no_input")

    def test_16_invalid_mg2c_reference_rejected(self) -> None:
        operations = {row["operation_id"]: row for row in self.operations}
        referenced = pq.read_table(self.mg2c / "policy_assessments.parquet").slice(0, 1).to_pylist()[0]["operation_id"]
        operations.pop(referenced)
        with self.assertRaisesRegex(ValueError, "unmatched operation"):
            _policy_rows(self.mg2c, operations, None)

    def test_17_input_manifest_hash_mismatch_rejected(self) -> None:
        target = self._tampered("manifest_hash_mismatch")
        manifest_path = target / "integration_manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["input_manifests"]["mg1_multilang"]["sha256"] = "0" * 64
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "validation failed"):
            validate_mg2_integration_multilang(target, revalidate_sources=False)

    def test_18_input_artifact_path_mismatch_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "override path differs"):
            validate_mg2_integration_multilang(self.integration, mg1_multilang_dir=self.root / "wrong", revalidate_sources=False)

    def test_19_deterministic_ids_and_output_order(self) -> None:
        self.assertEqual(self.operations, sorted(self.operations, key=lambda row: (0 if row["origin_artifact"] == ORIGIN_PYTHON_V1 else 1, row["operation_id"])))
        self.assertEqual(len({row["operation_id"] for row in self.operations}), len(self.operations))

    def test_20_non_empty_output_directory_protected(self) -> None:
        with self.assertRaises(FileExistsError):
            build_mg2_integration_multilang(
                mg1_multilang_dir=self.mg1_v2, mg2a_multilang_dir=self.mg2a_v2,
                mg2b_multilang_dir=self.mg2b_v2, mg2a_v1_dir=self.mg2a_v1,
                mg2b_v1_dir=self.mg2b_v1, mg2c_v1_dir=self.mg2c,
                output_dir=self.integration, protected_dataset_root=self.protected,
            )

    def test_21_batch_scanning_and_zero_copy_contract(self) -> None:
        contract = json.loads((self.integration / "mg3_multilang_input_contract.json").read_text(encoding="utf-8"))
        self.assertTrue(contract["base_graph"]["referenced_not_copied"])
        self.assertEqual(contract["interface_version"], MG3_MULTILANG_INPUT_INTERFACE_VERSION)

    def test_22_benchmark_code_was_not_executed(self) -> None:
        self.assertFalse((self.root / "SHOULD_NOT_EXIST").exists())
        self.assertFalse((Path.cwd() / "SHOULD_NOT_EXIST").exists())

    def test_23_no_predicted_risk_or_human_labels(self) -> None:
        manifest = json.loads((self.integration / "integration_manifest.json").read_text(encoding="utf-8"))
        self.assertFalse(manifest["contains_predicted_risk_edges"])
        self.assertNotIn("risk_candidate_status", pq.ParquetFile(self.integration / "unified_flows.parquet").schema_arrow.names)

    def test_24_existing_mg2_v1_backward_compatibility(self) -> None:
        output = self.root / "integration_v1"
        if not output.exists():
            build_mg2_integration(mg1_dir=self.mg1_v1, mg2a_dir=self.mg2a_v1, mg2b_dir=self.mg2b_v1, mg2c_dir=self.mg2c, output_dir=output, protected_dataset_root=self.protected)
        self.assertEqual(validate_mg2_integration(output)["status"], "valid")

    def test_25_schema_version_is_explicit(self) -> None:
        manifest = json.loads((self.integration / "integration_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], MG2_INTEGRATION_MULTILANG_SCHEMA_VERSION)


if __name__ == "__main__":
    unittest.main()
