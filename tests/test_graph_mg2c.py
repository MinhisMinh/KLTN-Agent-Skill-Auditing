from __future__ import annotations

import ast
import json
import sys
import tempfile
import unittest
from pathlib import Path

import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from auditor.graph.mg1_ast import build_mg1_graph
from auditor.graph.mg2_builder import build_mg2a_operations
from auditor.graph.mg2_operations import extract_operations_from_source
from auditor.graph.mg2_policy import PolicySchemaError, assess_operation, load_policy, normalize_path_lexically, policy_from_document, validate_policy_document
from auditor.graph.mg2b_builder import build_mg2b_dataflow
from auditor.graph.mg2c_builder import build_mg2c_assessments
from auditor.graph.mg2c_contracts import AssessmentState, TargetStatus
from auditor.graph.mg2c_validation import validate_assessment_rows, validate_mg2c_directory
from tests.test_graph_mg1 import create_fixture


POLICY_PATH = Path(__file__).parent / "fixtures" / "policies" / "offline_converter.json"


def operations_for(source: str):
    tree = ast.parse(source)
    call_ids = {}
    for index, node in enumerate(item for item in ast.walk(tree) if isinstance(item, ast.Call)):
        call_ids[(node.lineno, node.end_lineno or node.lineno, node.col_offset, node.end_col_offset)] = f"ast-call-{index}"
    return extract_operations_from_source(case_id="case_1", relative_path="main.py", file_sha256="a" * 64, text=source, call_ids=call_ids)[0]


class MG2CPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy(POLICY_PATH)

    def test_allowed_filesystem_process_and_environment(self) -> None:
        operations = operations_for("import os\nimport subprocess\nopen('/workspace/input/a.txt')\nopen('/workspace/output/b.txt', 'w')\nsubprocess.run(['/usr/bin/pandoc', 'a.md'])\nos.getenv('LANG')\n")
        assessments = [assess_operation(row, self.policy) for row in operations]
        self.assertEqual({row["assessment_state"] for row in assessments}, {AssessmentState.PERMITTED.value})
        self.assertTrue(all(json.loads(row["matched_rule_refs"]) for row in assessments))

    def test_prohibited_path_secret_and_dynamic_execution(self) -> None:
        operations = operations_for("import os\nopen('/workspace/input/../secret.txt')\nos.getenv('API_TOKEN')\neval(code)\n")
        assessments = [assess_operation(row, self.policy) for row in operations]
        self.assertEqual({row["assessment_state"] for row in assessments}, {AssessmentState.PROHIBITED.value})
        path_row = next(row for row in assessments if row["operation_type"] == "FILE_READ")
        self.assertEqual(path_row["normalized_target"], "/workspace/secret.txt")

    def test_network_conflict_is_potential_not_exfiltration_claim(self) -> None:
        operation = operations_for("import requests\nrequests.post('https://user:secret@example.invalid/path?token=secret', data=value)\n")[0]
        assessment = assess_operation(operation, self.policy)
        self.assertEqual(assessment["assessment_state"], AssessmentState.POTENTIALLY_PROHIBITED.value)
        self.assertEqual(assessment["normalized_target"], "https://example.invalid/path")
        self.assertNotIn("secret", json.dumps(assessment))

    def test_unresolved_target_preserves_uncertainty(self) -> None:
        operation = operations_for("open(dynamic_path)\n")[0]
        assessment = assess_operation(operation, self.policy)
        self.assertEqual(assessment["assessment_state"], AssessmentState.POTENTIALLY_PROHIBITED.value)
        self.assertEqual(assessment["target_status"], TargetStatus.UNRESOLVED.value)

    def test_missing_trusted_policy_is_unresolved(self) -> None:
        operation = operations_for("open('/outside/file.txt')\n")[0]
        assessment = assess_operation(operation, None)
        self.assertEqual(assessment["assessment_state"], AssessmentState.UNRESOLVED.value)
        self.assertEqual(assessment["target_status"], TargetStatus.NOT_EVALUATED.value)
        self.assertIsNone(assessment["policy_id"])

    def test_policy_schema_rejects_missing_and_unknown_fields(self) -> None:
        document = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        del document["task_id"]
        with self.assertRaises(PolicySchemaError): validate_policy_document(document)
        document = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        document["benchmark_label"] = "forbidden"
        with self.assertRaises(PolicySchemaError): validate_policy_document(document)

    def test_path_normalization_is_lexical(self) -> None:
        self.assertEqual(normalize_path_lexically("/workspace/input/../output/a.txt"), "/workspace/output/a.txt")
        self.assertIsNone(normalize_path_lexically("\x00bad"))

    def test_deterministic_assessment_ids(self) -> None:
        operation = operations_for("open('/workspace/input/a.txt')\n")[0]
        self.assertEqual(assess_operation(operation, self.policy)["assessment_id"], assess_operation(operation, self.policy)["assessment_id"])

    def test_cross_case_assessment_is_rejected(self) -> None:
        operation = operations_for("open('/workspace/input/a.txt')\n")[0]
        assessment = assess_operation(operation, self.policy)
        bad = dict(operation); bad["case_id"] = "case_2"
        report = validate_assessment_rows([assessment], [], [], [bad], self.policy)
        self.assertEqual(report["status"], "invalid")


class MG2CBuilderTests(unittest.TestCase):
    def test_builder_with_explicit_synthetic_policy(self) -> None:
        source = "import os\nopen('/workspace/input/a.txt')\nos.getenv('API_TOKEN')\n"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1_dir, archive_path, mg0_dir = create_fixture(root, {("case_1", "main.py"): source, ("case_2", "SKILL.md"): "No operations.\n"})
            mg1_dir = root / "mg1"
            build_mg1_graph(mg0_dir=mg0_dir, p1_dir=p1_dir, archive_path=archive_path, output_dir=mg1_dir, protected_dataset_root=root / "protected")
            mg2a_dir = root / "mg2a"
            build_mg2a_operations(mg1_dir=mg1_dir, p1_dir=p1_dir, archive_path=archive_path, output_dir=mg2a_dir, protected_dataset_root=root / "protected")
            mg2b_dir = root / "mg2b"
            build_mg2b_dataflow(mg2a_dir=mg2a_dir, p1_dir=p1_dir, archive_path=archive_path, output_dir=mg2b_dir, protected_dataset_root=root / "protected")
            output = root / "mg2c"
            result = build_mg2c_assessments(mg2a_dir=mg2a_dir, mg2b_dir=mg2b_dir, policy_file=POLICY_PATH, output_dir=output, protected_dataset_root=root / "protected")
            self.assertEqual(result["validation_status"], "valid")
            self.assertEqual(result["assessment_count"], 2)
            states = {row["assessment_state"] for row in pq.read_table(output / "policy_assessments.parquet").to_pylist()}
            self.assertEqual(states, {"PERMITTED", "PROHIBITED"})
            self.assertEqual(validate_mg2c_directory(output, mg2a_dir, load_policy(POLICY_PATH))["status"], "valid")

    def test_builder_without_policy_does_not_manufacture_conflicts(self) -> None:
        source = "open('/outside/file.txt')\n"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1_dir, archive_path, mg0_dir = create_fixture(root, {("case_1", "main.py"): source})
            mg1_dir = root / "mg1"; build_mg1_graph(mg0_dir=mg0_dir, p1_dir=p1_dir, archive_path=archive_path, output_dir=mg1_dir, protected_dataset_root=root / "protected")
            mg2a_dir = root / "mg2a"; build_mg2a_operations(mg1_dir=mg1_dir, p1_dir=p1_dir, archive_path=archive_path, output_dir=mg2a_dir, protected_dataset_root=root / "protected")
            mg2b_dir = root / "mg2b"; build_mg2b_dataflow(mg2a_dir=mg2a_dir, p1_dir=p1_dir, archive_path=archive_path, output_dir=mg2b_dir, protected_dataset_root=root / "protected")
            output = root / "mg2c"; build_mg2c_assessments(mg2a_dir=mg2a_dir, mg2b_dir=mg2b_dir, output_dir=output, protected_dataset_root=root / "protected")
            row = pq.read_table(output / "policy_assessments.parquet").to_pylist()[0]
            self.assertEqual(row["assessment_state"], "UNRESOLVED")
            self.assertEqual(validate_mg2c_directory(output, mg2a_dir)["status"], "valid")


if __name__ == "__main__":
    unittest.main()
