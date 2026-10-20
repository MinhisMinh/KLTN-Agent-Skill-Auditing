from __future__ import annotations

import ast
import csv
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from auditor.graph.mg1_ast import build_mg1_graph
from auditor.graph.mg2_builder import build_mg2a_operations
from auditor.graph.mg2_contracts import AnalysisStatus, OperationType, ResolutionStatus
from auditor.graph.mg2_operations import extract_operations_from_source
from auditor.graph.mg2_validation import validate_mg2a_directory
from tests.test_graph_mg1 import create_fixture


def extract(source: str):
    tree = ast.parse(source)
    call_ids = {}
    for index, node in enumerate(item for item in ast.walk(tree) if isinstance(item, ast.Call)):
        key = (node.lineno, node.end_lineno or node.lineno, node.col_offset, node.end_col_offset)
        call_ids[key] = f"call-{index}"
    return extract_operations_from_source(case_id="case_1", relative_path="main.py", file_sha256="a" * 64, text=source, call_ids=call_ids)


class MG2AExtractionTests(unittest.TestCase):
    def test_direct_calls_and_import_aliases(self) -> None:
        rows, _ = extract("import requests as r\nimport subprocess as sp\nfrom os import getenv as env\nr.post('https://fixture.invalid', data=payload)\nsp.run(['tool', '--flag'])\nenv('TOKEN')\neval(source)\n")
        self.assertEqual(Counter(row["operation_type"] for row in rows), Counter({"NETWORK_SEND": 1, "PROCESS_EXEC": 1, "ENV_READ": 1, "DYNAMIC_EXEC": 1}))
        network = next(row for row in rows if row["operation_type"] == "NETWORK_SEND")
        self.assertEqual(network["resolved_api_symbol"], "requests.post")
        self.assertEqual(network["analysis_status"], AnalysisStatus.APPROXIMATE_CATEGORY.value)
        self.assertNotIn("expression_type", network["argument_summary"])
        self.assertIn('"non_target_arguments_exported":false', network["argument_summary"])

    def test_path_methods_and_open_modes(self) -> None:
        rows, _ = extract("from pathlib import Path as P\nP('input.txt').read_text()\nP('output.txt').write_bytes(blob)\nopen('a.txt')\nopen('b.txt', 'wb')\nopen('c.txt', 'r+')\nopen('d.txt', mode)\n")
        counts = Counter(row["operation_type"] for row in rows)
        self.assertEqual(counts[OperationType.FILE_READ.value], 4)
        self.assertEqual(counts[OperationType.FILE_WRITE.value], 4)
        path_read = next(row for row in rows if row["resolved_api_symbol"] == "pathlib.Path.read_text")
        self.assertIn('\"value\":\"input.txt\"', path_read["argument_summary"])

    def test_shadowing_and_dynamic_rebinding_are_conservative(self) -> None:
        rows, _ = extract("import requests\nrequests = make_client()\nrequests.post('https://fixture.invalid')\ndef f(open):\n    open('not-a-file')\n")
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["operation_type"] for row in rows}, {"NETWORK_SEND", "FILE_READ"})
        self.assertTrue(all(row["resolution_status"] == ResolutionStatus.SHADOWED.value for row in rows))
        self.assertTrue(all(row["analysis_status"] == AnalysisStatus.POSSIBLE_BUT_UNRESOLVED.value for row in rows))

    def test_nested_functions_branches_and_non_code_text(self) -> None:
        rows, stats = extract("# requests.post('comment')\ntext = \"os.system('string')\"\nimport os\ndef outer():\n    def inner():\n        if condition:\n            os.system('fixture-tool')\n    return inner\n")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["operation_type"], OperationType.PROCESS_EXEC.value)
        self.assertEqual(stats["catalog_candidate_call_count"], 1)

    def test_unbound_qualified_candidate_is_explicit(self) -> None:
        rows, _ = extract("requests.get('https://fixture.invalid')\n")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["resolution_status"], ResolutionStatus.UNBOUND_NAME.value)
        self.assertEqual(rows[0]["analysis_status"], AnalysisStatus.POSSIBLE_BUT_UNRESOLVED.value)

    def test_dynamic_getattr_candidate_remains_unresolved(self) -> None:
        rows, _ = extract("import requests\ngetattr(requests, 'post')('https://user:secret@fixture.invalid/path?token=secret')\n")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["resolved_api_symbol"], "requests.post")
        self.assertEqual(rows[0]["resolution_status"], ResolutionStatus.UNRESOLVED_DYNAMIC.value)
        self.assertNotIn("secret", rows[0]["argument_summary"])

    def test_malformed_python_is_not_silently_accepted(self) -> None:
        with self.assertRaises(SyntaxError):
            extract("def broken(:\n")


class MG2ABuilderTests(unittest.TestCase):
    def test_artifacts_validation_no_ast_and_parse_error_coverage(self) -> None:
        sources = {("case_1", "main.py"): "import requests as r\nr.post('https://fixture.invalid', data=value)\n", ("case_1", "README.md"): "requests.post('text only')\n", ("case_2", "broken.py"): "def broken(:\n", ("case_3", "SKILL.md"): "No Python AST is available for this fixture.\n"}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1_dir, archive_path, mg0_dir = create_fixture(root, sources)
            mg1_dir = root / "mg1"
            build_mg1_graph(mg0_dir=mg0_dir, p1_dir=p1_dir, archive_path=archive_path, output_dir=mg1_dir, protected_dataset_root=root / "protected")
            output = root / "mg2a"
            result = build_mg2a_operations(mg1_dir=mg1_dir, p1_dir=p1_dir, archive_path=archive_path, output_dir=output, protected_dataset_root=root / "protected")
            self.assertEqual(result["validation_status"], "valid")
            self.assertEqual(result["operation_count"], 1)
            for name in ("operations.parquet", "operation_nodes.parquet", "operation_edges.parquet", "operation_coverage.csv", "operation_manifest.json", "operation_validation.json"):
                self.assertTrue((output / name).is_file(), name)
            operations = pq.read_table(output / "operations.parquet").to_pylist()
            self.assertEqual(operations[0]["resolved_api_symbol"], "requests.post")
            with (output / "operation_coverage.csv").open(encoding="utf-8", newline="") as handle:
                coverage = {row["case_id"]: row for row in csv.DictReader(handle)}
            self.assertEqual(coverage["case_1"]["ast_available_file_count"], "1")
            self.assertEqual(coverage["case_2"]["ast_parse_error_file_count"], "1")
            self.assertEqual(coverage["case_2"]["operation_count"], "0")
            self.assertEqual(coverage["case_3"]["python_file_count"], "0")
            self.assertEqual(coverage["case_3"]["operation_count"], "0")
            self.assertEqual(validate_mg2a_directory(output, mg1_dir)["cross_case_edge_count"], 0)

    def test_stable_operation_ids(self) -> None:
        first, _ = extract("import os\nos.getenv('FIXTURE')\n")
        second, _ = extract("import os\nos.getenv('FIXTURE')\n")
        self.assertEqual([row["operation_id"] for row in first], [row["operation_id"] for row in second])


if __name__ == "__main__":
    unittest.main()
