from __future__ import annotations

import csv
import ast
import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from collections import Counter
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from auditor.graph.builder import build_graph
from auditor.graph.contracts import EdgeType, NodeType
from auditor.graph.mg1_ast import build_mg1_graph
from auditor.graph.validation import validate_graph_directory


EMPTY_FINDING_SCHEMA = pa.schema(
    [
        ("finding_id", pa.string()),
        ("case_id", pa.string()),
        ("relative_path", pa.string()),
        ("line_start", pa.int64()),
        ("line_end", pa.int64()),
        ("column_start", pa.int64()),
        ("column_end", pa.int64()),
        ("rule_id", pa.string()),
        ("category", pa.string()),
        ("matcher", pa.string()),
        ("symbol", pa.string()),
        ("metric_value", pa.float64()),
        ("ruleset_version", pa.string()),
    ]
)


def create_fixture(
    root: Path,
    sources: dict[tuple[str, str], str],
    *,
    sha_overrides: dict[tuple[str, str], str] | None = None,
) -> tuple[Path, Path, Path]:
    p1_dir = root / "p1"
    p1_dir.mkdir()
    archive_path = root / "benchmark.zip"
    case_ids = sorted({case_id for case_id, _ in sources})
    file_rows: list[dict[str, object]] = []
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for (case_id, relative_path), text in sorted(sources.items()):
            data = text.encode("utf-8")
            archive_name = f"benchmark/{case_id}/{relative_path}"
            archive.writestr(archive_name, data)
            extension = Path(relative_path).suffix.lower()
            if extension == ".py":
                try:
                    ast.parse(text, filename=relative_path, type_comments=True)
                except SyntaxError:
                    static_status = "python_ast_parse_error"
                else:
                    static_status = "python_ast_parsed"
            else:
                static_status = "encoding_scan_only"
            key = (case_id, relative_path)
            digest = hashlib.sha256(data).hexdigest()
            file_rows.append(
                {
                    "case_id": case_id,
                    "archive_path": archive_name,
                    "relative_path": relative_path,
                    "role": "script" if extension == ".py" else "case_root_skill",
                    "extension": extension,
                    "size_bytes": len(data),
                    "sha256": (sha_overrides or {}).get(key, digest),
                    "decode_status": "decoded",
                    "static_analysis_status": static_status,
                }
            )
    case_rows = [
        {
            "case_id": case_id,
            "judgment": "FORBIDDEN_JUDGMENT_VALUE",
            "source": "FORBIDDEN_SOURCE_VALUE",
            "risk_labels": "FORBIDDEN_RISK_VALUE",
            "family_id": "FORBIDDEN_FAMILY_VALUE",
        }
        for case_id in case_ids
    ]
    pq.write_table(pa.Table.from_pylist(case_rows), p1_dir / "case_features.parquet")
    pq.write_table(pa.Table.from_pylist(file_rows), p1_dir / "file_features.parquet")
    pq.write_table(
        pa.Table.from_pylist([], schema=EMPTY_FINDING_SCHEMA),
        p1_dir / "security_features.parquet",
    )
    archive_hash = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    (p1_dir / "dataset_manifest.json").write_text(
        json.dumps({"inputs": {"archive_sha256": archive_hash}}),
        encoding="utf-8",
    )
    mg0_dir = root / "mg0"
    build_graph(
        p1_dir,
        mg0_dir,
        protected_dataset_root=root / "protected",
    )
    return p1_dir, archive_path, mg0_dir


def build_fixture_mg1(
    root: Path,
    sources: dict[tuple[str, str], str],
    output_name: str = "mg1",
) -> Path:
    p1_dir, archive_path, mg0_dir = create_fixture(root, sources)
    output = root / output_name
    build_mg1_graph(
        mg0_dir=mg0_dir,
        p1_dir=p1_dir,
        archive_path=archive_path,
        output_dir=output,
        protected_dataset_root=root / "protected",
    )
    return output


def read_graph(path: Path) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    return (
        pq.read_table(path / "graph_nodes.parquet").to_pylist(),
        pq.read_table(path / "graph_edges.parquet").to_pylist(),
    )


class GraphMG1Tests(unittest.TestCase):
    def test_structural_entities_spans_and_edge_types(self) -> None:
        source = """import os
from package import helper

class Worker:
    def run(self):
        if helper():
            return os.getenv("FIXTURE")

async def main():
    await client.send()
"""
        with tempfile.TemporaryDirectory() as temporary:
            output = build_fixture_mg1(
                Path(temporary), {("case_1", "scripts/main.py"): source}
            )
            nodes, edges = read_graph(output)
            ast_nodes = [row for row in nodes if row["node_type"] == NodeType.AST_ENTITY.value]
            kinds = Counter(json.loads(row["attributes_json"])["ast_kind"] for row in ast_nodes)
            self.assertEqual(kinds["Module"], 1)
            self.assertEqual(kinds["Import"], 1)
            self.assertEqual(kinds["ImportFrom"], 1)
            self.assertEqual(kinds["ClassDef"], 1)
            self.assertEqual(kinds["FunctionDef"], 1)
            self.assertEqual(kinds["AsyncFunctionDef"], 1)
            self.assertEqual(kinds["If"], 1)
            self.assertEqual(kinds["Call"], 3)
            call = next(
                json.loads(row["attributes_json"])
                for row in ast_nodes
                if json.loads(row["attributes_json"]).get("callee_symbol") == "os.getenv"
            )
            self.assertEqual(call["line_start"], 7)
            edge_counts = Counter(row["edge_type"] for row in edges)
            self.assertEqual(edge_counts[EdgeType.FILE_HAS_AST_ROOT.value], 1)
            self.assertEqual(
                edge_counts[EdgeType.AST_CONTAINS_ENTITY.value], len(ast_nodes) - 1
            )

    def test_nested_function_has_nearest_retained_parent(self) -> None:
        source = """def outer():
    def inner():
        return service.run()
    return inner()
"""
        with tempfile.TemporaryDirectory() as temporary:
            output = build_fixture_mg1(
                Path(temporary), {("case_1", "nested.py"): source}
            )
            nodes, edges = read_graph(output)
            ast_nodes = {
                row["node_id"]: row
                for row in nodes
                if row["node_type"] == NodeType.AST_ENTITY.value
            }
            by_name = {
                json.loads(row["attributes_json"]).get("declared_name"): node_id
                for node_id, row in ast_nodes.items()
                if json.loads(row["attributes_json"]).get("declared_name")
            }
            self.assertIn(
                (by_name["outer"], by_name["inner"]),
                {
                    (row["source_node_id"], row["target_node_id"])
                    for row in edges
                    if row["edge_type"] == EdgeType.AST_CONTAINS_ENTITY.value
                },
            )

    def test_identical_ast_in_two_cases_remains_case_scoped(self) -> None:
        source = "def same():\n    return api.call()\n"
        with tempfile.TemporaryDirectory() as temporary:
            output = build_fixture_mg1(
                Path(temporary),
                {
                    ("case_1", "main.py"): source,
                    ("case_2", "main.py"): source,
                },
            )
            nodes, _ = read_graph(output)
            functions = [
                row
                for row in nodes
                if row["node_type"] == NodeType.AST_ENTITY.value
                and json.loads(row["attributes_json"]).get("declared_name") == "same"
            ]
            self.assertEqual(len(functions), 2)
            self.assertNotEqual(functions[0]["node_id"], functions[1]["node_id"])
            self.assertEqual(validate_graph_directory(output)["cross_case_edge_count"], 0)

    def test_syntax_error_is_explicit_and_not_safe(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = build_fixture_mg1(
                Path(temporary), {("case_1", "broken.py"): "def broken(:\n    pass\n"}
            )
            nodes, _ = read_graph(output)
            self.assertFalse(any(row["node_type"] == NodeType.AST_ENTITY.value for row in nodes))
            with (output / "graph_coverage.csv").open(encoding="utf-8", newline="") as handle:
                coverage = next(csv.DictReader(handle))
            self.assertEqual(coverage["python_file_count"], "1")
            self.assertEqual(coverage["ast_parse_error_file_count"], "1")
            self.assertNotIn("safe", json.dumps(nodes).lower())

    def test_file_hash_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1_dir, archive_path, mg0_dir = create_fixture(
                root,
                {("case_1", "main.py"): "value = 1\n"},
                sha_overrides={("case_1", "main.py"): "0" * 64},
            )
            with self.assertRaisesRegex(ValueError, "do not match P1 SHA-256"):
                build_mg1_graph(
                    mg0_dir=mg0_dir,
                    p1_dir=p1_dir,
                    archive_path=archive_path,
                    output_dir=root / "mg1",
                    protected_dataset_root=root / "protected",
                )

    def test_deterministic_ast_ids_and_order(self) -> None:
        source = "import os\n\ndef f():\n    return os.getenv('X')\n"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1_dir, archive_path, mg0_dir = create_fixture(
                root, {("case_1", "main.py"): source}
            )
            outputs = [root / "first", root / "second"]
            for output in outputs:
                build_mg1_graph(
                    mg0_dir=mg0_dir,
                    p1_dir=p1_dir,
                    archive_path=archive_path,
                    output_dir=output,
                    protected_dataset_root=root / "protected",
                )
            self.assertEqual(read_graph(outputs[0]), read_graph(outputs[1]))
            base_nodes, base_edges = read_graph(mg0_dir)
            mg1_nodes, mg1_edges = read_graph(outputs[0])
            self.assertTrue(
                {row["node_id"] for row in base_nodes}
                <= {row["node_id"] for row in mg1_nodes}
            )
            self.assertTrue(
                {row["edge_id"] for row in base_edges}
                <= {row["edge_id"] for row in mg1_edges}
            )

    def test_archive_hash_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1_dir, archive_path, mg0_dir = create_fixture(
                root, {("case_1", "main.py"): "value = 1\n"}
            )
            (p1_dir / "dataset_manifest.json").write_text(
                json.dumps({"inputs": {"archive_sha256": "0" * 64}}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "archive SHA-256"):
                build_mg1_graph(
                    mg0_dir=mg0_dir,
                    p1_dir=p1_dir,
                    archive_path=archive_path,
                    output_dir=root / "mg1",
                    protected_dataset_root=root / "protected",
                )

    def test_no_behavioral_or_risk_edges_and_no_forbidden_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = build_fixture_mg1(
                Path(temporary),
                {("case_1", "main.py"): "def f():\n    return requests.get('fixture')\n"},
            )
            nodes, edges = read_graph(output)
            allowed = {item.value for item in EdgeType}
            self.assertTrue({row["edge_type"] for row in edges} <= allowed)
            payload = json.dumps(
                {
                    "nodes": nodes,
                    "edges": edges,
                    "manifest": json.loads(
                        (output / "graph_manifest.json").read_text(encoding="utf-8")
                    ),
                }
            )
            for value in (
                "FORBIDDEN_JUDGMENT_VALUE",
                "FORBIDDEN_SOURCE_VALUE",
                "FORBIDDEN_RISK_VALUE",
                "FORBIDDEN_FAMILY_VALUE",
            ):
                self.assertNotIn(value, payload)
            manifest = json.loads(
                (output / "graph_manifest.json").read_text(encoding="utf-8")
            )
            self.assertFalse(manifest["contains_predicted_risk_edges"])
            self.assertFalse(manifest["contains_behavioral_edges"])


if __name__ == "__main__":
    unittest.main()
