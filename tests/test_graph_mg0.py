from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from auditor.graph.builder import build_graph
from auditor.graph.contracts import EdgeType, NodeType
from auditor.graph.p1_adapter import P1SchemaError
from auditor.graph.validation import validate_graph_directory


FINDING_SCHEMA = pa.schema(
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
        ("judgment", pa.string()),
        ("source", pa.string()),
        ("risk_labels", pa.string()),
        ("family_id", pa.string()),
    ]
)


def case(case_id: str, **extra: object) -> dict[str, object]:
    return {"case_id": case_id, **extra}


def file(case_id: str, path: str, **extra: object) -> dict[str, object]:
    return {
        "case_id": case_id,
        "relative_path": path,
        "role": "code" if path.endswith(".py") else "case_root_skill",
        "extension": Path(path).suffix.lower(),
        "size_bytes": 12,
        "decode_status": "decoded",
        "static_analysis_status": "python_ast_parsed" if path.endswith(".py") else "encoding_scan_only",
        **extra,
    }


def finding(
    finding_id: str,
    case_id: str,
    path: str,
    *,
    category: str = "network_access",
    rule_id: str = "API_NETWORK",
    symbol: str = "requests.post",
    line_start: int = 2,
    line_end: int | None = None,
    **extra: object,
) -> dict[str, object]:
    return {
        "finding_id": finding_id,
        "case_id": case_id,
        "relative_path": path,
        "line_start": line_start,
        "line_end": line_start if line_end is None else line_end,
        "column_start": 1,
        "column_end": 8,
        "rule_id": rule_id,
        "category": category,
        "matcher": "python_ast_call" if category != "encoding_indicator" else "lexical_encoding_v1",
        "symbol": symbol,
        "metric_value": None,
        "ruleset_version": "fixture_v1",
        "judgment": "FORBIDDEN_JUDGMENT_VALUE",
        "source": "FORBIDDEN_SOURCE_VALUE",
        "risk_labels": "FORBIDDEN_RISK_VALUE",
        "family_id": "FORBIDDEN_FAMILY_VALUE",
        **extra,
    }


def write_inputs(
    root: Path,
    cases: list[dict[str, object]],
    files: list[dict[str, object]],
    findings: list[dict[str, object]],
) -> Path:
    p1 = root / "p1"
    p1.mkdir()
    pq.write_table(pa.Table.from_pylist(cases), p1 / "case_features.parquet")
    pq.write_table(pa.Table.from_pylist(files), p1 / "file_features.parquet")
    pq.write_table(
        pa.Table.from_pylist(findings, schema=FINDING_SCHEMA),
        p1 / "security_features.parquet",
    )
    return p1


def read_graph(output: Path) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    return (
        pq.read_table(output / "graph_nodes.parquet").to_pylist(),
        pq.read_table(output / "graph_edges.parquet").to_pylist(),
    )


class GraphMG0Tests(unittest.TestCase):
    def test_multiline_finding_allows_end_column_before_start_column(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(
                root,
                [case("c1")],
                [file("c1", "main.py")],
                [
                    finding(
                        "f1",
                        "c1",
                        "main.py",
                        line_start=38,
                        line_end=41,
                        column_start=10,
                        column_end=5,
                    )
                ],
            )
            output = root / "graph"
            build_graph(p1, output, protected_dataset_root=root / "protected")
            nodes, _ = read_graph(output)
            finding_node = next(
                row for row in nodes if row["node_type"] == NodeType.STATIC_FINDING.value
            )
            attrs = json.loads(finding_node["attributes_json"])
            self.assertEqual(
                (
                    attrs["line_start"],
                    attrs["line_end"],
                    attrs["column_start"],
                    attrs["column_end"],
                ),
                (38, 41, 10, 5),
            )

    def test_same_line_finding_rejects_end_column_before_start_column(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(
                root,
                [case("c1")],
                [file("c1", "main.py")],
                [
                    finding(
                        "f1",
                        "c1",
                        "main.py",
                        line_start=38,
                        column_start=10,
                        column_end=5,
                    )
                ],
            )
            with self.assertRaisesRegex(P1SchemaError, "invalid column span"):
                build_graph(p1, root / "graph", protected_dataset_root=root / "protected")

    def test_exact_topology_endpoints_and_line_spans(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(
                root,
                [case("c1")],
                [file("c1", "SKILL.md"), file("c1", "main.py")],
                [
                    finding("f1", "c1", "main.py", line_start=3, line_end=4),
                    finding("f2", "c1", "main.py", category="filesystem_write", rule_id="API_FILE_WRITE", symbol="open(write_mode)", line_start=8),
                ],
            )
            output = root / "graph"
            build_graph(p1, output, protected_dataset_root=root / "protected")
            report = validate_graph_directory(output)
            self.assertEqual(
                report["node_counts_by_type"],
                {"APICapability": 2, "File": 2, "Skill": 1, "StaticFinding": 2},
            )
            self.assertEqual(
                report["edge_counts_by_type"],
                {"FILE_HAS_FINDING": 2, "FINDING_MATCHES_CAPABILITY": 2, "SKILL_CONTAINS_FILE": 2},
            )
            nodes, edges = read_graph(output)
            ids = {row["node_id"] for row in nodes}
            self.assertTrue(all(edge["source_node_id"] in ids and edge["target_node_id"] in ids for edge in edges))
            finding_node = next(row for row in nodes if row["node_type"] == NodeType.STATIC_FINDING.value and json.loads(row["attributes_json"])["finding_id"] == "f1")
            attrs = json.loads(finding_node["attributes_json"])
            self.assertEqual((attrs["line_start"], attrs["line_end"]), (3, 4))

    def test_capabilities_are_scoped_per_case(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(
                root,
                [case("c1"), case("c2")],
                [file("c1", "main.py"), file("c2", "main.py")],
                [finding("f1", "c1", "main.py"), finding("f2", "c2", "main.py")],
            )
            output = root / "graph"
            build_graph(p1, output, protected_dataset_root=root / "protected")
            nodes, _ = read_graph(output)
            capabilities = [row for row in nodes if row["node_type"] == NodeType.API_CAPABILITY.value]
            self.assertEqual(len(capabilities), 2)
            self.assertEqual({row["case_id"] for row in capabilities}, {"c1", "c2"})
            self.assertNotEqual(capabilities[0]["node_id"], capabilities[1]["node_id"])
            self.assertEqual(validate_graph_directory(output)["cross_case_edge_count"], 0)

    def test_orphan_finding_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(root, [case("c1")], [file("c1", "main.py")], [finding("f1", "c1", "missing.py")])
            with self.assertRaisesRegex(P1SchemaError, "orphan file key"):
                build_graph(p1, root / "graph", protected_dataset_root=root / "protected")

    def test_duplicate_file_keys_and_finding_ids_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(root, [case("c1")], [file("c1", "main.py"), file("c1", "main.py")], [])
            with self.assertRaisesRegex(P1SchemaError, "duplicate .*relative_path"):
                build_graph(p1, root / "graph1", protected_dataset_root=root / "protected")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(root, [case("c1")], [file("c1", "main.py")], [finding("f1", "c1", "main.py"), finding("f1", "c1", "main.py")])
            with self.assertRaisesRegex(P1SchemaError, "duplicate finding_id"):
                build_graph(p1, root / "graph2", protected_dataset_root=root / "protected")

    def test_encoding_indicator_has_no_capability_edge(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(root, [case("c1")], [file("c1", "SKILL.md")], [finding("f1", "c1", "SKILL.md", category="encoding_indicator", rule_id="ENC_BASE64_LONG", symbol="base64_like_run")])
            output = root / "graph"
            build_graph(p1, output, protected_dataset_root=root / "protected")
            nodes, edges = read_graph(output)
            self.assertFalse(any(row["node_type"] == NodeType.API_CAPABILITY.value for row in nodes))
            self.assertFalse(any(row["edge_type"] == EdgeType.FINDING_MATCHES_CAPABILITY.value for row in edges))

    def test_forbidden_metadata_is_not_exported_or_encoded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(
                root,
                [case("c1", judgment="FORBIDDEN_JUDGMENT_VALUE", source="FORBIDDEN_SOURCE_VALUE", risk_labels="FORBIDDEN_RISK_VALUE", family_id="FORBIDDEN_FAMILY_VALUE")],
                [file("c1", "main.py")],
                [finding("f1", "c1", "main.py")],
            )
            output = root / "graph"
            build_graph(p1, output, protected_dataset_root=root / "protected")
            nodes, edges = read_graph(output)
            payload = json.dumps({"nodes": nodes, "edges": edges, "manifest": json.loads((output / "graph_manifest.json").read_text(encoding="utf-8"))})
            for value in ("FORBIDDEN_JUDGMENT_VALUE", "FORBIDDEN_SOURCE_VALUE", "FORBIDDEN_RISK_VALUE", "FORBIDDEN_FAMILY_VALUE"):
                self.assertNotIn(value, payload)
            self.assertEqual(validate_graph_directory(output)["forbidden_field_occurrence_count"], 0)

    def test_deterministic_ids_and_order(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(root, [case("c2"), case("c1")], [file("c2", "b.py"), file("c1", "a.py")], [finding("f2", "c2", "b.py"), finding("f1", "c1", "a.py")])
            first, second = root / "first", root / "second"
            build_graph(p1, first, protected_dataset_root=root / "protected")
            build_graph(p1, second, protected_dataset_root=root / "protected")
            self.assertEqual(read_graph(first), read_graph(second))

    def test_empty_findings_does_not_imply_safe(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(root, [case("c1")], [file("c1", "SKILL.md")], [])
            output = root / "graph"
            build_graph(p1, output, protected_dataset_root=root / "protected")
            nodes, edges = read_graph(output)
            self.assertEqual([row["node_type"] for row in nodes].count(NodeType.SKILL.value), 1)
            self.assertEqual([row["node_type"] for row in nodes].count(NodeType.FILE.value), 1)
            self.assertEqual(len(edges), 1)
            self.assertNotIn("safe", json.dumps(nodes).lower())

    def test_missing_required_column_is_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = root / "p1"
            p1.mkdir()
            pq.write_table(pa.Table.from_pylist([{"wrong_id": "c1"}]), p1 / "case_features.parquet")
            pq.write_table(pa.Table.from_pylist([file("c1", "main.py")]), p1 / "file_features.parquet")
            pq.write_table(pa.Table.from_pylist([], schema=FINDING_SCHEMA), p1 / "security_features.parquet")
            with self.assertRaisesRegex(P1SchemaError, "missing required columns: case_id"):
                build_graph(p1, root / "graph", protected_dataset_root=root / "protected")

    def test_output_collision_and_protected_path_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            p1 = write_inputs(root, [case("c1")], [file("c1", "main.py")], [])
            collision = root / "collision"
            collision.mkdir()
            (collision / "existing.txt").write_text("keep", encoding="utf-8")
            with self.assertRaisesRegex(FileExistsError, "non-empty"):
                build_graph(p1, collision, protected_dataset_root=root / "protected")
            protected = root / "Project" / "Dataset"
            with self.assertRaisesRegex(ValueError, "protected dataset root"):
                build_graph(p1, protected / "graph", protected_dataset_root=protected)


if __name__ == "__main__":
    unittest.main()
