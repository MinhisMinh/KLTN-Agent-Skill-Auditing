from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pyarrow.parquet as pq

from tests.test_graph_mg1 import build_mg1_graph, create_fixture, read_graph

from auditor.graph.contracts import NodeType
from auditor.graph.mg1_multilang import build_mg1_multilang_graph
from auditor.graph.mg1_multilang_operations import callsite_row
from auditor.graph.mg1_multilang_validation import validate_mg1_multilang_directory
from auditor.graph.mg1_normalization import NormalizedEntityKind
from auditor.graph.parsers import (
    BashStructuralParser,
    JavaScriptStructuralParser,
    JsonStructuralParser,
    PythonStructuralParser,
    TomlStructuralParser,
    TypeScriptStructuralParser,
    YamlStructuralParser,
)


def parse(parser: object, source: str, **overrides: int):
    options = {"max_entities": 10_000, "max_depth": 512, "max_parse_millis": 5_000}
    options.update(overrides)
    return parser.parse(source.encode("utf-8"), **options)


class MG1MultilangParserTests(unittest.TestCase):
    def test_shell_pipeline_redirection_substitution_and_catalog(self) -> None:
        result = parse(
            BashStructuralParser(),
            "name=$(whoami)\ncurl https://fixture.invalid | tee output.txt > final.txt\necho $HOME\n",
        )
        self.assertTrue(result.is_structurally_available)
        native = {entity.native_kind for entity in result.entities}
        self.assertTrue({"command_substitution", "pipeline", "file_redirect", "command"} <= native)
        rows = [
            callsite_row(
                case_id="c1",
                relative_path="run.sh",
                ast_entity_id=f"n{index}",
                language_id="shell",
                entity=entity,
                evidence_ref="fixture",
            )
            for index, entity in enumerate(result.entities)
        ]
        rows = [row for row in rows if row is not None]
        self.assertIn("NETWORK_SEND", {row["operation_type"] for row in rows})
        self.assertIn("FILE_WRITE", {row["operation_type"] for row in rows})
        self.assertIn("ENV_READ", {row["operation_type"] for row in rows})
        self.assertTrue(all(row["flow_analysis_status"] == "NOT_SUPPORTED" for row in rows))

    def test_javascript_typescript_import_member_call_and_uncertainty(self) -> None:
        js = parse(
            JavaScriptStructuralParser(),
            'import fs from "fs"; function f(fs) { fs.readFileSync("fixture"); eval(code); }',
        )
        ts = parse(
            TypeScriptStructuralParser(),
            'import { exec } from "child_process"; const f = () => exec(command);',
        )
        self.assertTrue(js.is_structurally_available)
        self.assertTrue(ts.is_structurally_available)
        self.assertIn(NormalizedEntityKind.IMPORT, {item.normalized_kind for item in js.entities})
        js_call = next(item for item in js.entities if item.syntactic_symbol == "fs.readFileSync")
        row = callsite_row(
            case_id="c1",
            relative_path="main.js",
            ast_entity_id="node",
            language_id="javascript",
            entity=js_call,
            evidence_ref="fixture",
        )
        self.assertEqual(row["operation_type"], "FILE_READ")
        self.assertEqual(row["operation_analysis_status"], "POSSIBLE_BUT_UNRESOLVED")
        self.assertIn("exec", {item.syntactic_symbol for item in ts.entities})

    def test_safe_structured_config_parsers_and_spans(self) -> None:
        fixtures = (
            (JsonStructuralParser(), '{"outer": {"inner": 1}}', "outer"),
            (YamlStructuralParser(), "outer:\n  inner: 1\n", "outer"),
            (TomlStructuralParser(), "[outer]\ninner = 1\n", "outer.inner"),
        )
        for parser, source, symbol in fixtures:
            with self.subTest(parser=parser.parser_name):
                result = parse(parser, source)
                self.assertTrue(result.is_structurally_available)
                item = next(entity for entity in result.entities if entity.syntactic_symbol == symbol)
                self.assertGreaterEqual(item.span.line_start, 1)
                self.assertGreaterEqual(item.span.line_end, item.span.line_start)

    def test_invalid_syntax_is_explicit_for_each_language(self) -> None:
        fixtures = (
            (PythonStructuralParser(), "def broken(:\n"),
            (BashStructuralParser(), "if then\n"),
            (JavaScriptStructuralParser(), "function {"),
            (TypeScriptStructuralParser(), "const x: = ;"),
            (JsonStructuralParser(), "{"),
            (YamlStructuralParser(), "key: ["),
            (TomlStructuralParser(), "key = ["),
        )
        for parser, source in fixtures:
            with self.subTest(parser=parser.parser_name):
                result = parse(parser, source)
                self.assertEqual(result.parse_status, "parse_error")
                self.assertFalse(result.entities)

    def test_entity_and_depth_limits_are_explicit(self) -> None:
        limited = parse(PythonStructuralParser(), "\n".join(f"f{i}()" for i in range(20)), max_entities=4)
        self.assertEqual(limited.parse_status, "parsed_entity_limit_exceeded")
        deep = parse(JavaScriptStructuralParser(), "f(g(h(i(j(k(value))))));", max_depth=2)
        self.assertEqual(deep.parse_status, "parsed_depth_limit_exceeded")

    def test_parser_does_not_execute_side_effect_source(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "must_not_exist"
            shell_source = f"touch {marker.as_posix()}\n"
            js_source = f'require("fs").writeFileSync("{marker.as_posix()}", "x");'
            self.assertTrue(parse(BashStructuralParser(), shell_source).is_structurally_available)
            self.assertTrue(parse(JavaScriptStructuralParser(), js_source).is_structurally_available)
            self.assertFalse(marker.exists())


class MG1MultilangIntegrationTests(unittest.TestCase):
    def _build(self, root: Path, output_name: str = "mg1_v2") -> Path:
        sources = {
            ("case_1", "main.py"): "import os\ndef f():\n    return os.getenv('X')\n",
            ("case_1", "run.sh"): "curl https://fixture.invalid > output.txt\n",
            ("case_1", "main.js"): 'import fs from "fs"; fs.readFileSync("fixture");\n',
            ("case_1", "main.ts"): 'import {exec} from "child_process"; exec(command);\n',
            ("case_1", "config.json"): '{"enabled": true}\n',
            ("case_1", "config.yaml"): "enabled: true\n",
            ("case_1", "config.toml"): "enabled = true\n",
            ("case_1", "launcher"): "#!/usr/bin/env bash\necho fixture\n",
            ("case_1", "README.md"): "# document only\n",
            ("case_2", "main.py"): "import os\ndef f():\n    return os.getenv('X')\n",
        }
        p1_dir, archive_path, mg0_dir = create_fixture(root, sources)
        mg1_v1 = root / "mg1_v1"
        build_mg1_graph(
            mg0_dir=mg0_dir,
            p1_dir=p1_dir,
            archive_path=archive_path,
            output_dir=mg1_v1,
            protected_dataset_root=root / "protected",
        )
        output = root / output_name
        build_mg1_multilang_graph(
            mg0_dir=mg0_dir,
            p1_dir=p1_dir,
            archive_path=archive_path,
            output_dir=output,
            mg1_v1_dir=mg1_v1,
            protected_dataset_root=root / "protected",
        )
        return output

    def test_full_fixture_validation_v1_parity_and_no_leakage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = self._build(Path(temporary))
            report = validate_mg1_multilang_directory(output)
            self.assertEqual(report["status"], "valid")
            self.assertEqual(report["cross_case_edge_count"], 0)
            self.assertEqual(report["python_v1_comparison_status"], "exact_retained_kind_count_parity")
            coverage = pq.read_table(output / "file_coverage.parquet").to_pylist()
            by_path = {row["relative_path"]: row for row in coverage if row["case_id"] == "case_1"}
            self.assertEqual(by_path["launcher"]["language_id"], "shell")
            self.assertEqual(by_path["launcher"]["detection_method"], "shebang")
            self.assertEqual(by_path["README.md"]["parse_status"], "unsupported")
            payload = json.dumps(
                {
                    "nodes": pq.read_table(output / "graph_nodes.parquet").to_pylist(),
                    "calls": pq.read_table(output / "callsites.parquet").to_pylist(),
                }
            )
            for forbidden in (
                "FORBIDDEN_JUDGMENT_VALUE",
                "FORBIDDEN_SOURCE_VALUE",
                "FORBIDDEN_RISK_VALUE",
                "FORBIDDEN_FAMILY_VALUE",
            ):
                self.assertNotIn(forbidden, payload)

    def test_duplicate_filenames_are_case_scoped_and_ids_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = self._build(root, "first")
            # Reuse immutable inputs and v1 artifact for a second deterministic build.
            second = root / "second"
            build_mg1_multilang_graph(
                mg0_dir=root / "mg0",
                p1_dir=root / "p1",
                archive_path=root / "benchmark.zip",
                output_dir=second,
                mg1_v1_dir=root / "mg1_v1",
                protected_dataset_root=root / "protected",
            )
            first_nodes, _ = read_graph(first)
            second_nodes, _ = read_graph(second)
            first_ast = [row["node_id"] for row in first_nodes if row["node_type"] == NodeType.AST_ENTITY.value]
            second_ast = [row["node_id"] for row in second_nodes if row["node_type"] == NodeType.AST_ENTITY.value]
            self.assertEqual(first_ast, second_ast)
            python_functions = [
                row for row in first_nodes
                if row["node_type"] == NodeType.AST_ENTITY.value
                and json.loads(row["attributes_json"]).get("language_id") == "python"
                and json.loads(row["attributes_json"]).get("native_ast_kind") == "FunctionDef"
            ]
            self.assertEqual(len(python_functions), 2)
            self.assertNotEqual(python_functions[0]["node_id"], python_functions[1]["node_id"])

    def test_validator_rejects_stale_output_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = self._build(Path(temporary))
            registry = json.loads((output / "parser_registry.json").read_text(encoding="utf-8"))
            registry["tampered"] = True
            (output / "parser_registry.json").write_text(json.dumps(registry), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "output artifact hash mismatch"):
                validate_mg1_multilang_directory(output)


if __name__ == "__main__":
    unittest.main()
