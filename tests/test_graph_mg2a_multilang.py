from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pyarrow.parquet as pq

from tests.test_graph_mg1 import create_fixture

from auditor.graph.mg1_ast import build_mg1_graph
from auditor.graph.mg1_multilang import build_mg1_multilang_graph
from auditor.graph.mg2_builder import build_mg2a_operations
from auditor.graph.mg2a_multilang_builder import build_mg2a_multilang
from auditor.graph.mg2a_multilang_catalog import classify_shell
from auditor.graph.mg2a_multilang_contracts import MG2A_MULTILANG_CATALOG_VERSION
from auditor.graph.mg2a_multilang_validation import validate_mg2a_multilang_directory
from auditor.graph.parsers import BashStructuralParser


def parse_shell(source: str):
    return BashStructuralParser().parse(
        source.encode("utf-8"),
        max_entities=10_000,
        max_depth=512,
        max_parse_millis=5_000,
    )


def shell_decisions(source: str, functions: set[str] | None = None):
    result = parse_shell(source)
    rows = []
    for index, entity in enumerate(result.entities):
        callsite = {
            "native_ast_kind": entity.native_kind,
            "syntactic_symbol": entity.syntactic_symbol,
            "ast_entity_id": f"n{index}",
        }
        rows.extend(classify_shell(callsite, entity.details, functions or set()))
    return rows


class MG2AMultilangCatalogTests(unittest.TestCase):
    def test_shell_literal_builtin_function_and_dynamic_command(self) -> None:
        literal = shell_decisions("ls -la\n")
        self.assertEqual([row.operation_type for row in literal], ["PROCESS_EXEC"])
        self.assertEqual(literal[0].resolution_status.value, "SYNTACTIC_LITERAL")
        self.assertEqual(shell_decisions("echo hello\n"), [])
        shadowed = shell_decisions("curl fixture.invalid\n", {"curl"})
        self.assertEqual(shadowed[0].resolution_status.value, "SHADOWED")
        dynamic = shell_decisions('"$TOOL" --help\n')
        self.assertEqual(dynamic[0].resolution_status.value, "UNRESOLVED_DYNAMIC")
        self.assertEqual(shell_decisions("# curl fixture.invalid\necho 'eval child_process'\n"), [])
        wrapped = shell_decisions("command curl -T payload fixture.invalid\n")
        self.assertEqual([(row.operation_type, row.rule_id) for row in wrapped], [("NETWORK_SEND", "SHELL_COMMAND_WRAPPER__SHELL_CURL_UPLOAD")])
        self.assertEqual(shell_decisions("command -v curl\n"), [])

    def test_shell_pipeline_redirection_network_direction_and_environment(self) -> None:
        decisions = shell_decisions(
            "curl -T payload fixture.invalid | tee log.txt > out.txt\n"
            "wget fixture.invalid\n"
            "nc host 1\n"
            "value=$HOME\n"
            "captured=$(whoami)\n"
        )
        pairs = {(row.rule_id, row.operation_type) for row in decisions}
        self.assertIn(("SHELL_CURL_UPLOAD", "NETWORK_SEND"), pairs)
        self.assertIn(("SHELL_WGET_RECEIVE", "NETWORK_RECEIVE"), pairs)
        self.assertIn(("SHELL_NETWORK_DIRECTION_UNRESOLVED", "NETWORK_SEND"), pairs)
        self.assertIn(("SHELL_NETWORK_DIRECTION_UNRESOLVED", "NETWORK_RECEIVE"), pairs)
        self.assertIn(("SHELL_FILE_REDIRECTION", "FILE_WRITE"), pairs)
        self.assertIn(("SHELL_VARIABLE_EXPANSION", "ENV_READ"), pairs)
        self.assertIn(("SHELL_COMMAND_SUBSTITUTION", "DYNAMIC_EXEC"), pairs)
        ambiguous = [row for row in decisions if row.rule_id == "SHELL_NETWORK_DIRECTION_UNRESOLVED"]
        self.assertTrue(all("NETWORK_DIRECTION_UNRESOLVED" in row.uncertainty_flags for row in ambiguous))

    def test_heredoc_is_not_invented_as_file_read(self) -> None:
        decisions = shell_decisions("cat <<EOF\nfixture\nEOF\n")
        self.assertFalse(any(row.rule_id == "SHELL_FILE_REDIRECTION" and row.operation_type == "FILE_READ" for row in decisions))


class MG2AMultilangIntegrationTests(unittest.TestCase):
    SOURCES = {
        ("case_py", "main.py"): "import os\ndef f():\n    return os.getenv('TOKEN')\n",
        ("case_sh", "run.sh"): "helper(){ echo ok; }\nhelper\ncurl -T payload fixture.invalid\ncat input.txt > output.txt\n",
        ("case_js", "resolved.js"): (
            'import fs from "node:fs";\n'
            'import { exec as run } from "node:child_process";\n'
            'import http from "node:http";\n'
            'const method = "readFileSync";\n'
            'fs.readFileSync("config.json"); fs[method]("dynamic.json"); fs?.readFileSync?.("optional.json"); fs.promises.readFile("async.json"); run(command); http.get(url);\n'
            'fetch(url); const token = process.env.API_KEY; const other = process.env["TOKEN"]; eval(code); new Function(code); globalThis.eval(code);\n'
            'import(moduleName);\n'
        ),
        ("case_js", "commonjs.js"): (
            'const fs = require("fs");\n'
            'const { writeFileSync: write } = require("node:fs");\n'
            'fs.createReadStream(path); write(path, data);\n'
        ),
        ("case_js_shadow", "shadow.js"): (
            'const fs = { readFileSync: () => "mock" };\n'
            'const client = { post: () => true };\n'
            'function exec() { return 1; }\n'
            'const method = "post";\n'
            'fs.readFileSync("config.json"); client.post(); client?.post?.(); client[method](); exec();\n'
        ),
        ("case_ts", "main.ts"): (
            'import type * as typeOnlyChildProcess from "node:child_process";\n'
            'import { type exec as typeOnlyExec } from "node:child_process";\n'
            'import { spawn as run } from "node:child_process";\n'
            'typeOnlyChildProcess.exec(command); typeOnlyExec(command); run(command);\n'
        ),
        ("case_ts", "view.tsx"): (
            'import fs from "node:fs";\n'
            'export const View = () => <div>{fs.readFileSync("x")}</div>;\n'
        ),
        ("case_config", "config.json"): '{"command":"child_process","note":"curl eval"}',
    }

    def _build(self, root: Path, name: str = "mg2a_v2") -> Path:
        p1, archive, mg0 = create_fixture(root, self.SOURCES)
        mg1_v1 = root / "mg1_v1"
        build_mg1_graph(
            mg0_dir=mg0,
            p1_dir=p1,
            archive_path=archive,
            output_dir=mg1_v1,
            protected_dataset_root=root / "protected",
        )
        mg1_v2 = root / "mg1_v2"
        build_mg1_multilang_graph(
            mg0_dir=mg0,
            p1_dir=p1,
            archive_path=archive,
            output_dir=mg1_v2,
            mg1_v1_dir=mg1_v1,
            protected_dataset_root=root / "protected",
        )
        mg2a_v1 = root / "mg2a_v1"
        build_mg2a_operations(
            mg1_dir=mg1_v1,
            p1_dir=p1,
            archive_path=archive,
            output_dir=mg2a_v1,
            protected_dataset_root=root / "protected",
        )
        output = root / name
        build_mg2a_multilang(
            mg1_multilang_dir=mg1_v2,
            mg2a_v1_dir=mg2a_v1,
            output_dir=output,
            protected_dataset_root=root / "protected",
            review_per_stratum=3,
        )
        return output

    def test_resolved_imports_commonjs_ts_tsx_and_global_operations(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = self._build(Path(temporary))
            operations = pq.read_table(output / "operations.parquet").to_pylist()
            resolved = {row["resolved_api_symbol"] for row in operations if row["resolution_status"] == "RESOLVED_IMPORT"}
            self.assertTrue(
                {
                    "node:fs.readFileSync",
                    "node:fs.promises.readFile",
                    "node:fs.createReadStream",
                    "node:fs.writeFileSync",
                    "node:child_process.exec",
                    "node:child_process.spawn",
                }
                <= resolved
            )
            rules = {row["catalog_rule_id"] for row in operations}
            self.assertIn("JS_GLOBAL_FETCH", rules)
            self.assertIn("JS_PROCESS_ENV_ACCESS", rules)
            self.assertIn("JS_GLOBAL_EVAL", rules)
            self.assertIn("JS_GLOBAL_FUNCTION", rules)
            js_operations = [row for row in operations if row["case_id"] == "case_js"]
            self.assertGreaterEqual(sum(row["operation_type"] == "ENV_READ" for row in js_operations), 2)
            self.assertGreaterEqual(sum(row["catalog_rule_id"] == "JS_GLOBAL_EVAL" for row in js_operations), 2)
            self.assertFalse(any(row["callee_symbol"] == "import" and row["operation_type"] == "DYNAMIC_EXEC" for row in operations))
            self.assertFalse(any(row["callee_symbol"] == "typeOnlyChildProcess.exec" for row in operations))
            self.assertFalse(any(row["callee_symbol"] == "typeOnlyExec" for row in operations))
            self.assertEqual(
                sum(row["resolved_api_symbol"] == "node:fs.readFileSync" for row in operations),
                3,
            )
            self.assertFalse(any(row["case_id"] == "case_config" for row in operations))
            self.assertIn("typescript", {row["language_id"] for row in operations})

    def test_false_positive_controls_for_shadowing_and_generic_methods(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = self._build(Path(temporary))
            operations = [
                row for row in pq.read_table(output / "operations.parquet").to_pylist()
                if row["case_id"] == "case_js_shadow"
            ]
            self.assertFalse(any(row["resolution_status"] in {"RESOLVED_IMPORT", "RESOLVED_GLOBAL"} for row in operations))
            self.assertFalse(any(row["callee_symbol"] in {"client.post", "client[method]", "exec"} for row in operations))
            shadowed_fs = [row for row in operations if row["callee_symbol"] == "fs.readFileSync"]
            self.assertEqual(len(shadowed_fs), 1)
            self.assertEqual(shadowed_fs[0]["resolution_status"], "SHADOWED")
            self.assertEqual(shadowed_fs[0]["analysis_status"], "POSSIBLE_BUT_UNRESOLVED")

    def test_graph_integrity_comparison_review_queue_and_catalog_version(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = self._build(Path(temporary))
            report = validate_mg2a_multilang_directory(output)
            self.assertEqual(report["status"], "valid")
            self.assertEqual(report["cross_case_edge_count"], 0)
            self.assertEqual(report["duplicate_operation_id_count"], 0)
            self.assertEqual(report["orphan_endpoint_count"], 0)
            comparison = json.loads((output / "mg2a_v1_v2_comparison.json").read_text(encoding="utf-8"))
            self.assertGreater(comparison["python_v1_operation_count"], 0)
            self.assertEqual(comparison["python_v2_operation_count"], 0)
            self.assertEqual(comparison["duplicate_operation_id_count_across_versions"], 0)
            operations = pq.read_table(output / "operations.parquet").to_pylist()
            self.assertTrue(all(row["catalog_version"] == MG2A_MULTILANG_CATALOG_VERSION for row in operations))
            queue = (output / "operation_review_queue.csv").read_text(encoding="utf-8")
            self.assertIn("python", queue)
            self.assertIn("shell", queue)
            self.assertIn("javascript", queue)
            self.assertIn("typescript", queue)

    def test_deterministic_ids_and_manifest_hash_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = self._build(root, "first")
            second = root / "second"
            build_mg2a_multilang(
                mg1_multilang_dir=root / "mg1_v2",
                mg2a_v1_dir=root / "mg2a_v1",
                output_dir=second,
                protected_dataset_root=root / "protected",
                review_per_stratum=3,
            )
            first_ids = [row["operation_id"] for row in pq.read_table(first / "operations.parquet").to_pylist()]
            second_ids = [row["operation_id"] for row in pq.read_table(second / "operations.parquet").to_pylist()]
            self.assertEqual(first_ids, second_ids)
            catalog = json.loads((first / "catalog_manifest.json").read_text(encoding="utf-8"))
            catalog["tampered"] = True
            (first / "catalog_manifest.json").write_text(json.dumps(catalog), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "output artifact hash mismatch"):
                validate_mg2a_multilang_directory(first)

    def test_static_analysis_has_no_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / "must_not_exist"
            sources = dict(self.SOURCES)
            sources[("case_sh", "effect.sh")] = f"touch {marker.as_posix()}\n"
            sources[("case_js", "effect.js")] = f'require("fs").writeFileSync("{marker.as_posix()}", "x");\n'
            original = self.SOURCES
            try:
                self.SOURCES = sources
                self._build(root)
            finally:
                self.SOURCES = original
            self.assertFalse(marker.exists())

    def test_protected_output_path_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._build(root)
            with self.assertRaises(ValueError):
                build_mg2a_multilang(
                    mg1_multilang_dir=root / "mg1_v2",
                    mg2a_v1_dir=root / "mg2a_v1",
                    output_dir=root / "protected" / "forbidden",
                    protected_dataset_root=root / "protected",
                )


if __name__ == "__main__":
    unittest.main()
