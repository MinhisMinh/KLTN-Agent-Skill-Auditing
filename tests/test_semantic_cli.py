from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class SemanticCliTests(unittest.TestCase):
    def _run(self, *args: str, cwd: str | None = None):
        return subprocess.run([sys.executable, "-m", "auditor.semantic", *args], capture_output=True, text=True, timeout=30, cwd=cwd)

    def test_mock_health(self):
        result = self._run("check-health", "--mock")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["model_loaded"])

    def test_mock_smoke_and_validate_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            built = self._run("smoke-test", "--mock", "--output-dir", str(out))
            checked = self._run("validate-run", "--run-dir", str(out))
            self.assertEqual((built.returncode, checked.returncode), (0, 0), built.stderr + checked.stderr)

    def test_live_placeholder_fails_without_secret_echo(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._run("check-health", cwd=tmp)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("replace-me", result.stdout)

    def test_mock_failure_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._run("smoke-test", "--mock", "--mock-outcome", "model", "--output-dir", str(Path(tmp) / "run"))
            self.assertEqual(result.returncode, 1)

    def test_notebook_has_no_outputs(self):
        notebook = json.loads(Path("notebooks/llmhosting_sem0_sanitized.ipynb").read_text(encoding="utf-8"))
        self.assertTrue(all(not cell.get("outputs") for cell in notebook["cells"]))

    def test_semantic_source_has_no_benchmark_import(self):
        source = "\n".join(path.read_text(encoding="utf-8") for path in Path("src/auditor/semantic").glob("*.py"))
        self.assertNotIn("Project/Dataset", source)
        self.assertNotIn("auditor.graph", source)
