from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.semantic_sem2_helpers import make_benchmark, make_mg2


class Sem2CliTests(unittest.TestCase):
    def _run(self, *args: str):
        return subprocess.run([sys.executable, "-m", "auditor.semantic", *args], capture_output=True, text=True, timeout=60)

    def test_help_lists_sem2_commands(self):
        result = self._run("--help")
        self.assertEqual(result.returncode, 0)
        for command in ("run-sem2", "extract-claims", "preflight-sem2", "plan-sem2-batches", "run-sem2-batch", "inspect-sem2-progress", "merge-sem2-claims"):
            self.assertIn(command, result.stdout)

    def test_live_or_mock_must_be_explicit(self):
        result = self._run("extract-claims", "--benchmark-root", ".", "--case-ids-file", "ids.txt", "--output-dir", "out")
        self.assertNotEqual(result.returncode, 0); self.assertIn("one of the arguments --mock --live is required", result.stderr)

    def test_mock_claims_cli_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark = make_benchmark(root); ids = root / "ids.txt"; ids.write_text("case_a\n"); output = root / "claims"
            built = self._run("extract-claims", "--benchmark-root", str(benchmark), "--case-ids-file", str(ids), "--output-dir", str(output), "--mock")
            checked = self._run("validate-sem2", "--run-dir", str(output), "--benchmark-root", str(benchmark))
            self.assertEqual((built.returncode, checked.returncode), (0, 0), built.stdout + built.stderr + checked.stdout + checked.stderr)

    def test_sem1_command_remains_available(self):
        result = self._run("check-health", "--mock")
        self.assertEqual(result.returncode, 0)

    def test_retrieve_evidence_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); benchmark = make_benchmark(root); mg2 = make_mg2(root)
            ids = root / "ids.txt"; ids.write_text("case_a\n"); claims = root / "claims"; output = root / "retrieval"
            built = self._run("extract-claims", "--benchmark-root", str(benchmark), "--case-ids-file", str(ids), "--output-dir", str(claims), "--mock")
            retrieved = self._run("retrieve-evidence", "--mg2-integration-dir", str(mg2), "--claims-dir", str(claims), "--output-dir", str(output))
            self.assertEqual((built.returncode, retrieved.returncode), (0, 0), built.stdout + retrieved.stdout + retrieved.stderr)
