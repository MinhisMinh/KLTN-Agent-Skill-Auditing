from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from auditor.semantic.config import load_config
from auditor.semantic.validation import validate_run
from auditor.semantic.workflow import run_smoke_test


class SemanticValidationTests(unittest.TestCase):
    def _run(self, root: Path) -> Path:
        out = root / "run"
        run_smoke_test(load_config({}, mock=True), out)
        return out

    def test_valid_generated_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(validate_run(self._run(Path(tmp)))["status"], "valid")

    def test_missing_file_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run(Path(tmp)); (out / "endpoint_health.parquet").unlink()
            self.assertEqual(validate_run(out)["status"], "invalid")

    def test_hash_tamper_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run(Path(tmp))
            with (out / "workflow_runs.parquet").open("ab") as handle: handle.write(b"tamper")
            result = validate_run(out)
            self.assertIn("hash_mismatch:workflow_runs.parquet", result["errors"])

    def test_manifest_schema_tamper_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run(Path(tmp)); path = out / "manifest.json"
            data = json.loads(path.read_text(encoding="utf-8")); data["schema_version"] = "wrong"
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertIn("schema_version_mismatch", validate_run(out)["errors"])

    def test_secret_in_json_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run(Path(tmp)); path = out / "manifest.json"
            with path.open("a", encoding="utf-8") as handle: handle.write("\nBearer " + "a" * 16)
            self.assertIn("potential_secret_material", validate_run(out)["errors"])
