from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from auditor.semantic.checkpoint import CheckpointStore


class SemanticCheckpointTests(unittest.TestCase):
    def test_round_trip_safe_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = CheckpointStore(Path(tmp) / "state.sqlite")
            store.save({"run_id": "run", "phase": "health", "status": "running"})
            self.assertEqual(store.load("run")["phase"], "health")

    def test_secret_and_raw_content_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.sqlite"
            store = CheckpointStore(path)
            store.save({"run_id": "run", "phase": "x", "api_key": "do-not-store", "request": {"content": "raw"}})
            db = sqlite3.connect(path)
            try:
                payload = db.execute("SELECT state_json FROM checkpoints").fetchone()[0]
            finally:
                db.close()
            self.assertNotIn("do-not-store", payload)
            self.assertNotIn("raw", payload)

    def test_upsert_prevents_duplicate_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.sqlite"
            store = CheckpointStore(path)
            store.save({"run_id": "run", "phase": "one"}); store.save({"run_id": "run", "phase": "two"})
            db = sqlite3.connect(path)
            try:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0], 1)
            finally:
                db.close()
