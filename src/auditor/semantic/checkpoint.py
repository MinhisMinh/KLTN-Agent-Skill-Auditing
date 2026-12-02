"""Small SQLite checkpoint store with secret/raw-content exclusion."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any


SAFE_KEYS = frozenset({
    "run_id", "phase", "status", "started_at_utc", "finished_at_utc", "mock",
    "resumed", "error_category", "attempt_count", "trace_status", "health", "metrics",
})


class CheckpointStore:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(path)
        try:
            db.execute("CREATE TABLE IF NOT EXISTS checkpoints (run_id TEXT PRIMARY KEY, phase TEXT NOT NULL, state_json TEXT NOT NULL)")
            db.commit()
        finally:
            db.close()

    def save(self, state: dict[str, Any]) -> None:
        safe = {key: state[key] for key in SAFE_KEYS if key in state}
        payload = json.dumps(safe, sort_keys=True, separators=(",", ":"))
        db = sqlite3.connect(self.path)
        try:
            db.execute(
                "INSERT INTO checkpoints(run_id, phase, state_json) VALUES(?,?,?) "
                "ON CONFLICT(run_id) DO UPDATE SET phase=excluded.phase,state_json=excluded.state_json",
                (state["run_id"], state.get("phase", "unknown"), payload),
            )
            db.commit()
        finally:
            db.close()

    def load(self, run_id: str) -> dict[str, Any] | None:
        db = sqlite3.connect(self.path)
        try:
            row = db.execute("SELECT state_json FROM checkpoints WHERE run_id=?", (run_id,)).fetchone()
        finally:
            db.close()
        return json.loads(row[0]) if row else None
