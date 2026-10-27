"""Per-case SEM2 resume state without raw documents or full model responses."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any


class Sem2Checkpoint:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(path)
        try:
            db.execute("CREATE TABLE IF NOT EXISTS cases (run_id TEXT NOT NULL, case_id TEXT NOT NULL, claims_json TEXT NOT NULL, run_json TEXT NOT NULL, PRIMARY KEY(run_id, case_id))")
            db.commit()
        finally:
            db.close()

    def save_case(self, run_id: str, case_id: str, claims: list[dict[str, Any]], run: dict[str, Any]) -> None:
        db = sqlite3.connect(self.path)
        try:
            db.execute(
                "INSERT INTO cases VALUES(?,?,?,?) ON CONFLICT(run_id,case_id) DO UPDATE SET claims_json=excluded.claims_json,run_json=excluded.run_json",
                (run_id, case_id, json.dumps(claims, sort_keys=True), json.dumps(run, sort_keys=True)),
            )
            db.commit()
        finally:
            db.close()

    def load_case(self, run_id: str, case_id: str) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
        db = sqlite3.connect(self.path)
        try:
            row = db.execute("SELECT claims_json,run_json FROM cases WHERE run_id=? AND case_id=?", (run_id, case_id)).fetchone()
        finally:
            db.close()
        return (json.loads(row[0]), json.loads(row[1])) if row else None
