"""Durable SEM2 checkpoints without documents, responses, endpoints, or secrets."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


CHECKPOINT_SCHEMA_VERSION = "sem2_checkpoint_v2"


@dataclass(frozen=True)
class SegmentKey:
    workflow_id: str
    case_id: str
    document_sha256: str
    start_line: int
    end_line: int
    segment_sha256: str
    model_id: str
    prompt_version: str
    prompt_sha256: str
    claim_schema_version: str
    inference_fingerprint: str

    def values(self) -> tuple[Any, ...]:
        return (
            self.workflow_id, self.case_id, self.document_sha256, self.start_line,
            self.end_line, self.segment_sha256, self.model_id, self.prompt_version,
            self.prompt_sha256, self.claim_schema_version, self.inference_fingerprint,
        )


class Sem2Checkpoint:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(path)
        try:
            db.execute("CREATE TABLE IF NOT EXISTS cases (run_id TEXT NOT NULL, case_id TEXT NOT NULL, claims_json TEXT NOT NULL, run_json TEXT NOT NULL, PRIMARY KEY(run_id, case_id))")
            db.execute("""
                CREATE TABLE IF NOT EXISTS segments_v2 (
                    workflow_id TEXT NOT NULL,
                    case_id TEXT NOT NULL,
                    document_sha256 TEXT NOT NULL,
                    start_line INTEGER NOT NULL,
                    end_line INTEGER NOT NULL,
                    segment_sha256 TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    prompt_version TEXT NOT NULL,
                    prompt_sha256 TEXT NOT NULL,
                    claim_schema_version TEXT NOT NULL,
                    inference_fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL,
                    claims_json TEXT NOT NULL,
                    metrics_json TEXT NOT NULL,
                    error_category TEXT,
                    updated_at_utc TEXT NOT NULL,
                    PRIMARY KEY (
                        workflow_id, case_id, document_sha256, start_line, end_line,
                        segment_sha256, model_id, prompt_version, prompt_sha256,
                        claim_schema_version, inference_fingerprint
                    )
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS segments_v2_case ON segments_v2(workflow_id, case_id)")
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

    def save_segment(
        self, key: SegmentKey, *, status: str, claims: list[dict[str, Any]],
        metrics: dict[str, Any], error_category: str | None,
    ) -> None:
        if status not in {"SUCCEEDED", "FAILED"}:
            raise ValueError("unsupported checkpoint segment status")
        stored_claims = claims if status == "SUCCEEDED" else []
        db = sqlite3.connect(self.path)
        try:
            db.execute("""
                INSERT INTO segments_v2 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(
                    workflow_id,case_id,document_sha256,start_line,end_line,
                    segment_sha256,model_id,prompt_version,prompt_sha256,
                    claim_schema_version,inference_fingerprint
                ) DO UPDATE SET
                    status=excluded.status, claims_json=excluded.claims_json,
                    metrics_json=excluded.metrics_json,
                    error_category=excluded.error_category,
                    updated_at_utc=excluded.updated_at_utc
            """, key.values() + (
                status, json.dumps(stored_claims, sort_keys=True, separators=(",", ":")),
                json.dumps(metrics, sort_keys=True, separators=(",", ":")),
                error_category, datetime.now(timezone.utc).isoformat(),
            ))
            db.commit()
        finally:
            db.close()

    def load_segment(self, key: SegmentKey) -> dict[str, Any] | None:
        db = sqlite3.connect(self.path)
        try:
            row = db.execute("""
                SELECT status,claims_json,metrics_json,error_category,updated_at_utc
                FROM segments_v2 WHERE
                    workflow_id=? AND case_id=? AND document_sha256=? AND
                    start_line=? AND end_line=? AND segment_sha256=? AND
                    model_id=? AND prompt_version=? AND prompt_sha256=? AND
                    claim_schema_version=? AND inference_fingerprint=?
            """, key.values()).fetchone()
        finally:
            db.close()
        if row is None:
            return None
        return {
            "status": row[0], "claims": json.loads(row[1]),
            "metrics": json.loads(row[2]), "error_category": row[3],
            "updated_at_utc": row[4],
        }

    def rejection_reason(self, key: SegmentKey) -> str:
        """Explain why an existing same-case record cannot satisfy this key."""
        db = sqlite3.connect(self.path)
        try:
            rows = db.execute("""
                SELECT document_sha256,start_line,end_line,segment_sha256,model_id,
                       prompt_version,prompt_sha256,claim_schema_version,
                       inference_fingerprint,status
                FROM segments_v2 WHERE workflow_id=? AND case_id=?
            """, (key.workflow_id, key.case_id)).fetchall()
        finally:
            db.close()
        if not rows:
            return "cache_miss"
        fields = (
            "document_sha256", "start_line", "end_line", "segment_sha256",
            "model_id", "prompt_version", "prompt_sha256",
            "claim_schema_version", "inference_fingerprint", "status",
        )
        expected = key.values()[2:] + ("SUCCEEDED",)
        mismatches: set[str] = set()
        for row in rows:
            for name, observed, wanted in zip(fields, row, expected):
                if observed != wanted:
                    mismatches.add(name)
        return "cache_rejected:" + ",".join(sorted(mismatches))

    def status_counts(self, workflow_id: str) -> dict[str, int]:
        db = sqlite3.connect(self.path)
        try:
            rows = db.execute(
                "SELECT status,COUNT(*) FROM segments_v2 WHERE workflow_id=? GROUP BY status",
                (workflow_id,),
            ).fetchall()
        finally:
            db.close()
        return {status: count for status, count in rows}
