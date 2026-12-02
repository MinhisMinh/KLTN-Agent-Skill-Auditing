"""Redacted append-only JSONL execution trace."""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Any

from .contracts import TRACE_SCHEMA_VERSION
from .util import stable_id, utc_now

_SECRET = re.compile(r"(?i)(api[-_ ]?key|token|authorization|secret|password)(\s*[:=]\s*)([^\s,;]+)")


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): ("[REDACTED]" if re.search(r"(?i)key|token|secret|password|authorization", str(k)) else _redact(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, str):
        return _SECRET.sub(r"\1\2[REDACTED]", value)[:2000]
    return value


class TraceWriter:
    def __init__(self, path: Path, run_id: str):
        self.path = path
        self.run_id = run_id
        self._sequence = 0
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_file():
            with path.open("r", encoding="utf-8") as handle:
                self._sequence = sum(1 for line in handle if line.strip())

    def emit(self, action: str, stage: str, status: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            self._sequence += 1
            event = {
                "event_id": stable_id("evt", self.run_id, self._sequence, action),
                "run_id": self.run_id,
                "timestamp_utc": utc_now(),
                "stage": stage,
                "action": action,
                "status": status,
                "case_id": fields.get("case_id"),
                "ioc_id": fields.get("ioc_id"),
                "operation_id": fields.get("operation_id"),
                "source_artifact": fields.get("source_artifact"),
                "output_artifact": fields.get("output_artifact"),
                "key_slot_id": fields.get("key_slot_id"),
                "duration_ms": fields.get("duration_ms"),
                "error_category": fields.get("error_category"),
                "details_redacted": _redact(fields.get("details", {})),
                "schema_version": TRACE_SCHEMA_VERSION,
            }
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
            return event


class Timer:
    def __enter__(self):
        self.start = time.perf_counter()
        return self

    def __exit__(self, *_args):
        self.duration_ms = round((time.perf_counter() - self.start) * 1000, 3)

