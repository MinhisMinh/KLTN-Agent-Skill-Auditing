"""Secret-free metrics helpers."""
from __future__ import annotations

import hashlib
import json
from typing import Any


def stable_hash(value: Any) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def call_metrics(request: dict[str, Any], response: dict[str, Any] | None, *, status: str, error: str | None, attempts: int) -> dict[str, Any]:
    usage = response.get("usage", {}) if response else {}
    content = response.get("content") if response else None
    return {
        "status": status,
        "attempt_count": attempts,
        "latency_ms": response.get("latency_ms") if response else None,
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "total_tokens": usage.get("total_tokens"),
        "request_sha256": stable_hash(request),
        "response_sha256": stable_hash(content) if isinstance(content, str) else None,
        "response_char_count": len(content) if isinstance(content, str) else None,
        "model_reported": response.get("model") if response else None,
        "error_category": error,
        "response_storage_policy": "hash_and_length_only_no_content",
    }
