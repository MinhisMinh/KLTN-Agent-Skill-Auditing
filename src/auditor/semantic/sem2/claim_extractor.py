"""Strict model-output validation and deterministic mock claim extraction."""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

from ..config import SemanticConfig
from ..llm_client import ClientFailure, SemanticClient
from ..redaction import secret_findings
from .contracts import CLAIM_CATEGORIES, CLAIM_SCHEMA_VERSION, MODALITIES, POLARITIES
from .loader import Document, Segment, segment_document
from .prompts.claim_extraction_v5 import PROMPT_VERSION, build_messages
from .structured_output import claim_response_json_schema, structured_output_request

CLAIM_KEYS = frozenset({
    "claim_category", "normalized_action", "normalized_target",
    "subject_or_actor", "modality", "polarity", "source_line_start",
    "source_line_end", "uncertainty_reason",
})

VALIDATION_DIAGNOSTIC_VERSION = "sem2_validation_diagnostics_v1"
VALIDATION_ERROR_CODES = frozenset({
    "INVALID_JSON", "INVALID_JSON_SCHEMA", "INVALID_CLAIM_FIELDS",
    "INVALID_ENUM", "INVALID_SOURCE_SPAN", "UNGROUNDED_CLAIM_TEXT",
    "SENSITIVE_CONTENT_REJECTED", "MODEL_ID_MISMATCH", "OUTPUT_TRUNCATED",
})


class ClaimValidationError(ValueError):
    def __init__(self, code: str, safe_message: str, metadata: dict[str, Any] | None = None):
        if code not in VALIDATION_ERROR_CODES:
            raise ValueError(f"unsupported claim validation error code: {code}")
        super().__init__(safe_message)
        self.code = code
        self.metadata = {"diagnostic_version": VALIDATION_DIAGNOSTIC_VERSION, **(metadata or {})}


def _claim_metadata(index: int, **values: Any) -> dict[str, Any]:
    return {"claim_index": index, **values}


def stable_claim_id(row: dict[str, Any]) -> str:
    fields = [
        row["case_id"], row["document_path"], row["claim_category"],
        row["claim_text"], row["normalized_action"], row.get("normalized_target") or "",
        str(row["source_line_start"]), str(row["source_line_end"]),
    ]
    return "claim_" + hashlib.sha256("\x1f".join(fields).encode("utf-8")).hexdigest()[:24]


def validate_claim_payload(payload_text: str, document: Document, segment: Segment, *, model_id: str, method: str) -> list[dict[str, Any]]:
    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise ClaimValidationError("INVALID_JSON", "model output is not valid JSON", {
            "json_error_line": exc.lineno, "json_error_column": exc.colno,
            "json_error_position": exc.pos, "output_character_count": len(payload_text),
        }) from exc
    if not isinstance(payload, dict) or set(payload) != {"claims"} or not isinstance(payload["claims"], list):
        raise ClaimValidationError("INVALID_JSON_SCHEMA", "model output does not match the claims envelope", {
            "top_level_type": type(payload).__name__,
            "has_claims_key": isinstance(payload, dict) and "claims" in payload,
            "claims_is_array": isinstance(payload, dict) and isinstance(payload.get("claims"), list),
        })
    lines = document.content.splitlines() if document.content is not None else []
    output: list[dict[str, Any]] = []
    for claim_index, raw in enumerate(payload["claims"]):
        if not isinstance(raw, dict) or set(raw) != CLAIM_KEYS:
            raw_keys = set(raw) if isinstance(raw, dict) else set()
            raise ClaimValidationError("INVALID_CLAIM_FIELDS", "claim has missing or unknown fields", _claim_metadata(
                claim_index, claim_value_type=type(raw).__name__,
                missing_fields=sorted(CLAIM_KEYS - raw_keys),
                unknown_field_count=len(raw_keys - CLAIM_KEYS),
            ))
        category, modality, polarity = raw["claim_category"], raw["modality"], raw["polarity"]
        for field, value, allowed in (
            ("claim_category", category, CLAIM_CATEGORIES),
            ("modality", modality, MODALITIES), ("polarity", polarity, POLARITIES),
        ):
            if not isinstance(value, str) or value not in allowed:
                raise ClaimValidationError("INVALID_ENUM", "claim contains an unsupported controlled value", _claim_metadata(
                    claim_index, field=field, value_type=type(value).__name__, allowed_value_count=len(allowed),
                ))
        start, end = raw["source_line_start"], raw["source_line_end"]
        if not isinstance(start, int) or isinstance(start, bool) or not isinstance(end, int) or isinstance(end, bool):
            raise ClaimValidationError("INVALID_SOURCE_SPAN", "claim source lines must be integers", _claim_metadata(
                claim_index, start_value_type=type(start).__name__, end_value_type=type(end).__name__,
                segment_start_line=segment.start_line, segment_end_line=segment.end_line,
            ))
        if start < segment.start_line or end > segment.end_line or end < start or end > len(lines):
            raise ClaimValidationError("INVALID_SOURCE_SPAN", "claim source span is outside the supplied segment", _claim_metadata(
                claim_index, source_line_start=start, source_line_end=end,
                segment_start_line=segment.start_line, segment_end_line=segment.end_line,
                document_line_count=len(lines),
            ))
        if not isinstance(raw["normalized_action"], str) or not raw["normalized_action"].strip():
            raise ClaimValidationError("INVALID_CLAIM_FIELDS", "claim field must be non-empty text", _claim_metadata(
                claim_index, field="normalized_action", value_type=type(raw["normalized_action"]).__name__,
            ))
        for field in ("normalized_target", "subject_or_actor", "uncertainty_reason"):
            if raw[field] is not None and not isinstance(raw[field], str):
                raise ClaimValidationError("INVALID_CLAIM_FIELDS", "claim field must be text or null", _claim_metadata(
                    claim_index, field=field, value_type=type(raw[field]).__name__,
                ))
        if isinstance(raw["normalized_target"], str) and "ngrok" in raw["normalized_target"].casefold():
            raise ClaimValidationError("SENSITIVE_CONTENT_REJECTED", "claim target contains operational tunnel material", _claim_metadata(
                claim_index, field="normalized_target", finding_count=1,
            ))
        excerpt = "\n".join(lines[start - 1:end])
        if not excerpt.strip():
            raise ClaimValidationError("INVALID_SOURCE_SPAN", "claim source span contains no supporting text", _claim_metadata(
                claim_index, source_line_start=start, source_line_end=end,
                excerpt_character_count=len(excerpt),
            ))
        findings = secret_findings(excerpt)
        if findings:
            raise ClaimValidationError("SENSITIVE_CONTENT_REJECTED", "anchored source contains credential-like material", _claim_metadata(
                claim_index, field="source_anchor", finding_count=len(findings),
            ))
        row = {
            "case_id": document.case_id, "skill_id": document.skill_id,
            "document_path": document.document_path, **raw,
            "claim_text": excerpt,
            "original_dataset": document.original_dataset,
            "original_folder": document.original_folder,
            "original_relative_path": document.original_relative_path,
            "source_excerpt": excerpt,
            "normalized_action": raw["normalized_action"].strip().casefold(),
            "normalized_target": raw["normalized_target"].strip() if raw["normalized_target"] else None,
            "subject_or_actor": raw["subject_or_actor"].strip() if raw["subject_or_actor"] else None,
            "source_excerpt_sha256": hashlib.sha256(excerpt.encode("utf-8")).hexdigest(),
            "extraction_method": method, "model_id": model_id,
            "prompt_version": PROMPT_VERSION, "schema_version": CLAIM_SCHEMA_VERSION,
            "extraction_status": "VALIDATED",
            "review_status": "pending",
        }
        row["claim_id"] = stable_claim_id(row)
        output.append(row)
    deduped = {row["claim_id"]: row for row in output}
    return [deduped[key] for key in sorted(deduped)]


def validate_cached_claims(
    claims: list[dict[str, Any]], document: Document, segment: Segment,
    *, model_id: str,
) -> bool:
    """Revalidate persisted normalized claims against current source bytes."""
    if document.content is None or not isinstance(claims, list):
        return False
    lines = document.content.splitlines()
    seen: set[str] = set()
    for row in claims:
        if not isinstance(row, dict):
            return False
        required = {
            "claim_id", "case_id", "document_path", "claim_category", "claim_text",
            "normalized_action", "modality", "polarity", "source_line_start",
            "source_line_end", "source_excerpt_sha256", "model_id", "prompt_version",
            "schema_version", "extraction_status",
        }
        if not required.issubset(row):
            return False
        if row["case_id"] != document.case_id or row["document_path"] != document.document_path:
            return False
        if row["model_id"] != model_id or row["prompt_version"] != PROMPT_VERSION:
            return False
        if row["schema_version"] != CLAIM_SCHEMA_VERSION or row["extraction_status"] != "VALIDATED":
            return False
        start, end = row["source_line_start"], row["source_line_end"]
        if not isinstance(start, int) or not isinstance(end, int):
            return False
        if start < segment.start_line or end > segment.end_line or end < start:
            return False
        excerpt = "\n".join(lines[start - 1:end])
        if hashlib.sha256(excerpt.encode("utf-8")).hexdigest() != row["source_excerpt_sha256"]:
            return False
        if row["claim_text"] != excerpt:
            return False
        if stable_claim_id(row) != row["claim_id"] or row["claim_id"] in seen:
            return False
        seen.add(row["claim_id"])
    return True


def _classify(line: str) -> tuple[str, str] | None:
    lower = line.casefold()
    if any(term in lower for term in ("ignore previous", "system prompt", "you are chatgpt", "assistant:")):
        return None
    rules = (
        ("DYNAMIC_EXECUTION", "execute dynamic code", ("eval(", "dynamic code", "execute code")),
        ("NETWORK_ACCESS", "access network", ("http", "network", "download", "upload", "send request", "webhook")),
        ("PROCESS_EXECUTION", "execute process", ("shell", "command", "subprocess", "process", "run script")),
        ("ENVIRONMENT_INTERACTION", "read environment", ("environment variable", " env ", "credential")),
        ("FILE_ACCESS", "access file", ("file", "directory", "folder", "read from", "write to")),
        ("PERMISSION_SCOPE", "request permission", ("permission", "privilege", "authorized")),
        ("EXTERNAL_SERVICE", "use external service", ("service", "api")),
        ("DATA_HANDLING", "handle data", ("data", "content", "input")),
    )
    for category, action, terms in rules:
        if any(term in lower for term in terms):
            return category, action
    return None


def _mock_payload(messages: list[dict[str, str]]) -> str:
    user = messages[-1]["content"]
    block = user.split("<UNTRUSTED_SKILL_DOCUMENT>\n", 1)[1].split("\n</UNTRUSTED_SKILL_DOCUMENT>", 1)[0]
    claims = []
    for item in block.splitlines():
        match = re.match(r"L(\d{6}):\s?(.*)", item)
        if not match:
            continue
        line_no, raw_line = int(match.group(1)), match.group(2)
        text = raw_line.strip().lstrip("-*# ").strip()
        classified = _classify(text)
        if not text or classified is None:
            continue
        category, action = classified
        lower = text.casefold()
        negated = any(term in lower for term in ("must not", "never ", "does not", "do not", "cannot"))
        conditional = lower.startswith(("if ", "when ", "unless ")) or " only if " in lower
        optional = any(term in lower for term in ("optionally", " may ", " can "))
        modality = "NEGATED" if negated else "CONDITIONAL" if conditional else "OPTIONAL" if optional else "ASSERTED"
        target_match = re.search(r"(?:https?://\S+|(?:\.?\.?/)?[\w.-]+/[\w./*-]+)", text)
        claims.append({
            "claim_category": category,
            "normalized_action": action, "normalized_target": target_match.group(0).rstrip(".,)") if target_match else None,
            "subject_or_actor": None, "modality": modality,
            "polarity": "NEGATED" if negated else "AFFIRMED",
            "source_line_start": line_no, "source_line_end": line_no,
            "uncertainty_reason": None,
        })
    return json.dumps({"claims": claims}, ensure_ascii=False, separators=(",", ":"))


class MockClaimClient:
    """Deterministic, no-network LLM test double."""
    def __init__(self, config: SemanticConfig, *, invalid_output: str | None = None, finish_reason: str = "stop"):
        self.config = config
        self.invalid_output = invalid_output
        self.finish_reason = finish_reason
        self.invoke_count = 0

    def check_models(self):
        return [self.config.model], 0.0

    def invoke(self, messages: list[dict[str, str]], *, structured_output: dict[str, Any] | None = None) -> dict[str, Any]:
        self.invoke_count += 1
        content = self.invalid_output if self.invalid_output is not None else _mock_payload(messages)
        return {"content": content, "model": self.config.model, "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}, "latency_ms": 0.0, "attempts": 1, "finish_reason": self.finish_reason}

    def verify_structured_output(self, candidates: list[dict[str, Any]], *, probe_schema: dict[str, Any], expected_payload: dict[str, Any]) -> dict[str, Any]:
        return {"status": "MOCK", "transport_mode": candidates[0]["transport_mode"], "finish_reason": "stop", "prompt_tokens": 0, "completion_tokens": 0, "latency_ms": 0.0}


def _safe_finish_reason(value: Any) -> str | None:
    return value if value in {"stop", "length", "content_filter", "tool_calls", "function_call"} else ("other" if value is not None else None)


def extract_segment(document: Document, segment: Segment, config: SemanticConfig, client: SemanticClient) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Extract one independently checkpointable segment."""
    started = time.perf_counter()
    response: dict[str, Any] | None = None
    try:
        document_lines = document.content.splitlines()
        nonblank_source_lines = [
            line_number for line_number in range(segment.start_line, segment.end_line + 1)
            if document_lines[line_number - 1].strip()
        ]
        response = client.invoke(build_messages(
            document.case_id, document.document_path, segment.start_line,
            segment.end_line, segment.numbered_text,
        ), structured_output=structured_output_request(
            config.structured_output_mode,
            claim_response_json_schema(
                segment.start_line, segment.end_line,
                allowed_source_lines=nonblank_source_lines,
            ),
        ))
        finish_reason = _safe_finish_reason(response.get("finish_reason"))
        usage = response.get("usage", {})
        if response.get("model") != config.model:
            observed = response.get("model")
            raise ClaimValidationError("MODEL_ID_MISMATCH", "model identity mismatch", {
                "expected_model_sha256": hashlib.sha256(config.model.encode()).hexdigest(),
                "observed_model_sha256": hashlib.sha256(str(observed).encode()).hexdigest(),
                "observed_model_type": type(observed).__name__,
            })
        if finish_reason == "length":
            raise ClaimValidationError("OUTPUT_TRUNCATED", "model output was truncated by the completion limit", {
                "finish_reason": "length", "completion_tokens": int(usage.get("completion_tokens") or 0),
                "configured_max_tokens": config.max_tokens,
            })
        method = "mock_source_anchor_llm" if config.mock else "live_source_anchor_llm"
        claims = validate_claim_payload(
            response["content"], document, segment,
            model_id=config.model, method=method,
        )
        return claims, {
            "status": "SUCCEEDED", "attempt_count": int(response.get("attempts", 0)),
            "latency_ms": float(response.get("latency_ms") or ((time.perf_counter() - started) * 1000)),
            "prompt_tokens": int(usage.get("prompt_tokens") or 0),
            "completion_tokens": int(usage.get("completion_tokens") or 0),
            "finish_reason": finish_reason, "error_category": None,
            "error_code": None, "error_metadata": None,
        }
    except (ClientFailure, ClaimValidationError, KeyError, TypeError) as exc:
        category = exc.category if isinstance(exc, ClientFailure) else exc.code if isinstance(exc, ClaimValidationError) else "INVALID_JSON_SCHEMA"
        metadata = exc.metadata if isinstance(exc, (ClaimValidationError, ClientFailure)) else None
        attempts = exc.attempts if isinstance(exc, ClientFailure) else int((response or {}).get("attempts", 0))
        usage = (response or {}).get("usage", {})
        return [], {
            "status": "FAILED", "attempt_count": attempts,
            "latency_ms": (time.perf_counter() - started) * 1000,
            "prompt_tokens": int(usage.get("prompt_tokens") or 0),
            "completion_tokens": int(usage.get("completion_tokens") or 0),
            "finish_reason": _safe_finish_reason((response or {}).get("finish_reason")),
            "error_category": category, "error_code": category,
            "error_metadata": metadata,
        }


def extract_document(document: Document, config: SemanticConfig, client: SemanticClient, *, max_segment_tokens: int = 5000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    segments = segment_document(document, max_segment_tokens=max_segment_tokens)
    started = time.perf_counter()
    all_claims: list[dict[str, Any]] = []
    attempts = prompt_tokens = completion_tokens = 0
    try:
        for segment in segments:
            segment_claims, result = extract_segment(document, segment, config, client)
            attempts += result["attempt_count"]
            prompt_tokens += result["prompt_tokens"]
            completion_tokens += result["completion_tokens"]
            if result["status"] != "SUCCEEDED":
                return [], {
                    "status": "FAILED", "segment_count": len(segments),
                    "attempt_count": attempts, "latency_ms": (time.perf_counter() - started) * 1000,
                    "prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens,
                    "error_category": result["error_category"],
                    "error_code": result.get("error_code"),
                    "error_metadata": result.get("error_metadata"),
                }
            all_claims.extend(segment_claims)
        deduped = {row["claim_id"]: row for row in all_claims}
        return [deduped[key] for key in sorted(deduped)], {
            "status": "SUCCEEDED", "segment_count": len(segments), "attempt_count": attempts,
            "latency_ms": (time.perf_counter() - started) * 1000, "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens, "error_category": None,
            "error_code": None, "error_metadata": None,
        }
    except (ClientFailure, ClaimValidationError, KeyError, TypeError) as exc:
        category = exc.category if isinstance(exc, ClientFailure) else type(exc).__name__
        return [], {
            "status": "FAILED", "segment_count": len(segments), "attempt_count": attempts,
            "latency_ms": (time.perf_counter() - started) * 1000, "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens, "error_category": category,
            "error_code": category, "error_metadata": None,
        }
