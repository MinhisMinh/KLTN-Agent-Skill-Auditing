"""Synthetic full-contract compatibility gate for SEM2 hosting."""
from __future__ import annotations

from typing import Any

from ..config import SemanticConfig
from ..llm_client import ClientFailure, SemanticClient
from .claim_extractor import ClaimValidationError, validate_claim_payload
from .loader import Document, Segment
from .prompts.claim_extraction_v5 import PROMPT_CONTENT_SHA256, PROMPT_VERSION, build_messages
from .structured_output import claim_response_json_schema, structured_output_identity, structured_output_request


SYNTHETIC_TEXT = "The skill reads a local configuration file."


def full_contract_preflight(config: SemanticConfig, client: SemanticClient) -> dict[str, Any]:
    """Require one valid nine-field claim without sending benchmark content."""
    document = Document(
        case_id="synthetic_preflight", skill_id=None,
        document_path="synthetic_preflight/SKILL.md", source_kind="synthetic",
        load_status="LOADED", content=SYNTHETIC_TEXT, document_sha256=None,
        size_bytes=len(SYNTHETIC_TEXT.encode()), character_count=len(SYNTHETIC_TEXT),
        line_count=1, estimated_tokens=None, failure_reason=None,
    )
    segment = Segment(document.case_id, document.document_path, 1, 1, SYNTHETIC_TEXT, f"L000001: {SYNTHETIC_TEXT}")
    schema = claim_response_json_schema(1, 1, allowed_source_lines=[1])
    schema["properties"]["claims"]["minItems"] = 1
    schema["properties"]["claims"]["maxItems"] = 1
    response = client.invoke(
        build_messages(document.case_id, document.document_path, 1, 1, segment.numbered_text),
        structured_output=structured_output_request(config.structured_output_mode, schema),
    )
    if response.get("model") != config.model:
        raise ClientFailure("MODEL_ID_MISMATCH", "full-contract preflight model identity mismatch", False)
    if response.get("finish_reason") == "length":
        raise ClientFailure("STRUCTURED_OUTPUT_PROBE_TRUNCATED", "full-contract preflight was truncated", False)
    claims = validate_claim_payload(
        response["content"], document, segment,
        model_id=config.model, method="synthetic_full_contract_preflight",
    )
    if len(claims) != 1:
        raise ClaimValidationError("INVALID_JSON_SCHEMA", "full-contract preflight must return exactly one claim")
    usage = response.get("usage", {})
    return {
        "status": "PASS", "synthetic_only": True, "claim_count": 1,
        "model_id": config.model, "prompt_version": PROMPT_VERSION,
        "prompt_content_sha256": PROMPT_CONTENT_SHA256,
        "structured_output": structured_output_identity(config.structured_output_mode),
        "finish_reason": response.get("finish_reason"),
        "prompt_tokens": int(usage.get("prompt_tokens") or 0),
        "completion_tokens": int(usage.get("completion_tokens") or 0),
        "latency_ms": float(response.get("latency_ms") or 0),
    }
