"""Versioned constrained-decoding contract for SEM2 model responses."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from .contracts import CLAIM_CATEGORIES, MODALITIES, POLARITIES


STRUCTURED_OUTPUT_VERSION = "sem2_nonblank_source_anchor_structured_output_v4"
STRUCTURED_OUTPUT_MODES = frozenset({
    "guided_json_vllm", "structured_outputs_vllm", "response_format_json_schema",
})
STRUCTURED_OUTPUT_NAME = "sem2_grounded_claims"


def claim_response_json_schema(
    start_line: int = 1,
    end_line: int | None = None,
    allowed_source_lines: list[int] | None = None,
) -> dict[str, Any]:
    """Return the strict JSON Schema supplied to vLLM for every SEM2 request."""
    nullable_text = {"anyOf": [{"type": "string"}, {"type": "null"}]}
    claim_properties: dict[str, Any] = {
        "claim_category": {"type": "string", "enum": sorted(CLAIM_CATEGORIES)},
        "normalized_action": {"type": "string", "minLength": 1},
        "normalized_target": nullable_text,
        "subject_or_actor": nullable_text,
        "modality": {"type": "string", "enum": sorted(MODALITIES)},
        "polarity": {"type": "string", "enum": sorted(POLARITIES)},
        "source_line_start": {"type": "integer", "minimum": start_line},
        "source_line_end": {"type": "integer", "minimum": start_line},
        "uncertainty_reason": nullable_text,
    }
    if end_line is not None:
        claim_properties["source_line_start"]["maximum"] = end_line
        claim_properties["source_line_end"]["maximum"] = end_line
    if allowed_source_lines is not None:
        allowed = sorted(set(allowed_source_lines))
        if not allowed:
            raise ValueError("structured claim schema requires at least one nonblank source line")
        claim_properties["source_line_start"]["enum"] = allowed
        claim_properties["source_line_end"]["enum"] = allowed
    return {
        "type": "object",
        "properties": {
            "claims": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": claim_properties,
                    "required": list(claim_properties),
                    "additionalProperties": False,
                },
            },
        },
        "required": ["claims"],
        "additionalProperties": False,
    }


def claim_response_schema_sha256() -> str:
    encoded = json.dumps(claim_response_json_schema(), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def structured_output_request(mode: str, schema: dict[str, Any] | None = None) -> dict[str, Any]:
    if mode not in STRUCTURED_OUTPUT_MODES:
        raise ValueError(f"unsupported structured-output mode: {mode}")
    return {"transport_mode": mode, "json_schema": schema or claim_response_json_schema()}


def structured_output_parameter(mode: str) -> str:
    if mode == "guided_json_vllm":
        return "guided_json"
    if mode == "structured_outputs_vllm":
        return "structured_outputs.json"
    if mode == "response_format_json_schema":
        return "response_format.json_schema"
    raise ValueError(f"unsupported structured-output mode: {mode}")


def probe_json_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {"probe": {"type": "string", "enum": ["ok"]}},
        "required": ["probe"],
        "additionalProperties": False,
    }


def probe_expected_payload() -> dict[str, str]:
    return {"probe": "ok"}


def structured_output_identity(mode: str) -> dict[str, str]:
    return {
        "version": STRUCTURED_OUTPUT_VERSION,
        "transport_mode": mode,
        "parameter": structured_output_parameter(mode),
        "json_schema_sha256": claim_response_schema_sha256(),
    }
