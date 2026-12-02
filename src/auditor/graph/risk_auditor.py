"""Bounded structured assessment of abstract static evidence packets."""
from __future__ import annotations

import hashlib
import json
import time
from collections import defaultdict
from pathlib import Path

from .canonical import _sha
from .contracts import canonical_json, versioned_stable_id
from .risk_auditor_prompt_v1 import SYSTEM, VERSION
from .risk_search import DATA_FILES, PACKET_SCHEMA, SearchConfig, _write_json, _write_jsonl, search_graph

ASSESSMENT = "static_risk_assessment_v1"
QUESTIONS = {
    "REVIEW_DATA_BOUNDARY": "Does the documented data-handling scope cover the statically referenced operation?",
    "REVIEW_EXECUTION_BOUNDARY": "Is the relationship supported by the static evidence available for defensive review?",
    "REVIEW_DECLARED_SCOPE": "Does the supplied declaration cover this operation category?",
    "REVIEW_MISSING_EVIDENCE": "Which missing evidence prevents a stronger static assessment?",
    "REVIEW_POLICY_AVAILABILITY": "Which trusted policy would be needed to assess authorization?",
}
PRIORITIES = ("LOW", "MEDIUM", "HIGH")
CONFIDENCE = ("LOW", "MEDIUM")


def response_schema(packets):
    fields = {
        "candidate_ids": {"type": "array", "minItems": 1, "items": {
            "type": "string", "enum": [p["candidate_id"] for p in packets]}},
        "supporting_evidence_refs": {"type": "array", "minItems": 1, "items": {
            "type": "string", "enum": sorted({ref for p in packets for ref in p["evidence_refs"][:8]})}},
        "question_code": {"type": "string", "enum": list(QUESTIONS)},
        "risk_priority": {"type": "string", "enum": list(PRIORITIES)},
        "confidence_level": {"type": "string", "enum": list(CONFIDENCE)},
    }
    return {"type": "object", "additionalProperties": False, "required": ["hypotheses"], "properties": {
        "hypotheses": {"type": "array", "maxItems": len(packets), "items": {
            "type": "object", "additionalProperties": False, "required": list(fields), "properties": fields}}
    }}


def abstract_packet(packet):
    status = packet["analysis_status"]
    return {
        "candidate_id": packet["candidate_id"], "pattern": packet["pattern"],
        "candidate_kind": packet["candidate_kind"],
        "analysis_status": status if status in {"STATICALLY_SUPPORTED", "POSSIBLE_BUT_UNRESOLVED"} else "STATIC_SIGNAL",
        "operation_type": packet["operation_type"], "evidence_refs": packet["evidence_refs"][:8],
        "semantic_context_present": bool(packet["semantic_context"]),
        "grounded_ioc_context_present": bool(packet["ioc_context"]),
        "missing_evidence": packet["missing_evidence"], "authorization_status": "UNKNOWN",
    }


def validate_response(content, packets):
    def unique_object(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON keys")
        return result

    payload = json.loads(content, object_pairs_hook=unique_object)
    if (not isinstance(payload, dict) or set(payload) != {"hypotheses"}
            or not isinstance(payload["hypotheses"], list) or len(payload["hypotheses"]) > len(packets)):
        raise ValueError("invalid response envelope")
    if not packets:
        return []
    by_id = {p["candidate_id"]: p for p in packets}
    case_id = packets[0]["case_id"]
    if any(p["case_id"] != case_id for p in packets):
        raise ValueError("cross-case evidence")
    out = {}
    expected = set(response_schema(packets)["properties"]["hypotheses"]["items"]["required"])
    for item in payload["hypotheses"]:
        if not isinstance(item, dict) or set(item) != expected:
            raise ValueError("unexpected hypothesis fields")
        for key in ("candidate_ids", "supporting_evidence_refs"):
            if (not isinstance(item[key], list) or not item[key] or
                    not all(isinstance(value, str) for value in item[key]) or len(set(item[key])) != len(item[key])):
                raise ValueError("invalid reference list")
        if (item["question_code"] not in tuple(QUESTIONS) or item["risk_priority"] not in PRIORITIES
                or item["confidence_level"] not in CONFIDENCE):
            raise ValueError("invalid assessment enum")
        if set(item["candidate_ids"]) - by_id.keys():
            raise ValueError("unknown candidate")
        selected = [by_id[key] for key in sorted(item["candidate_ids"])]
        refs = set(item["supporting_evidence_refs"])
        linked = [set(p["evidence_refs"][:8]) for p in selected]
        if refs - set().union(*linked) or any(not (refs & allowed) for allowed in linked):
            raise ValueError("unsupported evidence reference")
        key = versioned_stable_id(
            ASSESSMENT, "hypothesis", case_id=case_id, question=item["question_code"],
            candidates=sorted(item["candidate_ids"]), refs=sorted(refs),
        )
        if key in out:
            raise ValueError("duplicate hypothesis")
        out[key] = {
            **item, "candidate_ids": sorted(item["candidate_ids"]), "supporting_evidence_refs": sorted(refs),
            "hypothesis_id": key, "case_id": case_id, "schema_version": ASSESSMENT,
            "risk_category": sorted({p["pattern"] for p in selected}),
            "summary": QUESTIONS[item["question_code"]],
            "evidence_status": [abstract_packet(p)["analysis_status"] for p in selected],
            "authorization_status": "UNKNOWN", "verification_question": QUESTIONS[item["question_code"]],
            "contradicting_evidence_refs": [], "trigger_candidates": [], "execution_target_candidates": [],
            "required_context_candidates": [], "observable_signals": [],
            "missing_evidence": sorted({value for p in selected for value in p["missing_evidence"]}),
            "uncertainty_flags": sorted({value for p in selected for value in p["uncertainty_flags"]}),
        }
    return [out[key] for key in sorted(out)]


def mock_invoke(messages, *, structured_output):
    data = json.loads(messages[1]["content"])
    row = data[0]
    return {"content": json.dumps({"hypotheses": [{
        "candidate_ids": [row["candidate_id"]], "supporting_evidence_refs": row["evidence_refs"][:1],
        "question_code": "REVIEW_MISSING_EVIDENCE", "risk_priority": "LOW", "confidence_level": "LOW",
    }]}), "usage": {}, "attempts": 1}


def audit_case(packets, invoke, transport_mode):
    if not packets:
        return [], {"case_id": None, "status": "SKIPPED_EMPTY", "error_category": None,
                    "calls": 0, "retries": 0, "input_tokens": None, "output_tokens": None, "latency_ms": 0}
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": canonical_json([abstract_packet(p) for p in packets])}]
    start = time.perf_counter()
    response = {}
    rows = []
    attempts = 1
    try:
        response = invoke(messages, structured_output={
            "transport_mode": transport_mode, "json_schema": response_schema(packets),
        })
        attempts = response.get("attempts", 1)
        if response.get("finish_reason") == "length" or len(response["content"]) > 128_000:
            raise ValueError("response truncated or oversized")
        rows = validate_response(response["content"], packets)
        status, error = "PASS", None
    except (TypeError, ValueError, KeyError) as exc:
        status, error = "FAIL", type(exc).__name__
    except Exception as exc:
        status, error = "FAIL", type(exc).__name__
        attempts = getattr(exc, "attempts", 1)
    usage = response.get("usage") or {}
    return rows, {
        "case_id": packets[0]["case_id"], "status": status, "error_category": error,
        "calls": attempts, "retries": max(0, attempts - 1),
        "input_tokens": usage.get("prompt_tokens"), "output_tokens": usage.get("completion_tokens"),
        "latency_ms": (time.perf_counter() - start) * 1000,
    }


def audit_search(graph_dir: Path, search_dir: Path, output_dir: Path, *, case_id=None,
                 mock=False, local_url=None, model=None, max_tokens=512, transport_mode="response_format_json_schema"):
    if output_dir.resolve().is_relative_to(graph_dir.resolve()) or output_dir.resolve().is_relative_to(search_dir.resolve()):
        raise ValueError("audit output must be outside graph and search artifacts")
    manifest = json.loads((search_dir / "search_manifest.json").read_text(encoding="utf-8"))
    if manifest["graph_manifest_sha256"] != _sha(graph_dir / "graph_manifest.json"):
        raise ValueError("search manifest graph mismatch")
    for name in (*DATA_FILES, "search_validation.json"):
        if manifest["artifacts"].get(name) != _sha(search_dir / name):
            raise ValueError(f"search artifact hash mismatch: {name}")
    config = dict(manifest["configuration"])
    config["patterns"] = tuple(config["patterns"])
    search_graph(graph_dir, search_dir, SearchConfig(**config), case_id=manifest["case_id"], validate_only=True)
    if case_id is not None and case_id not in json.loads((search_dir / "search_validation.json").read_text(encoding="utf-8"))["cases"]:
        raise ValueError("case not present in search output")
    grouped = defaultdict(list)
    with (search_dir / "candidate_evidence_packets.jsonl").open(encoding="utf-8") as saved:
        for line in saved:
            row = json.loads(line)
            if row["schema_version"] != PACKET_SCHEMA:
                raise ValueError("invalid packet schema")
            if not case_id or row["case_id"] == case_id:
                grouped[row["case_id"]].append(row)
    invoke = mock_invoke if mock else None
    if local_url:
        from urllib.parse import urlparse

        url = urlparse(local_url)
        if (mock or not case_id or not model or not 1 <= max_tokens <= 2048 or
                url.scheme != "http" or url.hostname not in {"127.0.0.1", "::1"} or
                url.username is not None or url.query or url.fragment):
            raise ValueError("live audit requires a loopback URL, explicit model and single case")
        from ..semantic.config import SemanticConfig
        from ..semantic.llm_client import OpenAICompatibleClient

        invoke = OpenAICompatibleClient(SemanticConfig(
            base_url=local_url, api_key="local", model=model, max_tokens=max_tokens, max_retries=1,
        )).invoke
    output_dir.mkdir(parents=True, exist_ok=False)
    rows, events = [], []
    if invoke:
        for key in sorted(grouped):
            result, event = audit_case(grouped[key][:20], invoke, transport_mode)
            rows.extend(result)
            events.append(event)
    _write_jsonl(output_dir / "static_risk_assessment.jsonl", rows)
    _write_jsonl(output_dir / "audit_events.jsonl", events)
    summary = {
        "status": "FAIL" if any(event["status"] == "FAIL" for event in events) else "PASS",
        "mode": "mock" if mock else "local" if local_url else "dry_run",
        "packet_cases": len(grouped), "candidate_count": sum(map(len, grouped.values())),
        "omitted_by_model_packet_limit": sum(max(0, len(packets) - 20) for packets in grouped.values()),
        "hypothesis_count": len(rows), "calls": sum(event["calls"] for event in events),
        "model": "deterministic_mock" if mock else model, "prompt_version": VERSION,
        "prompt_sha256": hashlib.sha256(SYSTEM.encode()).hexdigest(),
        "inference": {"temperature": 0, "max_output_tokens": max_tokens, "transport_mode": transport_mode},
        "missing_token_usage_calls": sum(event["calls"] for event in events
                                         if event["input_tokens"] is None or event["output_tokens"] is None),
        "search_manifest_sha256": _sha(search_dir / "search_manifest.json"),
    }
    _write_json(output_dir / "audit_manifest.json", summary)
    return summary
