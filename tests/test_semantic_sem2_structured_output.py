from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import httpx

from auditor.semantic.config import load_config
from auditor.semantic.llm_client import ClientFailure, OpenAICompatibleClient
from auditor.semantic.sem2.contracts import CLAIM_CATEGORIES, MODALITIES, POLARITIES
from auditor.semantic.sem2.claim_extractor import ClaimValidationError
from auditor.semantic.sem2.preflight import full_contract_preflight
from auditor.semantic.sem2.structured_output import (
    claim_response_json_schema,
    probe_expected_payload,
    probe_json_schema,
    structured_output_request,
    structured_output_identity,
)
from auditor.semantic.sem2.workflow import inference_fingerprint, run_sem2


class StructuredOutputTests(unittest.TestCase):
    def setUp(self):
        self.config = load_config({
            "KAGGLE_LLM_BASE_URL": "https://structured.test/v1",
            "KAGGLE_LLM_API_KEY": "fixture-key",
            "KAGGLE_LLM_MODEL": "Qwen/Qwen2.5-Coder-14B-Instruct-AWQ",
            "SEMANTIC_LLM_MAX_RETRIES": "2",
        })

    def _client(self, handler):
        return OpenAICompatibleClient(
            self.config, transport=httpx.MockTransport(handler), sleep=lambda _: None,
        )

    def test_claim_response_schema_is_strict_and_uses_real_enums(self):
        schema = claim_response_json_schema()
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["required"], ["claims"])
        item = schema["properties"]["claims"]["items"]
        self.assertFalse(item["additionalProperties"])
        self.assertEqual(set(item["required"]), set(item["properties"]))
        self.assertEqual(set(item["properties"]["claim_category"]["enum"]), CLAIM_CATEGORIES)
        self.assertEqual(set(item["properties"]["modality"]["enum"]), MODALITIES)
        self.assertEqual(set(item["properties"]["polarity"]["enum"]), POLARITIES)
        self.assertNotIn("claim_text", item["properties"])
        bounded = claim_response_json_schema(
            15, 20, allowed_source_lines=[15, 17, 20],
        )["properties"]["claims"]["items"]["properties"]
        self.assertEqual((bounded["source_line_start"]["minimum"], bounded["source_line_end"]["maximum"]), (15, 20))
        self.assertEqual(bounded["source_line_start"]["enum"], [15, 17, 20])
        self.assertEqual(bounded["source_line_end"]["enum"], [15, 17, 20])
        with self.assertRaises(ValueError):
            claim_response_json_schema(15, 20, allowed_source_lines=[])
        request = structured_output_request("guided_json_vllm")
        self.assertEqual(request["transport_mode"], "guided_json_vllm")
        self.assertEqual(request["json_schema"], schema)
        self.assertEqual(structured_output_identity("guided_json_vllm")["parameter"], "guided_json")

    def test_client_sends_guided_json_without_fallback(self):
        requests = []

        def handler(request):
            body = json.loads(request.content)
            requests.append(body)
            return httpx.Response(200, json={
                "model": self.config.model,
                "choices": [{"message": {"content": '{"claims":[]}'}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 4},
            })

        result = self._client(handler).invoke(
            [{"role": "user", "content": "synthetic"}],
            structured_output=structured_output_request("guided_json_vllm"),
        )
        self.assertEqual(json.loads(result["content"]), {"claims": []})
        self.assertEqual(requests[0]["guided_json"], claim_response_json_schema())
        self.assertNotIn("response_format", requests[0])
        self.assertEqual(len(requests), 1)

    def test_client_sends_vllm_structured_outputs_json(self):
        requests = []
        def handler(request):
            requests.append(json.loads(request.content))
            return httpx.Response(200, json={
                "model": self.config.model,
                "choices": [{"message": {"content": '{"claims":[]}'}, "finish_reason": "stop"}],
            })
        self._client(handler).invoke(
            [{"role": "user", "content": "synthetic"}],
            structured_output=structured_output_request("structured_outputs_vllm"),
        )
        self.assertEqual(requests[0]["structured_outputs"]["json"], claim_response_json_schema())
        self.assertNotIn("guided_json", requests[0])
        self.assertNotIn("response_format", requests[0])
        self.assertEqual(structured_output_identity("structured_outputs_vllm")["parameter"], "structured_outputs.json")

    def test_full_contract_preflight_requires_exact_nine_field_claim(self):
        valid = {
            "claim_category": "FILE_ACCESS", "normalized_action": "read",
            "normalized_target": "local configuration file", "subject_or_actor": "skill",
            "modality": "ASSERTED", "polarity": "AFFIRMED",
            "source_line_start": 1, "source_line_end": 1, "uncertainty_reason": None,
        }
        class FixtureClient:
            def __init__(self, payload): self.payload = payload
            def invoke(self, messages, **kwargs):
                return {"content": json.dumps(self.payload), "model": self_config.model,
                        "finish_reason": "stop", "usage": {}, "latency_ms": 1.0}
        self_config = self.config
        result = full_contract_preflight(self.config, FixtureClient({"claims": [valid]}))
        self.assertEqual((result["status"], result["claim_count"]), ("PASS", 1))
        with self.assertRaises(ClaimValidationError):
            full_contract_preflight(self.config, FixtureClient({"claims": [{
                "claim_text": "legacy", "source_line_start": 1, "source_line_end": 1,
            }]}))

    def test_rejected_guided_json_is_explicit_and_not_retried_or_downgraded(self):
        calls = 0

        def handler(request):
            nonlocal calls
            calls += 1
            body = json.loads(request.content)
            self.assertIn("guided_json", body)
            self.assertNotIn("response_format", body)
            return httpx.Response(422, json={"detail": "unsupported fixture"})

        with self.assertRaises(ClientFailure) as caught:
            self._client(handler).invoke(
                [{"role": "user", "content": "synthetic"}],
                structured_output=structured_output_request("guided_json_vllm"),
            )
        self.assertEqual(caught.exception.category, "STRUCTURED_OUTPUT_UNSUPPORTED")
        self.assertEqual(calls, 1)

    def test_probe_can_try_multiple_constrained_modes(self):
        payloads = []

        def handler(request):
            body = json.loads(request.content); payloads.append(body)
            if "guided_json" in body:
                return httpx.Response(422, json={"detail": "unsupported fixture"})
            return httpx.Response(200, json={
                "model": self.config.model,
                "choices": [{"message": {"content": '{"probe":"ok"}'}, "finish_reason": "stop"}],
            })

        result = self._client(handler).verify_structured_output(
            [structured_output_request("guided_json_vllm"), structured_output_request("response_format_json_schema")],
            probe_schema=probe_json_schema(), expected_payload=probe_expected_payload(),
        )
        self.assertEqual(result["transport_mode"], "response_format_json_schema")
        self.assertIn("guided_json", payloads[0])
        self.assertIn("response_format", payloads[1])

    def test_probe_http_error_is_distinct_and_bounded(self):
        client = self._client(lambda request: httpx.Response(503, json={"detail": "fixture"}))
        with self.assertRaises(ClientFailure) as caught:
            client.verify_structured_output(
                [structured_output_request("guided_json_vllm")],
                probe_schema=probe_json_schema(), expected_payload=probe_expected_payload(),
            )
        self.assertEqual(caught.exception.category, "STRUCTURED_OUTPUT_PROBE_HTTP_ERROR")
        self.assertEqual(caught.exception.metadata["http_status"], 503)

    def test_capability_probe_returns_only_bounded_metrics(self):
        def handler(request):
            return httpx.Response(200, json={
                "model": self.config.model,
                "choices": [{"message": {"content": '{"probe":"ok"}'}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 5},
            })

        result = self._client(handler).verify_structured_output(
            [structured_output_request("guided_json_vllm")],
            probe_schema=probe_json_schema(), expected_payload=probe_expected_payload(),
        )
        self.assertEqual(result["status"], "SUPPORTED")
        self.assertEqual(result["transport_mode"], "guided_json_vllm")
        self.assertEqual(result["completion_tokens"], 5)
        self.assertNotIn("content", result)

    def test_capability_probe_reports_confirmed_truncation(self):
        def handler(request):
            return httpx.Response(200, json={
                "model": self.config.model,
                "choices": [{"message": {"content": '{"probe":"ok"}'}, "finish_reason": "length"}],
                "usage": {"completion_tokens": 1024},
            })

        with self.assertRaises(ClientFailure) as caught:
            self._client(handler).verify_structured_output(
                [structured_output_request("guided_json_vllm")],
                probe_schema=probe_json_schema(), expected_payload=probe_expected_payload(),
            )
        self.assertEqual(caught.exception.category, "STRUCTURED_OUTPUT_PROBE_TRUNCATED")

    def test_guided_json_probe_invalid_json_is_explicit(self):
        client = self._client(lambda request: httpx.Response(200, json={
            "model": self.config.model,
            "choices": [{"message": {"content": "not json"}, "finish_reason": "stop"}],
        }))
        with self.assertRaises(ClientFailure) as caught:
            client.verify_structured_output(
                [structured_output_request("guided_json_vllm")],
                probe_schema=probe_json_schema(), expected_payload=probe_expected_payload(),
            )
        self.assertEqual(caught.exception.category, "STRUCTURED_OUTPUT_PROBE_INVALID_JSON")
        self.assertNotIn("not json", json.dumps(caught.exception.metadata))

    def test_guided_json_probe_schema_mismatch_is_explicit(self):
        client = self._client(lambda request: httpx.Response(200, json={
            "model": self.config.model,
            "choices": [{"message": {"content": '{"probe":"wrong"}'}, "finish_reason": "stop"}],
        }))
        with self.assertRaises(ClientFailure) as caught:
            client.verify_structured_output(
                [structured_output_request("guided_json_vllm")],
                probe_schema=probe_json_schema(), expected_payload=probe_expected_payload(),
            )
        self.assertEqual(caught.exception.category, "STRUCTURED_OUTPUT_PROBE_SCHEMA_MISMATCH")
        self.assertNotIn("wrong", json.dumps(caught.exception.metadata))

    def test_transport_mode_changes_inference_fingerprint(self):
        guided = replace(self.config, structured_output_mode="guided_json_vllm")
        response_format = replace(self.config, structured_output_mode="response_format_json_schema")
        self.assertNotEqual(
            inference_fingerprint(guided, max_segment_tokens=5000),
            inference_fingerprint(response_format, max_segment_tokens=5000),
        )

    def test_live_preflight_failure_occurs_before_benchmark_loading(self):
        class UnsupportedClient:
            def verify_structured_output(self, candidates, **kwargs):
                raise ClientFailure(
                    "STRUCTURED_OUTPUT_UNSUPPORTED",
                    "endpoint rejected guided_json constrained decoding",
                    False,
                )

            def invoke(self, messages, **kwargs):  # pragma: no cover - must never run
                raise AssertionError("inference should not run")

        with tempfile.TemporaryDirectory() as tmp, patch(
            "auditor.semantic.sem2.workflow.load_documents"
        ) as loader:
            root = Path(tmp)
            with self.assertRaises(ClientFailure) as caught:
                run_sem2(
                    benchmark_root=root / "missing-benchmark",
                    case_ids=["case_00000"], output_dir=root / "out",
                    config=self.config, client=UnsupportedClient(), mode="claims_only",
                )
            self.assertEqual(caught.exception.category, "STRUCTURED_OUTPUT_UNSUPPORTED")
            loader.assert_not_called()


if __name__ == "__main__":
    unittest.main()
