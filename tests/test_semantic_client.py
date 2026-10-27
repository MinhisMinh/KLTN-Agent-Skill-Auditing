from __future__ import annotations

import unittest

import httpx

from auditor.semantic.config import load_config
from auditor.semantic.llm_client import ClientFailure, MockSemanticClient, OpenAICompatibleClient


class SemanticClientTests(unittest.TestCase):
    def setUp(self):
        self.config = load_config({"SEMANTIC_LLM_MAX_RETRIES": "2"}, mock=True)

    def _client(self, handler):
        return OpenAICompatibleClient(self.config, transport=httpx.MockTransport(handler), sleep=lambda _: None)

    def test_models_success(self):
        client = self._client(lambda request: httpx.Response(200, json={"data": [{"id": self.config.model}]}))
        self.assertEqual(client.check_models()[0], [self.config.model])

    def test_chat_success_and_usage(self):
        def handler(request):
            return httpx.Response(200, json={"model": self.config.model, "choices": [{"message": {"content": "ok"}, "finish_reason": "length"}], "usage": {"total_tokens": 3}})
        result = self._client(handler).invoke([{"role": "user", "content": "test"}])
        self.assertEqual(result["usage"]["total_tokens"], 3)
        self.assertEqual(result["finish_reason"], "length")

    def test_auth_not_retried(self):
        calls = 0
        def handler(request):
            nonlocal calls; calls += 1
            return httpx.Response(401, json={})
        with self.assertRaises(ClientFailure) as caught:
            self._client(handler).check_models()
        self.assertEqual((caught.exception.category, calls), ("authentication", 1))

    def test_server_failure_retried_bounded(self):
        calls = 0
        def handler(request):
            nonlocal calls; calls += 1
            return httpx.Response(503, json={})
        with self.assertRaises(ClientFailure):
            self._client(handler).check_models()
        self.assertEqual(calls, 3)

    def test_invalid_json_classified(self):
        client = self._client(lambda request: httpx.Response(200, text="not-json"))
        with self.assertRaises(ClientFailure) as caught:
            client.check_models()
        self.assertEqual(caught.exception.category, "invalid_json")

    def test_mock_failure_modes(self):
        for outcome, category in (("timeout", "timeout"), ("auth", "authentication"), ("unreachable", "unreachable"), ("model", "model_or_route")):
            with self.subTest(outcome=outcome), self.assertRaises(ClientFailure) as caught:
                MockSemanticClient(self.config, outcome).check_models()
            self.assertEqual(caught.exception.category, category)

    def test_empty_chat_response_rejected(self):
        client = self._client(lambda request: httpx.Response(200, json={"choices": []}))
        with self.assertRaises(ClientFailure) as caught:
            client.invoke([])
        self.assertEqual(caught.exception.category, "invalid_response")
