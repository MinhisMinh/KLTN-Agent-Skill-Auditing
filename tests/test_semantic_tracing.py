from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from auditor.semantic.config import load_config
from auditor.semantic.tracing import emit_metadata_trace


STATE = {
    "run_id": "11111111-1111-4111-8111-111111111111",
    "started_at_utc": "2026-10-24T00:00:00+00:00",
    "mock": True,
    "status": "succeeded",
    "attempt_count": 1,
}


class SemanticTracingTests(unittest.TestCase):
    def test_tracing_disabled_has_no_client(self):
        self.assertEqual(emit_metadata_trace(load_config({}, mock=True), STATE), "disabled")

    @patch("langsmith.Client")
    def test_enabled_trace_is_metadata_only(self, client_type):
        client = MagicMock(); client_type.return_value = client
        config = load_config({"LANGSMITH_TRACING": "true", "LANGSMITH_API_KEY": "synthetic-test-key"}, mock=True)
        self.assertEqual(emit_metadata_trace(config, STATE), "emitted_metadata_only")
        inputs = client.create_run.call_args.kwargs["inputs"]
        self.assertEqual(set(inputs), {"schema_version", "mock"})
        self.assertNotIn("prompt", repr(client.mock_calls).lower())

    @patch("langsmith.Client", side_effect=RuntimeError("offline"))
    def test_trace_failure_is_nonfatal(self, _client_type):
        config = load_config({"LANGSMITH_TRACING": "true", "LANGSMITH_API_KEY": "synthetic-test-key"}, mock=True)
        self.assertEqual(emit_metadata_trace(config, STATE), "failed_nonfatal")
