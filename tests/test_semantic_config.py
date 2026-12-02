from __future__ import annotations

import unittest

from auditor.semantic.config import ConfigError, DEFAULT_MODEL, load_config, normalize_base_url


class SemanticConfigTests(unittest.TestCase):
    def test_mock_needs_no_credentials(self):
        config = load_config({}, mock=True)
        self.assertEqual(config.model, DEFAULT_MODEL)
        self.assertEqual(config.api_key, "")

    def test_live_missing_url_rejected(self):
        with self.assertRaises(ConfigError):
            load_config({"KAGGLE_LLM_API_KEY": "realistic-key-value"})

    def test_live_placeholder_key_rejected(self):
        with self.assertRaises(ConfigError):
            load_config({"KAGGLE_LLM_BASE_URL": "https://host.example/v1", "KAGGLE_LLM_API_KEY": "replace-me"})

    def test_only_https_allowed(self):
        with self.assertRaises(ConfigError):
            normalize_base_url("http://host.example/v1")

    def test_url_normalized_once(self):
        self.assertEqual(normalize_base_url("https://host.example/v1/v1/"), "https://host.example/v1")

    def test_numeric_bounds(self):
        with self.assertRaises(ConfigError):
            load_config({"SEMANTIC_LLM_MAX_RETRIES": "-1"}, mock=True)

    def test_tracing_requires_key(self):
        with self.assertRaises(ConfigError):
            load_config({"LANGSMITH_TRACING": "true", "LANGSMITH_API_KEY": "replace-me"}, mock=True)

    def test_public_config_has_no_secrets_or_endpoint(self):
        public = load_config({}, mock=True).public_dict()
        self.assertNotIn("api_key", public)
        self.assertNotIn("base_url", public)
