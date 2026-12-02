"""Environment-backed configuration with secret-safe validation."""
from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Mapping
from urllib.parse import urlsplit, urlunsplit


DEFAULT_MODEL = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
DEFAULT_PROJECT = "kltn-semantic-alignment-v1"
DEFAULT_STRUCTURED_OUTPUT_MODE = "guided_json_vllm"
STRUCTURED_OUTPUT_MODES = frozenset({
    "guided_json_vllm", "structured_outputs_vllm", "response_format_json_schema",
})
PLACEHOLDERS = frozenset({"", "replace-me", "changeme", "example", "your-api-key"})


class ConfigError(ValueError):
    """A safe, user-correctable configuration error."""


def _integer(env: Mapping[str, str], name: str, default: int, minimum: int) -> int:
    try:
        value = int(env.get(name, str(default)))
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    return value


def _number(env: Mapping[str, str], name: str, default: float, minimum: float) -> float:
    try:
        value = float(env.get(name, str(default)))
    except ValueError as exc:
        raise ConfigError(f"{name} must be numeric") from exc
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    return value


def normalize_base_url(value: str) -> str:
    raw = value.strip().rstrip("/")
    parsed = urlsplit(raw)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ConfigError("KAGGLE_LLM_BASE_URL must be an HTTPS URL without embedded credentials")
    path = parsed.path.rstrip("/")
    while path.endswith("/v1/v1"):
        path = path[:-3]
    if not path.endswith("/v1"):
        path = f"{path}/v1"
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def _enabled(value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off", ""}:
        return False
    raise ConfigError("LANGSMITH_TRACING must be true or false")


@dataclass(frozen=True)
class SemanticConfig:
    base_url: str
    api_key: str
    model: str = DEFAULT_MODEL
    temperature: float = 0.0
    max_tokens: int = 1024
    timeout_seconds: float = 120.0
    max_retries: int = 2
    max_concurrency: int = 1
    structured_output_mode: str = DEFAULT_STRUCTURED_OUTPUT_MODE
    tracing_enabled: bool = False
    langsmith_api_key: str = ""
    langsmith_project: str = DEFAULT_PROJECT
    mock: bool = False

    def public_dict(self) -> dict[str, object]:
        """Return only non-secret, non-endpoint configuration."""
        return {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "timeout_seconds": self.timeout_seconds,
            "max_retries": self.max_retries,
            "max_concurrency": self.max_concurrency,
            "structured_output_mode": self.structured_output_mode,
            "tracing_enabled": self.tracing_enabled,
            "langsmith_project": self.langsmith_project,
            "mock": self.mock,
        }


def load_config(env: Mapping[str, str] | None = None, *, mock: bool = False) -> SemanticConfig:
    values = os.environ if env is None else env
    model = values.get("KAGGLE_LLM_MODEL", DEFAULT_MODEL).strip()
    if not model:
        raise ConfigError("KAGGLE_LLM_MODEL must not be empty")
    tracing = _enabled(values.get("LANGSMITH_TRACING", "false"))
    base_raw = values.get("KAGGLE_LLM_BASE_URL", "")
    api_key = values.get("KAGGLE_LLM_API_KEY", "").strip()
    langsmith_key = values.get("LANGSMITH_API_KEY", "").strip()
    structured_output_mode = values.get(
        "SEMANTIC_STRUCTURED_OUTPUT_MODE", DEFAULT_STRUCTURED_OUTPUT_MODE,
    ).strip()
    if structured_output_mode not in STRUCTURED_OUTPUT_MODES:
        raise ConfigError(
            "SEMANTIC_STRUCTURED_OUTPUT_MODE must be guided_json_vllm, structured_outputs_vllm, or response_format_json_schema"
        )
    if mock:
        base_url = normalize_base_url(base_raw) if base_raw and base_raw not in PLACEHOLDERS else "https://mock.invalid/v1"
        api_key = api_key if api_key not in PLACEHOLDERS else ""
    else:
        if not base_raw or "example.ngrok" in base_raw.lower() or base_raw.lower() in PLACEHOLDERS:
            raise ConfigError("KAGGLE_LLM_BASE_URL is missing or is a placeholder")
        if api_key.lower() in PLACEHOLDERS:
            raise ConfigError("KAGGLE_LLM_API_KEY is missing or is a placeholder")
        base_url = normalize_base_url(base_raw)
    if tracing and langsmith_key.lower() in PLACEHOLDERS:
        raise ConfigError("LANGSMITH_API_KEY is required when LANGSMITH_TRACING=true")
    return SemanticConfig(
        base_url=base_url,
        api_key=api_key,
        model=model,
        temperature=_number(values, "SEMANTIC_LLM_TEMPERATURE", 0.0, 0.0),
        max_tokens=_integer(values, "SEMANTIC_LLM_MAX_TOKENS", 1024, 1),
        timeout_seconds=_number(values, "SEMANTIC_LLM_TIMEOUT_SECONDS", 120.0, 0.1),
        max_retries=_integer(values, "SEMANTIC_LLM_MAX_RETRIES", 2, 0),
        max_concurrency=_integer(values, "SEMANTIC_LLM_MAX_CONCURRENCY", 1, 1),
        structured_output_mode=structured_output_mode,
        tracing_enabled=tracing,
        langsmith_api_key=langsmith_key,
        langsmith_project=values.get("LANGSMITH_PROJECT", DEFAULT_PROJECT).strip() or DEFAULT_PROJECT,
        mock=mock,
    )
