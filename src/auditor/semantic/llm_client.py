"""Bounded OpenAI-compatible client and deterministic offline mock."""
from __future__ import annotations

from dataclasses import dataclass
import json
import threading
import time
from typing import Any, Callable, Protocol

import httpx

from .config import SemanticConfig


@dataclass
class ClientFailure(Exception):
    category: str
    safe_message: str
    retryable: bool
    attempts: int = 1
    status_code: int | None = None
    metadata: dict[str, Any] | None = None

    def __str__(self) -> str:
        return self.safe_message


class SemanticClient(Protocol):
    def check_models(self) -> tuple[list[str], float]: ...
    def invoke(self, messages: list[dict[str, str]], *, structured_output: dict[str, Any] | None = None) -> dict[str, Any]: ...
    def verify_structured_output(self, candidates: list[dict[str, Any]], *, probe_schema: dict[str, Any], expected_payload: dict[str, Any]) -> dict[str, Any]: ...


def _classify_status(status: int) -> tuple[str, bool]:
    if status in {401, 403}:
        return "authentication", False
    if status == 404:
        return "model_or_route", False
    if status == 429:
        return "rate_limit", True
    if status >= 500:
        return "server", True
    return "request", False


class OpenAICompatibleClient:
    def __init__(
        self,
        config: SemanticConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.config = config
        self.sleep = sleep
        self._semaphore = threading.BoundedSemaphore(config.max_concurrency)
        self._client = httpx.Client(
            base_url=config.base_url.rstrip("/") + "/",
            headers={"Authorization": f"Bearer {config.api_key}"},
            timeout=config.timeout_seconds,
            transport=transport,
        )

    def _request(self, method: str, route: str, **kwargs: Any) -> tuple[dict[str, Any], float, int]:
        last: ClientFailure | None = None
        for attempt in range(1, self.config.max_retries + 2):
            started = time.perf_counter()
            try:
                with self._semaphore:
                    response = self._client.request(method, route, **kwargs)
                latency = (time.perf_counter() - started) * 1000
                if response.status_code >= 400:
                    category, retryable = _classify_status(response.status_code)
                    raise ClientFailure(category, f"endpoint returned HTTP {response.status_code}", retryable, attempt, response.status_code)
                try:
                    payload = response.json()
                except ValueError as exc:
                    raise ClientFailure("invalid_json", "endpoint returned invalid JSON", False, attempt) from exc
                if not isinstance(payload, dict):
                    raise ClientFailure("invalid_json", "endpoint returned a non-object JSON response", False, attempt)
                return payload, latency, attempt
            except httpx.TimeoutException:
                last = ClientFailure("timeout", "endpoint request timed out", True, attempt)
            except httpx.TransportError:
                last = ClientFailure("unreachable", "endpoint could not be reached", True, attempt)
            except ClientFailure as exc:
                last = exc
            if last is not None and (not last.retryable or attempt > self.config.max_retries):
                raise last
            self.sleep(min(0.25 * (2 ** (attempt - 1)), 2.0))
        raise last or ClientFailure("unknown", "request failed", False)

    def check_models(self) -> tuple[list[str], float]:
        payload, latency, _ = self._request("GET", "models")
        data = payload.get("data")
        if not isinstance(data, list):
            raise ClientFailure("invalid_response", "models response is missing data", False)
        models = [item.get("id") for item in data if isinstance(item, dict) and isinstance(item.get("id"), str)]
        return models, latency

    @staticmethod
    def _apply_structured_output(request: dict[str, Any], structured_output: dict[str, Any]) -> str:
        mode = structured_output.get("transport_mode")
        schema = structured_output.get("json_schema")
        if not isinstance(schema, dict):
            raise ClientFailure("STRUCTURED_OUTPUT_UNSUPPORTED", "structured-output JSON Schema is missing", False)
        if mode == "guided_json_vllm":
            request["guided_json"] = schema
        elif mode == "structured_outputs_vllm":
            request["structured_outputs"] = {"json": schema}
        elif mode == "response_format_json_schema":
            request["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "sem2_grounded_claims", "schema": schema},
            }
        else:
            raise ClientFailure("STRUCTURED_OUTPUT_UNSUPPORTED", "structured-output transport mode is unsupported", False)
        return str(mode)

    def invoke(self, messages: list[dict[str, str]], *, structured_output: dict[str, Any] | None = None) -> dict[str, Any]:
        request = {
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }
        transport_mode = self._apply_structured_output(request, structured_output) if structured_output is not None else None
        try:
            payload, latency, attempts = self._request("POST", "chat/completions", json=request)
        except ClientFailure as exc:
            if structured_output is not None and exc.status_code in {400, 422}:
                raise ClientFailure(
                    "STRUCTURED_OUTPUT_UNSUPPORTED",
                    "endpoint rejected the requested constrained-decoding transport",
                    False, exc.attempts, exc.status_code,
                    {"transport_mode": transport_mode, "http_status": exc.status_code},
                ) from exc
            raise
        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise ClientFailure("invalid_response", "chat response is missing choices", False, attempts)
        message = choices[0].get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise ClientFailure("invalid_response", "chat response content is empty", False, attempts)
        usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
        return {
            "content": content,
            "model": payload.get("model"),
            "finish_reason": choices[0].get("finish_reason"),
            "usage": usage,
            "latency_ms": latency,
            "attempts": attempts,
        }

    def verify_structured_output(self, candidates: list[dict[str, Any]], *, probe_schema: dict[str, Any], expected_payload: dict[str, Any]) -> dict[str, Any]:
        """Probe one or more constrained modes; never attempt an unconstrained request."""
        if not candidates:
            raise ClientFailure("STRUCTURED_OUTPUT_UNSUPPORTED", "no constrained-decoding transport was configured", False)
        unsupported: list[str] = []
        for candidate in candidates:
            raw_mode = candidate.get("transport_mode")
            mode = raw_mode if raw_mode in {"guided_json_vllm", "structured_outputs_vllm", "response_format_json_schema"} else "unsupported"
            request_spec = {"transport_mode": mode, "json_schema": probe_schema}
            try:
                result = self.invoke(
                    [
                        {"role": "system", "content": "Return only the JSON object required by the server schema."},
                        {"role": "user", "content": "Return the probe value ok."},
                    ],
                    structured_output=request_spec,
                )
            except ClientFailure as exc:
                if exc.category == "STRUCTURED_OUTPUT_UNSUPPORTED":
                    unsupported.append(mode)
                    continue
                raise ClientFailure(
                    "STRUCTURED_OUTPUT_PROBE_HTTP_ERROR",
                    "structured-output capability probe request failed",
                    False, exc.attempts, exc.status_code,
                    {"transport_mode": mode, "http_status": exc.status_code, "attempts": exc.attempts},
                ) from exc
            usage = result.get("usage", {})
            metadata = {
                "transport_mode": mode,
                "finish_reason": result.get("finish_reason") if result.get("finish_reason") in {"stop", "length"} else "other",
                "prompt_tokens": int(usage.get("prompt_tokens") or 0),
                "completion_tokens": int(usage.get("completion_tokens") or 0),
            }
            if result.get("finish_reason") == "length":
                raise ClientFailure("STRUCTURED_OUTPUT_PROBE_TRUNCATED", "structured-output capability probe was truncated", False, metadata=metadata)
            if result.get("model") != self.config.model:
                raise ClientFailure("MODEL_ID_MISMATCH", "structured-output probe model identity mismatch", False, metadata=metadata)
            try:
                decoded = json.loads(result["content"])
            except (KeyError, TypeError, ValueError) as exc:
                raise ClientFailure("STRUCTURED_OUTPUT_PROBE_INVALID_JSON", "structured-output probe returned invalid JSON", False, metadata=metadata) from exc
            if decoded != expected_payload:
                raise ClientFailure("STRUCTURED_OUTPUT_PROBE_SCHEMA_MISMATCH", "structured-output probe response did not match its schema", False, metadata=metadata)
            return {"status": "SUPPORTED", **metadata, "latency_ms": float(result.get("latency_ms") or 0)}
        raise ClientFailure(
            "STRUCTURED_OUTPUT_UNSUPPORTED",
            "endpoint rejected every configured constrained-decoding transport",
            False,
            metadata={"attempted_transport_modes": unsupported[:4], "attempted_mode_count": len(unsupported)},
        )


class MockSemanticClient:
    """No-network fixture client; failure modes support CLI and tests."""

    def __init__(self, config: SemanticConfig, outcome: str = "success"):
        self.config = config
        self.outcome = outcome
        self.invoke_count = 0

    def _failure(self) -> None:
        mapping = {
            "timeout": ClientFailure("timeout", "mock endpoint timed out", True, self.config.max_retries + 1),
            "auth": ClientFailure("authentication", "mock authentication failed", False, 1),
            "unreachable": ClientFailure("unreachable", "mock endpoint unreachable", True, self.config.max_retries + 1),
            "model": ClientFailure("model_or_route", "mock model unavailable", False, 1),
        }
        if self.outcome in mapping:
            raise mapping[self.outcome]

    def check_models(self) -> tuple[list[str], float]:
        self._failure()
        return [self.config.model], 1.0

    def invoke(self, messages: list[dict[str, str]], *, structured_output: dict[str, Any] | None = None) -> dict[str, Any]:
        self.invoke_count += 1
        self._failure()
        return {
            "content": '{"status":"ok","message":"SEM1 benign smoke test"}',
            "model": self.config.model,
            "finish_reason": "stop",
            "usage": {"prompt_tokens": 12, "completion_tokens": 10, "total_tokens": 22},
            "latency_ms": 2.0,
            "attempts": 1,
        }

    def verify_structured_output(self, candidates: list[dict[str, Any]], *, probe_schema: dict[str, Any], expected_payload: dict[str, Any]) -> dict[str, Any]:
        return {"status": "MOCK", "transport_mode": candidates[0]["transport_mode"], "finish_reason": "stop", "prompt_tokens": 0, "completion_tokens": 0, "latency_ms": 0.0}
