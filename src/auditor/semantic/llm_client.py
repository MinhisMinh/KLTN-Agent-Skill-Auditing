"""Bounded OpenAI-compatible client and deterministic offline mock."""
from __future__ import annotations

from dataclasses import dataclass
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

    def __str__(self) -> str:
        return self.safe_message


class SemanticClient(Protocol):
    def check_models(self) -> tuple[list[str], float]: ...
    def invoke(self, messages: list[dict[str, str]]) -> dict[str, Any]: ...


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
                    raise ClientFailure(category, f"endpoint returned HTTP {response.status_code}", retryable, attempt)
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

    def invoke(self, messages: list[dict[str, str]]) -> dict[str, Any]:
        payload, latency, attempts = self._request(
            "POST",
            "chat/completions",
            json={
                "model": self.config.model,
                "messages": messages,
                "temperature": self.config.temperature,
                "max_tokens": self.config.max_tokens,
            },
        )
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

    def invoke(self, messages: list[dict[str, str]]) -> dict[str, Any]:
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
