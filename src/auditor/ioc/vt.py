"""VirusTotal v3 report lookup with explicit privacy, quota and live gates."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Mapping

import pyarrow as pa
import pyarrow.parquet as pq

from .contracts import VT_SCHEMA, VT_SCHEMA_VERSION
from .trace import TraceWriter
from .util import sha256_file, stable_id, utc_now, write_json

PLACEHOLDERS = {"", "replace_key_1", "replace_key_2", "replace_key_3", "changeme", "your_api_key"}
SECRET_QUERY_RE = re.compile(r"(?i)(api[-_]?key|access[-_]?token|token|secret|password|auth|signature|sig)=")


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _int(value: str | None, default: int) -> int:
    try:
        return int(value) if value is not None else default
    except ValueError as exc:
        raise ValueError(f"Invalid integer configuration value: {value!r}") from exc


def load_dotenv_values(path: Path | None) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path or not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


@dataclass(frozen=True)
class VTConfig:
    enabled: bool = False
    dry_run: bool = True
    allow_external_query: bool = False
    api_base_url: str = "https://www.virustotal.com/api/v3"
    api_keys: tuple[str, ...] = ()
    key_failover_enabled: bool = True
    keys_independent_quota: bool = False
    max_requests_per_minute: int = 4
    shared_requests_per_minute: int = 4
    shared_requests_per_day: int = 100
    shared_requests_per_month: int = 1000
    concurrency: int = 1
    timeout_seconds: int = 20
    max_retries: int = 2
    cache_ttl_hours: int = 168
    allow_url_lookup: bool = False
    allow_url_submission: bool = False
    allow_file_upload: bool = False

    @classmethod
    def from_sources(cls, env_file: Path | None = None, environ: Mapping[str, str] | None = None) -> "VTConfig":
        merged = load_dotenv_values(env_file)
        merged.update(dict(os.environ if environ is None else environ))
        raw_keys = merged.get("VT_API_KEYS", "")
        keys = tuple(key.strip() for key in raw_keys.split(",") if key.strip() and key.strip().lower() not in PLACEHOLDERS)
        return cls(
            enabled=_bool(merged.get("VT_ENABLED")), dry_run=_bool(merged.get("VT_DRY_RUN"), True),
            allow_external_query=_bool(merged.get("VT_ALLOW_EXTERNAL_QUERY")),
            api_base_url=merged.get("VT_API_BASE_URL", cls.api_base_url).rstrip("/"), api_keys=keys,
            key_failover_enabled=_bool(merged.get("VT_KEY_FAILOVER_ENABLED"), True),
            keys_independent_quota=_bool(merged.get("VT_KEYS_INDEPENDENT_QUOTA"), False),
            max_requests_per_minute=_int(merged.get("VT_MAX_REQUESTS_PER_MINUTE"), 4),
            shared_requests_per_minute=_int(merged.get("VT_SHARED_REQUESTS_PER_MINUTE"), 4),
            shared_requests_per_day=_int(merged.get("VT_SHARED_REQUESTS_PER_DAY"), 100),
            shared_requests_per_month=_int(merged.get("VT_SHARED_REQUESTS_PER_MONTH"), 1000),
            concurrency=_int(merged.get("VT_CONCURRENCY"), 1),
            timeout_seconds=_int(merged.get("VT_TIMEOUT_SECONDS"), 20), max_retries=_int(merged.get("VT_MAX_RETRIES"), 2),
            cache_ttl_hours=_int(merged.get("VT_CACHE_TTL_HOURS"), 168),
            allow_url_lookup=_bool(merged.get("VT_ALLOW_URL_LOOKUP")),
            allow_url_submission=_bool(merged.get("VT_ALLOW_URL_SUBMISSION")),
            allow_file_upload=_bool(merged.get("VT_ALLOW_FILE_UPLOAD")),
        )

    def assert_live_allowed(self, live_opt_in: bool) -> None:
        if not (live_opt_in and self.enabled and not self.dry_run and self.allow_external_query):
            raise PermissionError("VT live lookup requires --live-opt-in, VT_ENABLED=true, VT_DRY_RUN=false, and VT_ALLOW_EXTERNAL_QUERY=true")
        if self.api_base_url != "https://www.virustotal.com/api/v3":
            raise ValueError("VT_API_BASE_URL must remain the official VirusTotal API v3 host")
        if not self.api_keys:
            raise ValueError("No non-placeholder VT API key is configured")
        if self.allow_url_submission or self.allow_file_upload:
            raise ValueError("This client never supports URL submission or file upload")
        if self.concurrency != 1:
            raise ValueError("VT_CONCURRENCY must be 1 for the conservative shared-quota client")
        if self.max_requests_per_minute <= 0 or self.shared_requests_per_minute <= 0:
            raise ValueError("VT per-key and shared per-minute budgets must be positive")


@dataclass
class KeySlot:
    slot_id: str
    secret: str = field(repr=False)
    state: str = "ACTIVE"
    cooldown_until: float = 0.0
    request_count: int = 0
    request_times: list[float] = field(default_factory=list, repr=False)


class VTKeyManager:
    def __init__(self, config: VTConfig, clock: Callable[[], float] = time.time, state_path: Path | None = None):
        self.config, self.clock = config, clock
        self.state_path = state_path
        self.slots = [KeySlot(f"key_{index:02d}", key) for index, key in enumerate(config.api_keys, 1)]
        self.shared_day_count = 0
        self.shared_month_count = 0
        self.request_times: list[float] = []
        self.day = datetime.fromtimestamp(self.clock(), timezone.utc).date().isoformat()
        self.month = self.day[:7]
        self._load()

    def _load(self) -> None:
        if not self.state_path or not self.state_path.is_file():
            return
        try:
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
            if state.get("schema_version") != "vt_quota_state_v1":
                return
            self.day = str(state.get("day", self.day)); self.month = str(state.get("month", self.month))
            self.shared_day_count = int(state.get("shared_day_count", 0))
            self.shared_month_count = int(state.get("shared_month_count", 0))
            self.request_times = [float(item) for item in state.get("shared_request_times", [])]
            slot_state = state.get("slots", {})
            for slot in self.slots:
                saved = slot_state.get(slot.slot_id, {})
                slot.state = str(saved.get("state", "ACTIVE"))
                slot.cooldown_until = float(saved.get("cooldown_until", 0.0))
                slot.request_count = int(saved.get("request_count", 0))
                slot.request_times = [float(item) for item in saved.get("request_times", [])]
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return

    def _save(self) -> None:
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        state = {
            "schema_version": "vt_quota_state_v1", "updated_at_utc": utc_now(),
            "day": self.day, "month": self.month, "shared_day_count": self.shared_day_count,
            "shared_month_count": self.shared_month_count, "shared_request_times": self.request_times,
            "slots": {slot.slot_id: {"state": slot.state, "cooldown_until": slot.cooldown_until,
                       "request_count": slot.request_count, "request_times": slot.request_times} for slot in self.slots},
            "contains_api_keys": False,
        }
        temporary = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
        write_json(temporary, state)
        temporary.replace(self.state_path)

    def _refresh_windows(self, now: float) -> None:
        today = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
        month = today[:7]
        if today != self.day:
            self.day, self.shared_day_count = today, 0
        if month != self.month:
            self.month, self.shared_month_count = month, 0
        self.request_times = [stamp for stamp in self.request_times if now - stamp < 60]
        for slot in self.slots:
            slot.request_times = [stamp for stamp in slot.request_times if now - stamp < 60]

    def acquire(self, exclude: set[str] | None = None) -> KeySlot | None:
        exclude = exclude or set()
        now = self.clock()
        self._refresh_windows(now)
        if self.shared_day_count >= self.config.shared_requests_per_day or self.shared_month_count >= self.config.shared_requests_per_month:
            self._save()
            return None
        if len(self.request_times) >= self.config.shared_requests_per_minute:
            self._save()
            return None
        for slot in self.slots:
            if slot.state == "COOLDOWN" and slot.cooldown_until <= now:
                slot.state = "ACTIVE"
            if (slot.slot_id not in exclude and slot.state == "ACTIVE"
                    and len(slot.request_times) < self.config.max_requests_per_minute):
                self._save()
                return slot
        self._save()
        return None

    def record_request(self, slot: KeySlot) -> None:
        slot.request_count += 1
        self.shared_day_count += 1
        self.shared_month_count += 1
        now = self.clock()
        self.request_times.append(now)
        slot.request_times.append(now)
        self._save()

    def cooldown(self, slot: KeySlot, retry_after: int) -> None:
        slot.state = "COOLDOWN"
        slot.cooldown_until = self.clock() + max(1, retry_after)
        self._save()

    def invalidate(self, slot: KeySlot) -> None:
        slot.state = "INVALID"
        self._save()


def privacy_decision(ioc_type: str, value: str, allow_url_lookup: bool = False) -> tuple[bool, str, str | None]:
    if ioc_type == "DOMAIN":
        host = value.lower().rstrip(".")
        if host == "localhost" or host.endswith((".local", ".localhost", ".internal", ".example", ".invalid", ".test")):
            return False, "SKIPPED_PRIVACY", None
        return True, "ELIGIBLE_DOMAIN", host
    if ioc_type == "IP_ADDRESS":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False, "SKIPPED_INVALID", None
        if not address.is_global:
            return False, "SKIPPED_PRIVACY", None
        return True, "ELIGIBLE_IP", address.compressed
    if ioc_type == "URL":
        try:
            parsed = urllib.parse.urlsplit(value)
        except ValueError:
            return False, "SKIPPED_INVALID", None
        if parsed.username or parsed.password or SECRET_QUERY_RE.search(parsed.query):
            return False, "SKIPPED_PRIVACY", None
        host = parsed.hostname
        if not host:
            return False, "SKIPPED_INVALID", None
        try:
            address = ipaddress.ip_address(host)
            if not address.is_global:
                return False, "SKIPPED_PRIVACY", None
        except ValueError:
            if host.lower() == "localhost" or host.lower().endswith((".local", ".localhost", ".internal", ".example", ".invalid", ".test")):
                return False, "SKIPPED_PRIVACY", None
        if not allow_url_lookup:
            return True, "DOWNGRADE_TO_DOMAIN", host.lower()
        return True, "ELIGIBLE_URL", value
    return False, "SKIPPED_UNSUPPORTED_TYPE", None


class VTCache:
    def __init__(self, root: Path, ttl_hours: int, clock: Callable[[], datetime] | None = None):
        self.root, self.ttl = root, timedelta(hours=ttl_hours)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        root.mkdir(parents=True, exist_ok=True)

    def _path(self, ioc_type: str, value: str, mode: str) -> Path:
        key = hashlib.sha256(f"{ioc_type}\x1f{value}\x1fvirustotal\x1f{mode}".encode()).hexdigest()
        return self.root / f"{key}.json"

    def get(self, ioc_type: str, value: str, mode: str) -> dict | None:
        path = self._path(ioc_type, value, mode)
        if not path.is_file():
            return None
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
            created = datetime.fromisoformat(item["cached_at_utc"])
            return item["result"] if self.clock() - created <= self.ttl else None
        except (ValueError, KeyError, json.JSONDecodeError):
            return None

    def put(self, ioc_type: str, value: str, mode: str, result: dict) -> None:
        write_json(self._path(ioc_type, value, mode), {"cached_at_utc": self.clock().isoformat(), "result": result})


@dataclass(frozen=True)
class HTTPResult:
    status: int
    body: dict
    headers: Mapping[str, str] = field(default_factory=dict)


def urllib_transport(url: str, api_key: str, timeout: int) -> HTTPResult:
    request = urllib.request.Request(url, method="GET", headers={"x-apikey": api_key, "accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return HTTPResult(response.status, json.loads(response.read().decode("utf-8")), dict(response.headers))
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read().decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            body = {}
        return HTTPResult(exc.code, body, dict(exc.headers))


class VTClient:
    def __init__(self, config: VTConfig, key_manager: VTKeyManager, cache: VTCache,
                 transport: Callable[[str, str, int], HTTPResult] = urllib_transport,
                 sleeper: Callable[[float], None] = time.sleep, trace: TraceWriter | None = None,
                 request_budget: int | None = None):
        self.config, self.keys, self.cache = config, key_manager, cache
        self.transport, self.sleeper, self.trace = transport, sleeper, trace
        self.request_budget = request_budget
        self.stats = {"api_requests": 0, "cache_hits": 0, "rate_limits": 0, "failovers": 0}

    @staticmethod
    def _path(ioc_type: str, value: str) -> str:
        if ioc_type == "DOMAIN":
            return "/domains/" + urllib.parse.quote(value, safe="")
        if ioc_type == "IP_ADDRESS":
            return "/ip_addresses/" + urllib.parse.quote(value, safe="")
        if ioc_type == "URL":
            encoded = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
            return "/urls/" + encoded
        raise ValueError(f"Unsupported VT IOC type: {ioc_type}")

    def lookup(self, ioc_id: str, ioc_type: str, value: str) -> dict:
        cached = self.cache.get(ioc_type, value, "report")
        if cached is not None:
            self.stats["cache_hits"] += 1
            result = dict(cached, ioc_id=ioc_id, cache_status="HIT")
            if self.trace:
                self.trace.emit("VT_CACHE_HIT", "VT_ENRICH", "SUCCEEDED", ioc_id=ioc_id,
                                details={"lookup_type": ioc_type, "cache_status": "HIT",
                                         "lookup_status": result.get("lookup_status")})
            return result
        tried: set[str] = set()
        attempts = 0
        while attempts <= self.config.max_retries:
            if self.request_budget is not None and self.stats["api_requests"] >= self.request_budget:
                return self._empty(ioc_id, "PENDING_MAX_REQUESTS", "MISS", ["RUN_BUDGET_EXHAUSTED"])
            slot = self.keys.acquire(tried)
            if slot is None:
                if self.trace:
                    self.trace.emit("VT_QUOTA_EXHAUSTED", "VT_ENRICH", "PENDING", ioc_id=ioc_id,
                                    details={"lookup_type": ioc_type, "request_count": self.stats["api_requests"]})
                return self._empty(ioc_id, "PENDING_QUOTA", "MISS", ["NO_AUTHORIZED_ACTIVE_KEY"])
            if self.trace:
                self.trace.emit("VT_LOOKUP_STARTED", "VT_ENRICH", "STARTED", ioc_id=ioc_id,
                                key_slot_id=slot.slot_id,
                                details={"lookup_type": ioc_type,
                                         "request_count": self.stats["api_requests"] + 1})
            # Count every outbound HTTP attempt before transport. A timeout is still a
            # request for global-budget and provider-quota purposes.
            self.keys.record_request(slot)
            self.stats["api_requests"] += 1
            try:
                response = self.transport(self.config.api_base_url + self._path(ioc_type, value), slot.secret, self.config.timeout_seconds)
            except (TimeoutError, OSError):
                attempts += 1
                if self.trace:
                    self.trace.emit("VT_NETWORK_ERROR", "VT_ENRICH", "RETRYING" if attempts <= self.config.max_retries else "FAILED",
                                    ioc_id=ioc_id, key_slot_id=slot.slot_id,
                                    details={"lookup_type": ioc_type, "retry": attempts,
                                             "request_count": self.stats["api_requests"]})
                if attempts <= self.config.max_retries:
                    self.sleeper(min(2 ** (attempts - 1), 8))
                    continue
                return self._empty(ioc_id, "NETWORK_ERROR", "MISS", ["BOUNDED_RETRIES_EXHAUSTED"])
            status = response.status
            if status == 200:
                result = self._parse(ioc_id, response.body)
                self.cache.put(ioc_type, value, "report", result)
                if self.trace:
                    self.trace.emit("VT_LOOKUP_SUCCEEDED", "VT_ENRICH", "SUCCEEDED", ioc_id=ioc_id,
                                    key_slot_id=slot.slot_id,
                                    details={"lookup_type": ioc_type, "http_status": status,
                                             "lookup_status": "FOUND", "request_count": self.stats["api_requests"]})
                return result
            if status == 404:
                result = self._empty(ioc_id, "NOT_FOUND", "MISS", ["NOT_FOUND_IS_NOT_SAFE"])
                self.cache.put(ioc_type, value, "report", result)
                if self.trace:
                    self.trace.emit("VT_LOOKUP_NOT_FOUND", "VT_ENRICH", "SUCCEEDED", ioc_id=ioc_id,
                                    key_slot_id=slot.slot_id,
                                    details={"lookup_type": ioc_type, "http_status": status,
                                             "lookup_status": "NOT_FOUND", "request_count": self.stats["api_requests"]})
                return result
            if status == 429:
                self.stats["rate_limits"] += 1
                retry_after = int(response.headers.get("Retry-After", "60")) if str(response.headers.get("Retry-After", "60")).isdigit() else 60
                self.keys.cooldown(slot, retry_after)
                if self.trace:
                    self.trace.emit("VT_RATE_LIMITED", "VT_ENRICH", "PENDING", ioc_id=ioc_id, key_slot_id=slot.slot_id,
                                    details={"lookup_type": ioc_type, "http_status": status,
                                             "retry_after_seconds": retry_after,
                                             "request_count": self.stats["api_requests"]})
                    self.trace.emit("VT_KEY_COOLDOWN", "VT_ENRICH", "SUCCEEDED", key_slot_id=slot.slot_id, details={"retry_after_seconds": retry_after})
                if not (self.config.key_failover_enabled and self.config.keys_independent_quota):
                    return self._empty(ioc_id, "PENDING_RATE_LIMIT", "MISS", ["SHARED_OR_UNCONFIRMED_QUOTA_SCOPE"])
                tried.add(slot.slot_id)
                self.stats["failovers"] += 1
                if self.trace:
                    self.trace.emit("VT_KEY_FAILOVER", "VT_ENRICH", "SUCCEEDED", ioc_id=ioc_id, key_slot_id=slot.slot_id)
                continue
            if status in {401, 403}:
                self.keys.invalidate(slot)
                if self.trace:
                    self.trace.emit("VT_AUTHORIZATION_ERROR", "VT_ENRICH", "FAILED", ioc_id=ioc_id,
                                    key_slot_id=slot.slot_id,
                                    details={"lookup_type": ioc_type, "http_status": status,
                                             "request_count": self.stats["api_requests"]})
                return self._empty(ioc_id, "AUTHORIZATION_ERROR", "MISS", [f"HTTP_{status}"])
            if 500 <= status < 600 and attempts < self.config.max_retries:
                attempts += 1
                self.sleeper(min(2 ** (attempts - 1), 8))
                continue
            if self.trace:
                self.trace.emit("VT_HTTP_ERROR", "VT_ENRICH", "FAILED", ioc_id=ioc_id,
                                key_slot_id=slot.slot_id,
                                details={"lookup_type": ioc_type, "http_status": status,
                                         "request_count": self.stats["api_requests"]})
            result = self._empty(ioc_id, f"HTTP_ERROR_{status}", "MISS", ["PROVIDER_ERROR"])
            # A syntactically valid report GET rejected with HTTP 400 is terminal
            # for this lookup identity. Persist it so resume cannot spend quota on
            # the same provider-rejected value again.
            if status == 400:
                self.cache.put(ioc_type, value, "report", result)
            return result
        return self._empty(ioc_id, "FAILED", "MISS", ["BOUNDED_RETRIES_EXHAUSTED"])

    @staticmethod
    def _empty(ioc_id: str, status: str, cache: str, flags: list[str]) -> dict:
        return {"ioc_id": ioc_id, "provider": "virustotal", "lookup_status": status,
                "malicious_count": None, "suspicious_count": None, "harmless_count": None, "undetected_count": None,
                "reputation": None, "tags": [], "last_analysis_timestamp": None, "queried_at_utc": utc_now(),
                "cache_status": cache, "provider_report_id": None, "uncertainty_flags": flags, "schema_version": VT_SCHEMA_VERSION}

    @classmethod
    def _parse(cls, ioc_id: str, body: dict) -> dict:
        data = body.get("data", {})
        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        timestamp = attrs.get("last_analysis_date")
        if isinstance(timestamp, (int, float)):
            timestamp = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        return {"ioc_id": ioc_id, "provider": "virustotal", "lookup_status": "FOUND",
                "malicious_count": stats.get("malicious"), "suspicious_count": stats.get("suspicious"),
                "harmless_count": stats.get("harmless"), "undetected_count": stats.get("undetected"),
                "reputation": attrs.get("reputation"), "tags": sorted(str(tag) for tag in attrs.get("tags", [])),
                "last_analysis_timestamp": timestamp, "queried_at_utc": utc_now(), "cache_status": "MISS",
                "provider_report_id": data.get("id"), "uncertainty_flags": ["THREAT_INTEL_NOT_SKILL_LABEL"], "schema_version": VT_SCHEMA_VERSION}


def enrich_records(ioc_path: Path, output_dir: Path, config: VTConfig, live_opt_in: bool,
                   max_requests: int | None = None, resume: bool = False,
                   transport: Callable[[str, str, int], HTTPResult] = urllib_transport) -> dict:
    if live_opt_in:
        config.assert_live_allowed(True)
    elif not config.dry_run:
        raise PermissionError("Non-live execution requires VT_DRY_RUN=true")
    if max_requests is not None and max_requests <= 0:
        raise ValueError("--max-requests must be positive")
    output_dir.mkdir(parents=True, exist_ok=resume)
    trace = TraceWriter(output_dir / "pipeline_events.jsonl", output_dir.name)
    trace.emit("RUN_RESUMED" if resume else "RUN_STARTED", "VT_ENRICH", "STARTED",
               source_artifact=str(ioc_path), details={"live_opt_in": live_opt_in, "max_requests": max_requests})
    rows = pq.read_table(ioc_path).to_pylist()
    if not live_opt_in:
        results: list[dict] = []
        eligible = skipped = 0
        eligible_keys: set[tuple[str, str]] = set()
        for row in rows:
            allowed, decision, lookup_value = privacy_decision(row["ioc_type"], row["normalized_value"], config.allow_url_lookup)
            status = "DRY_RUN_ELIGIBLE" if allowed else decision
            eligible += int(allowed); skipped += int(not allowed)
            if allowed and lookup_value is not None:
                eligible_keys.add(("DOMAIN" if decision == "DOWNGRADE_TO_DOMAIN" else row["ioc_type"], lookup_value))
            results.append(VTClient._empty(row["ioc_id"], status, "NOT_QUERIED", ["DRY_RUN_NO_EXTERNAL_QUERY"]))
            trace.emit("IOC_SKIPPED" if not allowed else "VT_LOOKUP_STARTED", "PRIVACY_GATE", "SKIPPED" if not allowed else "DRY_RUN", ioc_id=row["ioc_id"], details={"decision": decision, "external_request": False})
        pq.write_table(pa.Table.from_pylist(results, schema=VT_SCHEMA), output_dir / "vt_enrichment.parquet", compression="zstd")
        manifest = {"run_id": output_dir.name, "schema_version": VT_SCHEMA_VERSION, "mode": "DRY_RUN",
                    "input": str(ioc_path), "record_count": len(results), "eligible_count": eligible, "skipped_count": skipped,
                    "eligible_unique_lookup_count": len(eligible_keys),
                    "api_requests": 0, "cache_hits": 0, "rate_limits": 0, "failovers": 0, "key_slots": [],
                    "contains_api_keys": False, "url_submission_count": 0, "file_upload_count": 0,
                    "configured_key_slot_count": len(config.api_keys), "concurrency": config.concurrency,
                    "per_key_requests_per_minute": config.max_requests_per_minute,
                    "shared_requests_per_minute": config.shared_requests_per_minute,
                    "persistent_quota_enabled_for_live": True,
                    "validation_status": "pending_independent_validation"}
        write_json(output_dir / "vt_manifest.json", manifest)
        trace.emit("ARTIFACT_PERSISTED", "PERSIST", "SUCCEEDED", output_artifact=str(output_dir / "vt_enrichment.parquet"))
        trace.emit("RUN_COMPLETED", "VT_ENRICH", "SUCCEEDED", output_artifact=str(output_dir), details={"api_requests": 0})
        return manifest
    cache = VTCache(output_dir / "cache", config.cache_ttl_hours)
    manager = VTKeyManager(config, state_path=output_dir / "quota_state.json")
    client = VTClient(config, manager, cache, transport=transport, trace=trace, request_budget=max_requests)
    previous_manifest: dict = {}
    prior_results_by_ioc: dict[str, dict] = {}
    manifest_path = output_dir / "vt_manifest.json"
    if resume and manifest_path.is_file():
        previous_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        previous_results_path = output_dir / "vt_enrichment.parquet"
        if previous_results_path.is_file():
            prior_results_by_ioc = {
                row["ioc_id"]: row for row in pq.read_table(previous_results_path).to_pylist()
            }
    results: list[dict] = []
    seen: dict[tuple[str, str], dict] = {}
    # Prefer source occurrences already linked to static network operations, then
    # linked source-sink flows. Stable IDs keep ordering deterministic.
    ordered_rows = sorted(rows, key=lambda row: (
        0 if row.get("operation_id") else 1,
        0 if row.get("flow_id") else 1,
        row["ioc_id"],
    ))
    eligible_occurrences = skipped_occurrences = 0
    eligible_keys: set[tuple[str, str]] = set()
    for row in ordered_rows:
        allowed, decision, lookup_value = privacy_decision(row["ioc_type"], row["normalized_value"], config.allow_url_lookup)
        lookup_type = "DOMAIN" if decision == "DOWNGRADE_TO_DOMAIN" else row["ioc_type"]
        if not allowed or lookup_value is None:
            skipped_occurrences += 1
            results.append(VTClient._empty(row["ioc_id"], decision, "NOT_APPLICABLE", ["PRIVACY_OR_ELIGIBILITY_GATE"]))
            trace.emit("IOC_SKIPPED", "PRIVACY_GATE", "SKIPPED", ioc_id=row["ioc_id"], details={"reason": decision})
            continue
        eligible_occurrences += 1
        key = (lookup_type, lookup_value)
        eligible_keys.add(key)
        if key in seen:
            results.append(dict(seen[key], ioc_id=row["ioc_id"], cache_status="IN_RUN_DEDUP"))
            continue
        prior = prior_results_by_ioc.get(row["ioc_id"])
        if prior and prior["lookup_status"] == "HTTP_ERROR_400":
            result = dict(prior, cache_status="CHECKPOINT")
            seen[key] = result
            results.append(result)
            trace.emit("VT_TERMINAL_CHECKPOINT_HIT", "VT_ENRICH", "SKIPPED", ioc_id=row["ioc_id"],
                       details={"lookup_type": lookup_type, "lookup_status": "HTTP_ERROR_400",
                                "external_request": False})
            continue
        if max_requests is not None and client.stats["api_requests"] >= max_requests:
            results.append(VTClient._empty(row["ioc_id"], "PENDING_MAX_REQUESTS", "MISS", ["RUN_BUDGET_EXHAUSTED"]))
            continue
        result = client.lookup(row["ioc_id"], lookup_type, lookup_value)
        seen[key] = result
        results.append(result)
    pq.write_table(pa.Table.from_pylist(results, schema=VT_SCHEMA), output_dir / "vt_enrichment.parquet", compression="zstd")
    status_counts: dict[str, int] = {}
    for result in results:
        status_counts[result["lookup_status"]] = status_counts.get(result["lookup_status"], 0) + 1
    completed_keys = {key for key, result in seen.items()
                      if result["lookup_status"] in {"FOUND", "NOT_FOUND", "HTTP_ERROR_400"}}
    terminal_error_keys = {key for key, result in seen.items() if result["lookup_status"] == "HTTP_ERROR_400"}
    cumulative_stats = {
        name: int(previous_manifest.get(name, 0)) + int(client.stats[name])
        for name in ("api_requests", "cache_hits", "rate_limits", "failovers")
    }
    invocation = {"timestamp_utc": utc_now(), "resume": resume, "max_requests": max_requests,
                  **client.stats, "status_counts": status_counts,
                  "pending_unique_lookup_count": len(eligible_keys - completed_keys)}
    manifest = {"run_id": output_dir.name, "schema_version": VT_SCHEMA_VERSION, "mode": "LIVE",
                "input": str(ioc_path), "input_sha256": sha256_file(ioc_path),
                "record_count": len(results), "eligible_count": eligible_occurrences,
                "skipped_count": skipped_occurrences, "eligible_unique_lookup_count": len(eligible_keys),
                "completed_unique_lookup_count": len(completed_keys),
                "terminal_error_unique_lookup_count": len(terminal_error_keys),
                "pending_unique_lookup_count": len(eligible_keys - completed_keys),
                "status_counts": status_counts, **cumulative_stats,
                "last_invocation_stats": client.stats,
                "invocations": [*previous_manifest.get("invocations", []), invocation],
                "key_slots": [{"slot_id": slot.slot_id, "state": slot.state, "request_count": slot.request_count} for slot in manager.slots],
                "contains_api_keys": False, "url_submission_count": 0, "file_upload_count": 0,
                "quota_state_path": "quota_state.json", "concurrency": config.concurrency,
                "per_key_requests_per_minute": config.max_requests_per_minute,
                "shared_requests_per_minute": config.shared_requests_per_minute,
                "shared_requests_per_day": config.shared_requests_per_day,
                "shared_requests_per_month": config.shared_requests_per_month,
                "keys_independent_quota": config.keys_independent_quota,
                "validation_status": "pending_independent_validation"}
    write_json(manifest_path, manifest)
    trace.emit("ARTIFACT_PERSISTED", "PERSIST", "SUCCEEDED", output_artifact=str(output_dir / "vt_enrichment.parquet"))
    trace.emit("RUN_COMPLETED", "VT_ENRICH", "SUCCEEDED", output_artifact=str(output_dir),
               details={"api_requests": client.stats["api_requests"],
                        "pending_unique_lookup_count": len(eligible_keys - completed_keys)})
    return manifest

