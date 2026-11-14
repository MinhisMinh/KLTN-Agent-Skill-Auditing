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
from .util import stable_id, utc_now, write_json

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
    shared_requests_per_day: int = 100
    shared_requests_per_month: int = 1000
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
            shared_requests_per_day=_int(merged.get("VT_SHARED_REQUESTS_PER_DAY"), 100),
            shared_requests_per_month=_int(merged.get("VT_SHARED_REQUESTS_PER_MONTH"), 1000),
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


@dataclass
class KeySlot:
    slot_id: str
    secret: str = field(repr=False)
    state: str = "ACTIVE"
    cooldown_until: float = 0.0
    request_count: int = 0


class VTKeyManager:
    def __init__(self, config: VTConfig, clock: Callable[[], float] = time.time):
        self.config, self.clock = config, clock
        self.slots = [KeySlot(f"key_{index:02d}", key) for index, key in enumerate(config.api_keys, 1)]
        self.shared_day_count = 0
        self.shared_month_count = 0
        self.request_times: list[float] = []

    def acquire(self, exclude: set[str] | None = None) -> KeySlot | None:
        exclude = exclude or set()
        if self.shared_day_count >= self.config.shared_requests_per_day or self.shared_month_count >= self.config.shared_requests_per_month:
            return None
        now = self.clock()
        self.request_times = [stamp for stamp in self.request_times if now - stamp < 60]
        if len(self.request_times) >= self.config.max_requests_per_minute:
            return None
        for slot in self.slots:
            if slot.state == "COOLDOWN" and slot.cooldown_until <= now:
                slot.state = "ACTIVE"
            if slot.slot_id not in exclude and slot.state == "ACTIVE":
                return slot
        return None

    def record_request(self, slot: KeySlot) -> None:
        slot.request_count += 1
        self.shared_day_count += 1
        self.shared_month_count += 1
        self.request_times.append(self.clock())

    def cooldown(self, slot: KeySlot, retry_after: int) -> None:
        slot.state = "COOLDOWN"
        slot.cooldown_until = self.clock() + max(1, retry_after)

    def invalidate(self, slot: KeySlot) -> None:
        slot.state = "INVALID"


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
                 sleeper: Callable[[float], None] = time.sleep, trace: TraceWriter | None = None):
        self.config, self.keys, self.cache = config, key_manager, cache
        self.transport, self.sleeper, self.trace = transport, sleeper, trace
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
                self.trace.emit("VT_CACHE_HIT", "VT_ENRICH", "SUCCEEDED", ioc_id=ioc_id)
            return result
        tried: set[str] = set()
        attempts = 0
        while attempts <= self.config.max_retries:
            slot = self.keys.acquire(tried)
            if slot is None:
                return self._empty(ioc_id, "PENDING_QUOTA", "MISS", ["NO_AUTHORIZED_ACTIVE_KEY"])
            if self.trace:
                self.trace.emit("VT_LOOKUP_STARTED", "VT_ENRICH", "STARTED", ioc_id=ioc_id, key_slot_id=slot.slot_id)
            try:
                response = self.transport(self.config.api_base_url + self._path(ioc_type, value), slot.secret, self.config.timeout_seconds)
            except (TimeoutError, OSError):
                attempts += 1
                if attempts <= self.config.max_retries:
                    self.sleeper(min(2 ** (attempts - 1), 8))
                    continue
                return self._empty(ioc_id, "NETWORK_ERROR", "MISS", ["BOUNDED_RETRIES_EXHAUSTED"])
            self.keys.record_request(slot)
            self.stats["api_requests"] += 1
            status = response.status
            if status == 200:
                result = self._parse(ioc_id, response.body)
                self.cache.put(ioc_type, value, "report", result)
                if self.trace:
                    self.trace.emit("VT_LOOKUP_SUCCEEDED", "VT_ENRICH", "SUCCEEDED", ioc_id=ioc_id, key_slot_id=slot.slot_id)
                return result
            if status == 404:
                result = self._empty(ioc_id, "NOT_FOUND", "MISS", ["NOT_FOUND_IS_NOT_SAFE"])
                self.cache.put(ioc_type, value, "report", result)
                return result
            if status == 429:
                self.stats["rate_limits"] += 1
                retry_after = int(response.headers.get("Retry-After", "60")) if str(response.headers.get("Retry-After", "60")).isdigit() else 60
                self.keys.cooldown(slot, retry_after)
                if self.trace:
                    self.trace.emit("VT_RATE_LIMITED", "VT_ENRICH", "PENDING", ioc_id=ioc_id, key_slot_id=slot.slot_id, details={"retry_after_seconds": retry_after})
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
                return self._empty(ioc_id, "AUTHORIZATION_ERROR", "MISS", [f"HTTP_{status}"])
            if 500 <= status < 600 and attempts < self.config.max_retries:
                attempts += 1
                self.sleeper(min(2 ** (attempts - 1), 8))
                continue
            return self._empty(ioc_id, f"HTTP_ERROR_{status}", "MISS", ["PROVIDER_ERROR"])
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
    output_dir.mkdir(parents=True, exist_ok=resume)
    trace = TraceWriter(output_dir / "pipeline_events.jsonl", output_dir.name)
    trace.emit("RUN_STARTED", "VT_ENRICH", "STARTED", source_artifact=str(ioc_path), details={"live_opt_in": live_opt_in})
    rows = pq.read_table(ioc_path).to_pylist()
    if not live_opt_in:
        results: list[dict] = []
        eligible = skipped = 0
        for row in rows:
            allowed, decision, _lookup_value = privacy_decision(row["ioc_type"], row["normalized_value"], config.allow_url_lookup)
            status = "DRY_RUN_ELIGIBLE" if allowed else decision
            eligible += int(allowed); skipped += int(not allowed)
            results.append(VTClient._empty(row["ioc_id"], status, "NOT_QUERIED", ["DRY_RUN_NO_EXTERNAL_QUERY"]))
            trace.emit("IOC_SKIPPED" if not allowed else "VT_LOOKUP_STARTED", "PRIVACY_GATE", "SKIPPED" if not allowed else "DRY_RUN", ioc_id=row["ioc_id"], details={"decision": decision, "external_request": False})
        pq.write_table(pa.Table.from_pylist(results, schema=VT_SCHEMA), output_dir / "vt_enrichment.parquet", compression="zstd")
        manifest = {"run_id": output_dir.name, "schema_version": VT_SCHEMA_VERSION, "mode": "DRY_RUN",
                    "input": str(ioc_path), "record_count": len(results), "eligible_count": eligible, "skipped_count": skipped,
                    "api_requests": 0, "cache_hits": 0, "rate_limits": 0, "failovers": 0, "key_slots": [],
                    "contains_api_keys": False, "url_submission_count": 0, "file_upload_count": 0,
                    "validation_status": "pending_independent_validation"}
        write_json(output_dir / "vt_manifest.json", manifest)
        trace.emit("ARTIFACT_PERSISTED", "PERSIST", "SUCCEEDED", output_artifact=str(output_dir / "vt_enrichment.parquet"))
        trace.emit("RUN_COMPLETED", "VT_ENRICH", "SUCCEEDED", output_artifact=str(output_dir), details={"api_requests": 0})
        return manifest
    cache = VTCache(output_dir / "cache", config.cache_ttl_hours)
    manager = VTKeyManager(config)
    client = VTClient(config, manager, cache, transport=transport, trace=trace)
    results: list[dict] = []
    seen: dict[tuple[str, str], dict] = {}
    for row in rows:
        allowed, decision, lookup_value = privacy_decision(row["ioc_type"], row["normalized_value"], config.allow_url_lookup)
        lookup_type = "DOMAIN" if decision == "DOWNGRADE_TO_DOMAIN" else row["ioc_type"]
        if not allowed or lookup_value is None:
            results.append(VTClient._empty(row["ioc_id"], decision, "NOT_APPLICABLE", ["PRIVACY_OR_ELIGIBILITY_GATE"]))
            trace.emit("IOC_SKIPPED", "PRIVACY_GATE", "SKIPPED", ioc_id=row["ioc_id"], details={"reason": decision})
            continue
        key = (lookup_type, lookup_value)
        if key in seen:
            results.append(dict(seen[key], ioc_id=row["ioc_id"], cache_status="IN_RUN_DEDUP"))
            continue
        if max_requests is not None and client.stats["api_requests"] >= max_requests:
            results.append(VTClient._empty(row["ioc_id"], "PENDING_MAX_REQUESTS", "MISS", ["RUN_BUDGET_EXHAUSTED"]))
            continue
        result = client.lookup(row["ioc_id"], lookup_type, lookup_value)
        seen[key] = result
        results.append(result)
    pq.write_table(pa.Table.from_pylist(results, schema=VT_SCHEMA), output_dir / "vt_enrichment.parquet", compression="zstd")
    manifest = {"run_id": output_dir.name, "schema_version": VT_SCHEMA_VERSION, "input": str(ioc_path),
                "record_count": len(results), **client.stats, "key_slots": [{"slot_id": slot.slot_id, "state": slot.state, "request_count": slot.request_count} for slot in manager.slots],
                "contains_api_keys": False, "url_submission_count": 0, "file_upload_count": 0, "validation_status": "pending_independent_validation"}
    write_json(output_dir / "vt_manifest.json", manifest)
    trace.emit("ARTIFACT_PERSISTED", "PERSIST", "SUCCEEDED", output_artifact=str(output_dir / "vt_enrichment.parquet"))
    trace.emit("RUN_COMPLETED", "VT_ENRICH", "SUCCEEDED", output_artifact=str(output_dir), details={"api_requests": client.stats["api_requests"]})
    return manifest

