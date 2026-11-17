from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from auditor.ioc.contracts import IOC_SCHEMA
from auditor.ioc.vt import HTTPResult, VTCache, VTClient, VTConfig, VTKeyManager, enrich_records, privacy_decision
import pyarrow as pa
import pyarrow.parquet as pq
from auditor.ioc.extraction import extract_text


def cfg(**changes):
    values = dict(enabled=True, dry_run=False, allow_external_query=True, api_keys=("alpha", "beta"), max_retries=1,
                  shared_requests_per_day=100, shared_requests_per_month=100)
    values.update(changes)
    return VTConfig(**values)


def client(tmp_path, responses, config=None):
    calls = []
    def transport(url, key, timeout):
        calls.append((url, key, timeout))
        item = responses.pop(0)
        if isinstance(item, Exception): raise item
        return item
    config = config or cfg()
    obj = VTClient(config, VTKeyManager(config, clock=lambda: 1000), VTCache(tmp_path / "cache", 168), transport, sleeper=lambda _: None)
    return obj, calls


def test_privacy_gate_blocks_secrets_private_reserved_and_downgrades_url():
    assert privacy_decision("IP_ADDRESS", "127.0.0.1")[1] == "SKIPPED_PRIVACY"
    assert privacy_decision("IP_ADDRESS", "192.168.1.2")[1] == "SKIPPED_PRIVACY"
    assert privacy_decision("DOMAIN", "example.test")[1] == "SKIPPED_PRIVACY"
    assert privacy_decision("URL", "https://user:pass@example.org/a")[1] == "SKIPPED_PRIVACY"
    assert privacy_decision("URL", "https://example.org/a?token=x")[1] == "SKIPPED_PRIVACY"
    assert privacy_decision("URL", "https://example.org/path")[1:] == ("DOWNGRADE_TO_DOMAIN", "example.org")


def test_vt_200_url_safe_id_cache_hit_and_no_submission(tmp_path):
    body = {"data": {"id": "r1", "attributes": {"last_analysis_stats": {"malicious": 1, "suspicious": 2, "harmless": 3, "undetected": 4}, "tags": ["x"], "reputation": -1}}}
    obj, calls = client(tmp_path, [HTTPResult(200, body)])
    first = obj.lookup("ioc1", "URL", "https://example.org/a")
    second = obj.lookup("ioc2", "URL", "https://example.org/a")
    assert first["lookup_status"] == "FOUND" and second["cache_status"] == "HIT"
    assert len(calls) == 1 and "/urls/aHR0cHM6Ly9leGFtcGxlLm9yZy9h" in calls[0][0]
    assert all(term not in calls[0][0] for term in ("/scan", "/upload", "/submissions"))


def test_vt_404_is_not_safe(tmp_path):
    obj, _ = client(tmp_path, [HTTPResult(404, {})])
    result = obj.lookup("ioc", "DOMAIN", "example.org")
    assert result["lookup_status"] == "NOT_FOUND" and "NOT_FOUND_IS_NOT_SAFE" in result["uncertainty_flags"]


def test_vt_400_is_terminal_and_cached_without_repeat_request(tmp_path):
    obj, calls = client(tmp_path, [HTTPResult(400, {})])
    first = obj.lookup("ioc1", "DOMAIN", "invalid-provider-domain.zz")
    second = obj.lookup("ioc2", "DOMAIN", "invalid-provider-domain.zz")
    assert first["lookup_status"] == "HTTP_ERROR_400"
    assert second["lookup_status"] == "HTTP_ERROR_400" and second["cache_status"] == "HIT"
    assert len(calls) == 1


def test_429_shared_quota_stops_without_failover(tmp_path):
    obj, calls = client(tmp_path, [HTTPResult(429, {}, {"Retry-After": "30"})], cfg(keys_independent_quota=False))
    result = obj.lookup("ioc", "DOMAIN", "example.org")
    assert result["lookup_status"] == "PENDING_RATE_LIMIT" and len(calls) == 1
    assert obj.keys.slots[0].state == "COOLDOWN"


def test_429_authorized_independent_key_failover(tmp_path):
    obj, calls = client(tmp_path, [HTTPResult(429, {}, {"Retry-After": "1"}), HTTPResult(200, {"data": {"id": "ok", "attributes": {}}})], cfg(keys_independent_quota=True))
    result = obj.lookup("ioc", "DOMAIN", "example.org")
    assert result["lookup_status"] == "FOUND" and [call[1] for call in calls] == ["alpha", "beta"]


@pytest.mark.parametrize("status", [401, 403])
def test_auth_errors_do_not_rotate_keys(tmp_path, status):
    obj, calls = client(tmp_path, [HTTPResult(status, {})])
    assert obj.lookup("ioc", "DOMAIN", "example.org")["lookup_status"] == "AUTHORIZATION_ERROR"
    assert len(calls) == 1 and obj.keys.slots[0].state == "INVALID"


def test_5xx_and_timeout_have_bounded_retry(tmp_path):
    obj, calls = client(tmp_path, [HTTPResult(500, {}), HTTPResult(503, {})])
    assert obj.lookup("a", "DOMAIN", "one.org")["lookup_status"] == "HTTP_ERROR_503" and len(calls) == 2
    other, calls2 = client(tmp_path / "other", [TimeoutError(), TimeoutError()])
    assert other.lookup("b", "DOMAIN", "two.org")["lookup_status"] == "NETWORK_ERROR" and len(calls2) == 2


def test_shared_quota_exhaustion_and_config_live_gate(tmp_path):
    config = cfg(shared_requests_per_day=0)
    obj, calls = client(tmp_path, [], config)
    assert obj.lookup("ioc", "DOMAIN", "example.org")["lookup_status"] == "PENDING_QUOTA" and not calls
    with pytest.raises(PermissionError): VTConfig().assert_live_allowed(False)


def test_per_key_minute_budget_uses_other_authorized_slot_then_stops(tmp_path):
    config = cfg(max_requests_per_minute=1)
    obj, calls = client(tmp_path, [HTTPResult(404, {}), HTTPResult(404, {})], config)
    assert obj.lookup("a", "DOMAIN", "one.org")["lookup_status"] == "NOT_FOUND"
    assert obj.lookup("b", "DOMAIN", "two.org")["lookup_status"] == "NOT_FOUND"
    assert obj.lookup("c", "DOMAIN", "three.org")["lookup_status"] == "PENDING_QUOTA"
    assert [call[1] for call in calls] == ["alpha", "beta"]


def test_persistent_shared_quota_survives_manager_restart(tmp_path):
    state = tmp_path / "quota_state.json"
    config = cfg(max_requests_per_minute=4, shared_requests_per_minute=1)
    first = VTKeyManager(config, clock=lambda: 1000, state_path=state)
    slot = first.acquire(); assert slot is not None
    first.record_request(slot)
    second = VTKeyManager(config, clock=lambda: 1001, state_path=state)
    assert second.acquire() is None
    content = state.read_text(encoding="utf-8")
    assert "alpha" not in content and "beta" not in content and '"contains_api_keys": false' in content


def test_live_gate_requires_single_concurrency():
    with pytest.raises(ValueError, match="VT_CONCURRENCY"):
        cfg(concurrency=2).assert_live_allowed(True)


def test_request_budget_caps_transport_including_retries(tmp_path):
    config = cfg(max_retries=2)
    obj, calls = client(tmp_path, [HTTPResult(500, {}), HTTPResult(200, {"data": {"id": "unexpected", "attributes": {}}})], config)
    obj.request_budget = 1
    result = obj.lookup("ioc", "DOMAIN", "example.org")
    assert result["lookup_status"] == "PENDING_MAX_REQUESTS" and len(calls) == 1


def test_cache_ttl(tmp_path):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    cache = VTCache(tmp_path, 1, clock=lambda: now)
    cache.put("DOMAIN", "example.org", "report", {"x": 1})
    assert cache.get("DOMAIN", "example.org", "report") == {"x": 1}
    cache.clock = lambda: now + timedelta(hours=2)
    assert cache.get("DOMAIN", "example.org", "report") is None


def test_key_never_appears_in_repr():
    manager = VTKeyManager(cfg(api_keys=("super-secret",)))
    assert "super-secret" not in repr(manager.slots[0])


def test_dry_run_persists_without_key_or_request(tmp_path):
    rows = extract_text("case_00001", "main.py", b'x="https://example.org/a"\n')
    source = tmp_path / "iocs.parquet"
    pq.write_table(pa.Table.from_pylist(rows, schema=IOC_SCHEMA), source)
    result = enrich_records(source, tmp_path / "dry", VTConfig(), live_opt_in=False)
    assert result["mode"] == "DRY_RUN" and result["api_requests"] == 0 and result["contains_api_keys"] is False

