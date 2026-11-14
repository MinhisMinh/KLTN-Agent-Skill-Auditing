from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from auditor.ioc.contracts import IOC_SCHEMA
from auditor.ioc.extraction import extract_text, link_context, run_extraction
from auditor.ioc.validation import validate_extraction


def test_url_domain_ip_ipv6_port_config_comment_dynamic_and_spans():
    text = b'''# docs https://docs.example.test/help\nurl = "https://Example.COM:8443/upload?q=1"\nip = "8.8.8.8"\nv6 = "[2606:4700:4700::1111]:443"\nurl = f"https://{host}/api"\n'''
    rows = extract_text("case_00001", "config.py", text)
    by_type = {}
    for row in rows: by_type.setdefault(row["ioc_type"], []).append(row)
    assert any(row["normalized_value"] == "https://example.com:8443/upload?q=1" for row in by_type["URL"])
    assert any(row["normalized_value"] == "example.com" and row["resolution_status"] == "STATIC_RESOLVED" for row in by_type["DOMAIN"])
    assert any(row["normalized_value"] == "8.8.8.8" for row in by_type["IP_ADDRESS"])
    assert any(row["normalized_value"] == "[2606:4700:4700::1111]:443" for row in by_type["HOST_PORT"])
    assert by_type["DYNAMIC_ENDPOINT"][0]["resolution_status"] == "DYNAMIC_UNRESOLVED"
    url = next(row for row in rows if row["normalized_value"].startswith("https://example.com:8443"))
    assert (url["line_start"], url["column_start"]) == (2, 7)
    doc = next(row for row in rows if row["normalized_value"].startswith("https://docs.example.test"))
    assert doc["source_kind"] == "COMMENT" and doc["observation_status"] == "DOCUMENT_REFERENCE"
    assert not any(row["normalized_value"] == "console.log" for row in extract_text("case_00001", "main.js", b"console.log('ok')\n"))


@pytest.mark.parametrize("path,expected_kind", [("settings.json", "CONFIG"), ("SKILL.md", "DOCUMENT"), ("main.js", "SOURCE_CODE"), ("run.sh", "SOURCE_CODE")])
def test_ioc_sources_across_config_document_js_shell(path, expected_kind):
    rows = extract_text("case_00001", path, b'curl "https://api.example.org/v1"\n')
    url = next(row for row in rows if row["ioc_type"] == "URL")
    assert url["source_kind"] == expected_kind


def test_deduplication_and_verified_operation_flow_link():
    rows = extract_text("case_00001", "main.py", b'requests.post("https://example.org/upload")\n')
    operations = [{"operation_id": "op1", "case_id": "case_00001", "relative_path": "main.py", "line_start": 1, "line_end": 1, "ast_entity_id": "ast1"}]
    flows = [{"flow_id": "flow1", "case_id": "case_00001", "relative_path": "main.py", "source_operation_id": "src", "sink_operation_id": "op1"}]
    op_count, flow_count = link_context(rows, operations, flows)
    assert len({row["ioc_id"] for row in rows}) == len(rows)
    assert op_count == len(rows) and flow_count == len(rows)
    assert all(row["operation_id"] == "op1" and row["flow_id"] == "flow1" for row in rows)


def _archive(path: Path) -> None:
    with zipfile.ZipFile(path, "w") as bundle:
        bundle.writestr("benchmark/case_00001/main.py", 'requests.get("https://one.example.org/a")\n')
        bundle.writestr("benchmark/case_00002/SKILL.md", "Reference https://two.example.org/docs\n")


def test_offline_pipeline_trace_resume_guard_and_independent_tamper_detection(tmp_path):
    archive = tmp_path / "benchmark.zip"; _archive(archive)
    run = tmp_path / "run"
    manifest = run_extraction(archive, run, case_ids={"case_00001"})
    assert manifest["api_request_count"] == 0 and manifest["ioc_count"] > 0
    actions = {json.loads(line)["action"] for line in (run / "pipeline_events.jsonl").read_text().splitlines()}
    assert {"RUN_STARTED", "INPUT_VALIDATED", "IOC_EXTRACTED", "IOC_NORMALIZED", "ARTIFACT_PERSISTED", "RUN_COMPLETED"} <= actions
    assert validate_extraction(run)["valid"]
    with pytest.raises(FileExistsError): run_extraction(archive, run)
    table = pq.read_table(run / "ioc_records.parquet").to_pylist()
    table[0]["source_sha256"] = "0" * 64
    pq.write_table(pa.Table.from_pylist(table, schema=IOC_SCHEMA), run / "ioc_records.parquet")
    result = validate_extraction(run)
    assert not result["valid"] and any("SOURCE_SHA256_MISMATCH" in error for error in result["errors"])

