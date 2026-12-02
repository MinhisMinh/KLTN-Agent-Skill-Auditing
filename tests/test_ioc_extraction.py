from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from auditor.ioc.contracts import IOC_SCHEMA
from auditor.ioc.extraction import extract_text, link_context, run_extraction
from auditor.ioc.inputs import snapshot_directory
from auditor.ioc.util import sha256_file, write_json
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


def _rsa_directory(root: Path) -> Path:
    dataset = root / "rsa"
    for class_name, name in (("benign", "001-safe"), ("malicious", "002-network"), ("malicious", "003-large")):
        skill = dataset / "data" / "skills" / class_name / name
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(f"# {name}\n", encoding="utf-8")
    network = dataset / "data" / "skills" / "malicious" / "002-network"
    (network / "main.py").write_text('requests.post("https://example.org/upload")\nsecret = open("x")\n', encoding="utf-8")
    (network / "bad.txt").write_bytes(b"\xff\xfe")
    (network / "asset.bin").write_bytes(b"\x00\x01")
    (dataset / "data" / "skills" / "malicious" / "003-large" / "large.txt").write_text("x" * 200, encoding="utf-8")
    return dataset


def _rsa_context(root: Path, dataset_hash: str, case_id: str) -> tuple[Path, Path]:
    mg2a, mg2b = root / "mg2a", root / "mg2b"
    mg2a.mkdir(); mg2b.mkdir()
    operations = [
        {"operation_id": "source-op", "case_id": case_id, "relative_path": "main.py", "source_ast_entity_id": "ast-source", "line_start": 2, "line_end": 2},
        {"operation_id": "network-op", "case_id": case_id, "relative_path": "main.py", "source_ast_entity_id": "ast-net", "line_start": 1, "line_end": 1},
    ]
    flows = [{"flow_id": "flow-1", "case_id": case_id, "relative_path": "main.py", "source_operation_id": "source-op", "sink_operation_id": "network-op"}]
    op_path, flow_path = mg2a / "rsa_mg2a_operation_candidates.parquet", mg2b / "rsa_mg2b_flow_candidates.parquet"
    pq.write_table(pa.Table.from_pylist(operations), op_path); pq.write_table(pa.Table.from_pylist(flows), flow_path)
    write_json(mg2a / "rsa_mg2a_manifest.json", {"schema_version": "rsa_mg2a_operations_v1", "dataset_tree_sha256": dataset_hash, "outputs": {op_path.name: sha256_file(op_path)}})
    write_json(mg2b / "rsa_mg2b_manifest.json", {"schema_version": "rsa_mg2b_flows_v1", "dataset_tree_sha256": dataset_hash, "outputs": {flow_path.name: sha256_file(flow_path)}})
    return mg2a, mg2b


def test_directory_adapter_rsa_identity_selection_failures_and_own_context(tmp_path):
    dataset = _rsa_directory(tmp_path)
    snapshot = snapshot_directory(dataset)
    assert snapshot.layout == "rsa_data_skills_v1" and snapshot.dataset_case_count == 3
    assert len(snapshot.case_ids) == len(set(snapshot.case_ids)) == 3
    network_case = next(row.case_id for row in snapshot.files if row.dataset_relative_path.endswith("002-network/main.py"))
    assert network_case.startswith("rsa_")
    assert snapshot_directory(dataset).case_ids == snapshot.case_ids
    mg2a, mg2b = _rsa_context(tmp_path, snapshot.dataset_tree_sha256, network_case)
    before = {row.dataset_relative_path: row.sha256 for row in snapshot.files}
    run = tmp_path / "run"
    manifest = run_extraction(None, run, {network_case}, mg2a_dir=mg2a, mg2b_dir=mg2b,
                              benchmark_dir=dataset, max_source_bytes=100)
    assert manifest["input_type"] == "directory" and manifest["dataset_scope"]["case_count"] == 1
    rows = pq.read_table(run / "ioc_records.parquet").to_pylist()
    linked = [row for row in rows if row["relative_path"] == "main.py" and row["line_start"] == 1]
    assert linked and all(row["operation_id"] == "network-op" and row["flow_id"] == "flow-1" for row in linked)
    failures = json.loads((run / "extraction_failures.json").read_text(encoding="utf-8"))
    assert {row["reason"] for row in failures} >= {"INVALID_UTF8", "UNSUPPORTED_FILE_TYPE"}
    assert validate_extraction(run, mg2a_dir=mg2a, mg2b_dir=mg2b)["valid"]
    after = {row.dataset_relative_path: row.sha256 for row in snapshot_directory(dataset).files}
    assert before == after
    with pytest.raises(ValueError, match="inside the benchmark"):
        run_extraction(None, dataset / "output", benchmark_dir=dataset)
    with pytest.raises(ValueError, match="not found"):
        snapshot_directory(dataset, {"rsa_missing"})


def test_directory_adapter_limit_and_source_size(tmp_path):
    dataset = _rsa_directory(tmp_path)
    run = tmp_path / "limited"
    manifest = run_extraction(None, run, limit_cases=3, benchmark_dir=dataset, max_source_bytes=50)
    assert manifest["dataset_scope"]["case_count"] == 3
    failures = json.loads((run / "extraction_failures.json").read_text(encoding="utf-8"))
    assert any(row["reason"] == "MAX_SOURCE_BYTES" for row in failures)


def test_directory_adapter_does_not_follow_symlink(tmp_path):
    dataset = _rsa_directory(tmp_path)
    outside = tmp_path / "outside.txt"; outside.write_text("https://outside.example.org", encoding="utf-8")
    link = dataset / "data" / "skills" / "benign" / "001-safe" / "escape.txt"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlink creation is unavailable on this Windows configuration")
    snapshot = snapshot_directory(dataset)
    assert any(row["reason"] == "SYMLINK_NOT_FOLLOWED" and row["relative_path"].endswith("escape.txt") for row in snapshot.skipped)
    assert all(row.relative_path != "escape.txt" for row in snapshot.files)

