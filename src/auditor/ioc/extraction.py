"""Read-only static IOC extraction from benchmark ZIP members."""
from __future__ import annotations

import ast
import ipaddress
import json
import re
import urllib.parse
import zipfile
import time
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Iterable

import pyarrow as pa
import pyarrow.parquet as pq

from .contracts import IOC_SCHEMA, IOC_SCHEMA_VERSION, TOOL_VERSION
from .trace import TraceWriter
from .util import git_metadata, sha256_bytes, sha256_file, stable_id, utc_now, write_json

CASE_RE = re.compile(r"^case_\d+$")
URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
HOST_PORT_RE = re.compile(r"(?<![\w.-])(?:\[([0-9a-fA-F:]+)\]|((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}|localhost)):(\d{1,5})(?!\d)")
IP_RE = re.compile(r"(?<![\w:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}:[0-9a-fA-F:]{2,})(?![\w:])")
DOMAIN_RE = re.compile(r"(?<![\w@.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![\w.-])")
GENERIC_TLDS = {"com", "org", "net", "edu", "gov", "mil", "int", "io", "ai", "app", "dev", "cloud", "info", "biz", "me", "co", "xyz", "online", "site", "tech", "store", "test", "example", "invalid", "localhost"}
NON_DOMAIN_SUFFIXES = {"py", "js", "ts", "md", "txt", "json", "yaml", "yml", "toml", "ini", "cfg", "conf", "log", "lock", "read", "write", "get", "set", "find", "select", "append", "replace", "strip", "startswith", "endswith", "lower", "upper", "string", "name", "parent", "children", "attrs", "content", "title", "url", "parse", "sleep", "exit", "close", "launch", "goto", "frame", "match", "search", "sub", "group", "end", "fromhex", "markdownify", "update", "decompose", "unwrap"}
TEXT_EXTENSIONS = {".md", ".txt", ".rst", ".html", ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".sh", ".bash", ".zsh", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf"}
CONFIG_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf"}
DOC_NAMES = {"skill.md", "readme.md", "readme", "license", "changelog.md"}


def _member_identity(name: str) -> tuple[str, str] | None:
    parts = PurePosixPath(name).parts
    for index, part in enumerate(parts):
        if CASE_RE.fullmatch(part) and index + 1 < len(parts):
            relative = PurePosixPath(*parts[index + 1:]).as_posix()
            if relative.startswith("../") or relative == "..":
                return None
            return part, relative
    return None


def _position(text: str, start: int, end: int) -> tuple[int, int, int, int]:
    before = text[:start]
    line_start = before.count("\n") + 1
    column_start = start - (before.rfind("\n") + 1)
    matched = text[start:end]
    line_end = line_start + matched.count("\n")
    column_end = (len(matched.rsplit("\n", 1)[-1]) if "\n" in matched else column_start + len(matched))
    return line_start, line_end, column_start, column_end


def _trim_url(value: str) -> str:
    return value.rstrip(".,;:!?)]}")


def normalize_url(value: str) -> str | None:
    value = _trim_url(value)
    try:
        parsed = urllib.parse.urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = parsed.port
        netloc = f"[{host}]" if ":" in host else host
        if port and not ((parsed.scheme.lower() == "http" and port == 80) or (parsed.scheme.lower() == "https" and port == 443)):
            netloc += f":{port}"
        path = urllib.parse.quote(urllib.parse.unquote(parsed.path or "/"), safe="/%:@!$&'()*+,;=-._~")
        return urllib.parse.urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))
    except (ValueError, UnicodeError):
        return None


def _source_kind(path: str, line: str) -> str:
    pure = PurePosixPath(path)
    if pure.name.lower() in DOC_NAMES or pure.suffix.lower() in {".md", ".txt"}:
        return "DOCUMENT"
    if pure.suffix.lower() in CONFIG_EXTENSIONS:
        return "CONFIG"
    stripped = line.lstrip()
    if stripped.startswith(("#", "//", "/*", "*")):
        return "COMMENT"
    return "SOURCE_CODE"


def _plausible_domain(value: str) -> bool:
    labels = value.lower().rstrip(".").split(".")
    suffix = labels[-1]
    if suffix in NON_DOMAIN_SUFFIXES:
        return False
    if not (suffix in GENERIC_TLDS or (len(suffix) == 2 and suffix.isalpha()) or suffix.startswith("xn--")):
        return False
    # Reject common dotted identifiers; real domains normally have a known/cc suffix.
    return len(labels) >= 2 and all(label and len(label) <= 63 for label in labels)


def _python_literal_spans(text: str) -> set[tuple[int, int, int, int]]:
    spans: set[tuple[int, int, int, int]] = set()
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return spans
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and hasattr(node, "end_lineno"):
            spans.add((node.lineno, node.end_lineno, node.col_offset, node.end_col_offset))
    return spans


def _make_record(case_id: str, path: str, source_sha: str, ioc_type: str, value: str,
                 source_kind: str, method: str, span: tuple[int, int, int, int],
                 resolution: str, flags: Iterable[str] = ()) -> dict:
    line_start, line_end, col_start, col_end = span
    evidence_ref = f"source-sha256:{source_sha}:L{line_start}-L{line_end}:C{col_start}-C{col_end}"
    ioc_id = stable_id("ioc", case_id, path, ioc_type, value, line_start, line_end, col_start, col_end, source_sha)
    return {
        "ioc_id": ioc_id, "case_id": case_id, "relative_path": path,
        "source_sha256": source_sha, "ioc_type": ioc_type, "normalized_value": value,
        "source_kind": source_kind, "extraction_method": method,
        "line_start": line_start, "line_end": line_end, "column_start": col_start, "column_end": col_end,
        "ast_entity_id": None, "operation_id": None, "flow_id": None,
        "evidence_ref": evidence_ref, "resolution_status": resolution,
        "observation_status": "DOCUMENT_REFERENCE" if source_kind in {"DOCUMENT", "COMMENT"} else ("CONFIG_REFERENCE" if source_kind == "CONFIG" else resolution),
        "uncertainty_flags": sorted(set(flags)), "schema_version": IOC_SCHEMA_VERSION,
    }


def extract_text(case_id: str, path: str, data: bytes) -> list[dict]:
    text = data.decode("utf-8", errors="strict")
    source_sha = sha256_bytes(data)
    python_spans = _python_literal_spans(text) if PurePosixPath(path).suffix.lower() == ".py" else set()
    rows: list[dict] = []
    occupied: set[tuple[int, int]] = set()
    for match in URL_RE.finditer(text):
        raw = _trim_url(match.group())
        normalized = normalize_url(raw)
        if not normalized:
            continue
        end = match.start() + len(raw)
        occupied.add((match.start(), end))
        span = _position(text, match.start(), end)
        line = text.splitlines()[span[0] - 1] if text.splitlines() else ""
        kind = _source_kind(path, line)
        method = "python_ast_string_literal" if any(span[0] >= s[0] and span[1] <= s[1] and span[2] >= s[2] for s in python_spans) else ("structured_config_text" if kind == "CONFIG" else "bounded_regex")
        flags = ["NOT_EXECUTION_EVIDENCE"] if kind in {"DOCUMENT", "COMMENT"} else []
        rows.append(_make_record(case_id, path, source_sha, "URL", normalized, kind, method, span, "STATIC_LITERAL", flags))
        parsed = urllib.parse.urlsplit(normalized)
        host = parsed.hostname or ""
        host_type = "IP_ADDRESS" if _valid_ip(host) else "DOMAIN"
        rows.append(_make_record(case_id, path, source_sha, host_type, host.lower(), kind, "derived_from_url", span, "STATIC_RESOLVED", flags + ["DERIVED_FROM_URL"]))
        if parsed.path and parsed.path != "/":
            rows.append(_make_record(case_id, path, source_sha, "ENDPOINT_PATH", parsed.path, kind, "derived_from_url", span, "STATIC_RESOLVED", flags + ["HOST_CONTEXT_REQUIRED"]))
        if parsed.port:
            hp = f"[{host}]:{parsed.port}" if ":" in host else f"{host}:{parsed.port}"
            rows.append(_make_record(case_id, path, source_sha, "HOST_PORT", hp, kind, "derived_from_url", span, "STATIC_RESOLVED", flags + ["DERIVED_FROM_URL"]))
    for match in HOST_PORT_RE.finditer(text):
        if any(match.start() >= start and match.end() <= end for start, end in occupied):
            continue
        host, port = (match.group(1) or match.group(2)), int(match.group(3))
        if port > 65535 or (":" in host and not _valid_ip(host)):
            continue
        span = _position(text, match.start(), match.end())
        line = text.splitlines()[span[0] - 1] if text.splitlines() else ""
        kind = _source_kind(path, line)
        normalized = f"[{host.lower()}]:{port}" if ":" in host else f"{host.lower()}:{port}"
        rows.append(_make_record(case_id, path, source_sha, "HOST_PORT", normalized, kind, "bounded_regex", span, "STATIC_LITERAL"))
    for match in IP_RE.finditer(text):
        if any(match.start() >= start and match.end() <= end for start, end in occupied):
            continue
        value = match.group()
        if not _valid_ip(value):
            continue
        normalized = ipaddress.ip_address(value).compressed.lower()
        span = _position(text, match.start(), match.end())
        line = text.splitlines()[span[0] - 1] if text.splitlines() else ""
        rows.append(_make_record(case_id, path, source_sha, "IP_ADDRESS", normalized, _source_kind(path, line), "bounded_regex", span, "STATIC_LITERAL"))
    for match in DOMAIN_RE.finditer(text):
        if any(match.start() >= start and match.end() <= end for start, end in occupied):
            continue
        value = match.group().lower().rstrip(".")
        if not _plausible_domain(value):
            continue
        span = _position(text, match.start(), match.end())
        line = text.splitlines()[span[0] - 1] if text.splitlines() else ""
        rows.append(_make_record(case_id, path, source_sha, "DOMAIN", value, _source_kind(path, line), "bounded_regex", span, "STATIC_LITERAL", ["STANDALONE_DOMAIN_HEURISTIC"]))
    # Preserve unresolved endpoint construction without inventing a completed URL.
    for line_no, line in enumerate(text.splitlines(), 1):
        if re.search(r"(?i)(https?://|\burl\b|endpoint|hostname).*(\{[^}]+\}|\$\{|\+\s*\w+)", line):
            start = len(line) - len(line.lstrip())
            symbolic = "unresolved:" + sha256_bytes(line.strip().encode("utf-8"))[:16]
            rows.append(_make_record(case_id, path, source_sha, "DYNAMIC_ENDPOINT", symbolic, _source_kind(path, line), "dynamic_expression_marker", (line_no, line_no, start, len(line)), "DYNAMIC_UNRESOLVED", ["VALUE_NOT_MATERIALIZED"]))
    unique = {row["ioc_id"]: row for row in rows}
    return sorted(unique.values(), key=lambda row: (row["line_start"], row["column_start"], row["ioc_type"], row["normalized_value"]))


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _verified_manifest_artifact(manifest: dict, directory: Path, filename: str) -> None:
    expected = manifest.get("outputs", {}).get(filename)
    if isinstance(expected, dict):
        expected = expected.get("sha256")
    path = directory / filename
    if not path.is_file():
        raise ValueError(f"Missing context artifact: {path}")
    if expected and sha256_file(path) != expected:
        raise ValueError(f"Context artifact hash mismatch: {filename}")


def load_context(mg2_dir: Path | None, case_ids: set[str], *, mg2a_dir: Path | None = None,
                 mg2b_dir: Path | None = None, dataset_tree_sha256: str | None = None) -> tuple[list[dict], list[dict], dict]:
    if mg2_dir and (mg2a_dir or mg2b_dir):
        raise ValueError("Use either --mg2-dir or the RSA --mg2a-dir/--mg2b-dir pair, not both")
    filters = [("case_id", "in", sorted(case_ids))] if case_ids else None
    if mg2_dir:
        operation_path, flow_path = mg2_dir / "unified_operations.parquet", mg2_dir / "unified_flows.parquet"
        if not operation_path.is_file() or not flow_path.is_file():
            raise ValueError("MG2 unified operations/flows are required for context linking")
        operations = pq.read_table(operation_path, filters=filters).to_pylist()
        flows = pq.read_table(flow_path, filters=filters).to_pylist()
        return operations, flows, {"context_type": "skilltrustbench_mg2_unified_v2", "mg2_dir": str(mg2_dir)}
    if mg2a_dir or mg2b_dir:
        if not mg2a_dir or not mg2b_dir:
            raise ValueError("RSA context linking requires both --mg2a-dir and --mg2b-dir")
        a_manifest_path = mg2a_dir / "rsa_mg2a_manifest.json"
        b_manifest_path = mg2b_dir / "rsa_mg2b_manifest.json"
        if not a_manifest_path.is_file() or not b_manifest_path.is_file():
            raise ValueError("RSA MG2A/MG2B manifests are required")
        a_manifest = json.loads(a_manifest_path.read_text(encoding="utf-8"))
        b_manifest = json.loads(b_manifest_path.read_text(encoding="utf-8"))
        if a_manifest.get("schema_version") != "rsa_mg2a_operations_v1" or b_manifest.get("schema_version") != "rsa_mg2b_flows_v1":
            raise ValueError("Unsupported RSA MG2 schema")
        hashes = {a_manifest.get("dataset_tree_sha256"), b_manifest.get("dataset_tree_sha256")}
        if len(hashes) != 1 or (dataset_tree_sha256 and hashes != {dataset_tree_sha256}):
            raise ValueError("RSA directory and MG2 artifacts do not share one dataset tree hash")
        op_name, flow_name = "rsa_mg2a_operation_candidates.parquet", "rsa_mg2b_flow_candidates.parquet"
        _verified_manifest_artifact(a_manifest, mg2a_dir, op_name)
        _verified_manifest_artifact(b_manifest, mg2b_dir, flow_name)
        raw_operations = pq.read_table(mg2a_dir / op_name, filters=filters).to_pylist()
        operations = [{**row, "ast_entity_id": row["source_ast_entity_id"]} for row in raw_operations]
        flows = pq.read_table(mg2b_dir / flow_name, filters=filters).to_pylist()
        operation_ids = {row["operation_id"] for row in operations}
        bad_flows = [row["flow_id"] for row in flows if row["source_operation_id"] not in operation_ids or row["sink_operation_id"] not in operation_ids]
        if bad_flows:
            raise ValueError(f"RSA MG2B contains flow endpoints outside selected MG2A operations: {len(bad_flows)}")
        return operations, flows, {
            "context_type": "rsa_mg2a_mg2b_v1", "dataset_tree_sha256": next(iter(hashes)),
            "mg2a_dir": str(mg2a_dir), "mg2b_dir": str(mg2b_dir),
            "mg2a_manifest_sha256": sha256_file(a_manifest_path), "mg2b_manifest_sha256": sha256_file(b_manifest_path),
        }
    return [], [], {"context_type": "none"}


def link_context(rows: list[dict], operations: list[dict], flows: list[dict]) -> tuple[int, int]:
    by_file: dict[tuple[str, str], list[dict]] = {}
    for operation in operations:
        by_file.setdefault((operation["case_id"], operation["relative_path"]), []).append(operation)
    flow_by_operation: dict[str, list[dict]] = {}
    for flow in flows:
        flow_by_operation.setdefault(flow["source_operation_id"], []).append(flow)
        flow_by_operation.setdefault(flow["sink_operation_id"], []).append(flow)
    op_links = flow_links = 0
    for row in rows:
        candidates = [op for op in by_file.get((row["case_id"], row["relative_path"]), []) if op["line_start"] <= row["line_end"] and op["line_end"] >= row["line_start"]]
        # Exact-span overlap in the same hashed source occurrence; ambiguous matches remain unresolved.
        if len(candidates) == 1:
            operation = candidates[0]
            row["operation_id"] = operation["operation_id"]
            row["ast_entity_id"] = operation["ast_entity_id"]
            op_links += 1
            linked_flows = [flow for flow in flow_by_operation.get(operation["operation_id"], []) if flow["case_id"] == row["case_id"] and flow["relative_path"] == row["relative_path"]]
            if len(linked_flows) == 1:
                row["flow_id"] = linked_flows[0]["flow_id"]
                flow_links += 1
            elif len(linked_flows) > 1:
                row["uncertainty_flags"] = sorted(set(row["uncertainty_flags"] + ["MULTIPLE_MATCHING_FLOWS"]))
        elif len(candidates) > 1:
            row["uncertainty_flags"] = sorted(set(row["uncertainty_flags"] + ["AMBIGUOUS_OPERATION_SPAN"]))
    return op_links, flow_links


def run_extraction(archive: Path | None, output_dir: Path, case_ids: set[str] | None = None,
                   limit_cases: int | None = None, mg2_dir: Path | None = None,
                   max_source_bytes: int = 16 * 1024 * 1024, *, benchmark_dir: Path | None = None,
                   mg2a_dir: Path | None = None, mg2b_dir: Path | None = None) -> dict:
    if (archive is None) == (benchmark_dir is None):
        raise ValueError("Exactly one of benchmark ZIP or benchmark directory is required")
    if limit_cases is not None and limit_cases <= 0:
        raise ValueError("--limit-cases must be positive")
    directory_snapshot = None
    if benchmark_dir is not None:
        from .inputs import snapshot_directory
        directory_snapshot = snapshot_directory(benchmark_dir, case_ids, limit_cases)
        resolved_output = output_dir.expanduser().resolve()
        if resolved_output == directory_snapshot.root or directory_snapshot.root in resolved_output.parents:
            raise ValueError("Output directory must not be inside the benchmark directory")
    started = utc_now()
    started_monotonic = time.perf_counter()
    run_id = output_dir.name
    output_dir.mkdir(parents=True, exist_ok=False)
    trace = TraceWriter(output_dir / "pipeline_events.jsonl", run_id)
    source_input = benchmark_dir if benchmark_dir is not None else archive
    trace.emit("RUN_STARTED", "EXTRACT", "STARTED", source_artifact=str(source_input))
    all_rows: list[dict] = []
    failures: list[dict] = []
    files: list[dict] = []
    decoded_files: list[tuple[str, str]] = []
    files_with_ioc: set[tuple[str, str]] = set()

    def process_bytes(case_id: str, relative: str, data: bytes, expected_sha: str | None = None) -> None:
        source_sha = sha256_bytes(data)
        if expected_sha and source_sha != expected_sha:
            failures.append({"case_id": case_id, "relative_path": relative, "reason": "SOURCE_SHA256_CHANGED_DURING_RUN"})
            trace.emit("IOC_SKIPPED", "EXTRACT", "FAILED", case_id=case_id, details={"relative_path": relative, "reason": "SOURCE_SHA256_CHANGED_DURING_RUN"})
            return
        files.append({"case_id": case_id, "relative_path": relative, "sha256": source_sha, "size_bytes": len(data)})
        trace.emit("SOURCE_VERIFIED", "EXTRACT", "SUCCEEDED", case_id=case_id, source_artifact=relative, details={"source_sha256": source_sha, "size_bytes": len(data)})
        try:
            extracted = extract_text(case_id, relative, data)
        except UnicodeDecodeError:
            failures.append({"case_id": case_id, "relative_path": relative, "reason": "INVALID_UTF8"})
            trace.emit("IOC_SKIPPED", "EXTRACT", "SKIPPED", case_id=case_id, details={"relative_path": relative, "reason": "INVALID_UTF8"})
            return
        decoded_files.append((case_id, relative))
        if extracted:
            files_with_ioc.add((case_id, relative))
        all_rows.extend(extracted)
        for row in extracted:
            trace.emit("IOC_EXTRACTED", "EXTRACT", "SUCCEEDED", case_id=case_id, ioc_id=row["ioc_id"], source_artifact=relative, details={"ioc_type": row["ioc_type"], "source_kind": row["source_kind"]})
            trace.emit("IOC_NORMALIZED", "NORMALIZE", "SUCCEEDED", case_id=case_id, ioc_id=row["ioc_id"], details={"ioc_type": row["ioc_type"]})

    if directory_snapshot is not None:
        selected_ids = list(directory_snapshot.case_ids)
        trace.emit("INPUT_VALIDATED", "EXTRACT", "SUCCEEDED", details={
            "input_type": "directory", "layout": directory_snapshot.layout, "case_count": len(selected_ids),
            "dataset_tree_sha256": directory_snapshot.dataset_tree_sha256,
            "dataset_case_count": directory_snapshot.dataset_case_count, "dataset_file_count": directory_snapshot.dataset_file_count,
        })
        for item in directory_snapshot.skipped:
            failures.append({"case_id": None, **item})
            trace.emit("IOC_SKIPPED", "EXTRACT", "SKIPPED", source_artifact=item["relative_path"], details={"reason": item["reason"]})
        for item in directory_snapshot.files:
            if not item.extraction_eligible:
                failures.append({"case_id": item.case_id, "relative_path": item.relative_path, "reason": "UNSUPPORTED_FILE_TYPE"})
                trace.emit("IOC_SKIPPED", "EXTRACT", "SKIPPED", case_id=item.case_id, source_artifact=item.relative_path, details={"reason": "UNSUPPORTED_FILE_TYPE"})
                continue
            if item.size_bytes > max_source_bytes:
                failures.append({"case_id": item.case_id, "relative_path": item.relative_path, "reason": "MAX_SOURCE_BYTES"})
                trace.emit("IOC_SKIPPED", "EXTRACT", "SKIPPED", case_id=item.case_id, details={"relative_path": item.relative_path, "reason": "MAX_SOURCE_BYTES"})
                continue
            try:
                resolved = item.path.resolve(strict=True)
                if item.path.is_symlink() or (directory_snapshot.root != resolved and directory_snapshot.root not in resolved.parents):
                    raise ValueError("PATH_OR_SYMLINK_REJECTED")
                data = item.path.read_bytes()
            except (OSError, ValueError) as exc:
                failures.append({"case_id": item.case_id, "relative_path": item.relative_path, "reason": f"SOURCE_READ_REJECTED:{type(exc).__name__}"})
                continue
            process_bytes(item.case_id, item.relative_path, data, item.sha256)
        input_artifact = {"benchmark_dir": {"path": str(directory_snapshot.root), "layout": directory_snapshot.layout,
                           "dataset_tree_sha256": directory_snapshot.dataset_tree_sha256,
                           "dataset_case_count": directory_snapshot.dataset_case_count,
                           "dataset_file_count": directory_snapshot.dataset_file_count}}
        dataset_tree_hash = directory_snapshot.dataset_tree_sha256
        selected_source_file_count = len(directory_snapshot.files)
    else:
        assert archive is not None
        archive_hash = sha256_file(archive)
        selected: dict[str, list[tuple[zipfile.ZipInfo, str]]] = {}
        with zipfile.ZipFile(archive) as bundle:
            for info in bundle.infolist():
                identity = _member_identity(info.filename)
                if info.is_dir() or not identity:
                    continue
                current_case, relative = identity
                if case_ids and current_case not in case_ids:
                    continue
                if PurePosixPath(relative).suffix.lower() not in TEXT_EXTENSIONS and PurePosixPath(relative).name.lower() not in DOC_NAMES:
                    continue
                selected.setdefault(current_case, []).append((info, relative))
            selected_ids = sorted(selected)
            if limit_cases is not None:
                selected_ids = selected_ids[:limit_cases]
            if not selected_ids:
                raise ValueError("No matching benchmark cases were found")
            trace.emit("INPUT_VALIDATED", "EXTRACT", "SUCCEEDED", details={"input_type": "zip", "case_count": len(selected_ids), "archive_sha256": archive_hash})
            for current_case in selected_ids:
                for info, relative in selected[current_case]:
                    if info.file_size > max_source_bytes:
                        failures.append({"case_id": current_case, "relative_path": relative, "reason": "MAX_SOURCE_BYTES"})
                        trace.emit("IOC_SKIPPED", "EXTRACT", "SKIPPED", case_id=current_case, details={"relative_path": relative, "reason": "MAX_SOURCE_BYTES"})
                        continue
                    process_bytes(current_case, relative, bundle.read(info))
        input_artifact = {"benchmark_zip": {"path": str(archive), "sha256": archive_hash}}
        dataset_tree_hash = None
        selected_source_file_count = len(files)
    operations, flows, context_meta = load_context(mg2_dir, set(selected_ids), mg2a_dir=mg2a_dir, mg2b_dir=mg2b_dir, dataset_tree_sha256=dataset_tree_hash)
    operation_links, flow_links = link_context(all_rows, operations, flows)
    for row in all_rows:
        if row["operation_id"]:
            trace.emit("IOC_LINKED", "LINK_CONTEXT", "SUCCEEDED", case_id=row["case_id"], ioc_id=row["ioc_id"], operation_id=row["operation_id"], details={"flow_linked": bool(row["flow_id"])})
    pq.write_table(pa.Table.from_pylist(all_rows, schema=IOC_SCHEMA), output_dir / "ioc_records.parquet", compression="zstd")
    write_json(output_dir / "source_inventory.json", files)
    write_json(output_dir / "extraction_failures.json", failures)
    distribution = Counter(row["ioc_type"] for row in all_rows)
    trace.emit("ARTIFACT_PERSISTED", "PERSIST", "SUCCEEDED", output_artifact=str(output_dir), details={"ioc_count": len(all_rows)})
    trace.emit("RUN_COMPLETED", "PERSIST", "SUCCEEDED", output_artifact=str(output_dir))
    outputs = {}
    for name in ("ioc_records.parquet", "source_inventory.json", "extraction_failures.json", "pipeline_events.jsonl"):
        path = output_dir / name
        outputs[name] = {"sha256": sha256_file(path), "size_bytes": path.stat().st_size}
    manifest = {
        "run_id": run_id, "started_at_utc": started, "completed_at_utc": utc_now(),
        "runtime_seconds": round(time.perf_counter() - started_monotonic, 6), "git": git_metadata(),
        "tool": {"name": "kltn-auditor-ioc", "version": TOOL_VERSION}, "schema_version": IOC_SCHEMA_VERSION,
        "mode": "offline_static", "input_type": "directory" if benchmark_dir is not None else "zip",
        "dataset_scope": {"case_ids": selected_ids, "case_count": len(selected_ids),
                          "selected_source_file_count": selected_source_file_count,
                          "read_file_count": len(files), "decoded_text_file_count": len(decoded_files),
                          "files_with_ioc_count": len(files_with_ioc)},
        "input_artifacts": {**input_artifact, "code_context": context_meta},
        "output_artifacts": outputs, "ioc_count": len(all_rows), "ioc_type_distribution": dict(sorted(distribution.items())),
        "deduplicated_count": len(all_rows), "operation_link_count": operation_links, "flow_link_count": flow_links,
        "eligible_count": 0, "skipped_count": len(failures), "api_request_count": 0, "cache_hits": 0,
        "rate_limit_events": 0, "failover_events": 0, "error_distribution": dict(Counter(item["reason"] for item in failures)),
        "validation_status": "pending_independent_validation", "contains_runtime_observation": False,
    }
    write_json(output_dir / "manifest.json", manifest)
    return manifest

