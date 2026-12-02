"""Read-only, hash-bound entrypoint and workflow evidence for defensive review."""
from __future__ import annotations

import ast
import hashlib
import json
import math
import platform
import re
import stat
import time
import tracemalloc
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from statistics import median

import pyarrow

from .canonical import _rows, _sha
from .contracts import canonical_json
from .risk_retrieval import PACKET_SCHEMA, _json, _jsonl
from .risk_search import _index, _write_json, _write_jsonl

SCHEMA = "graph_evidence_packet_v2"
MAX_PARSE_BYTES = 256 * 1024
CONTEXT_LIMIT = 8
SCRIPT_EXTENSIONS = {".sh", ".py", ".js"}
COMMAND_START = re.compile(
    r"^\s*(?:\$\s+)?(?:(?:python3?|bash|sh|node)\s+)?"
    r"(?P<path>(?:\./)?[A-Za-z0-9_./-]+\.(?:py|sh|js))(?=\s|$)"
)
BIN_DECLARATION = re.compile(r'"bins"\s*:\s*(\[[^\]\n]{0,512}\])')


def verified_source(root: Path, row):
    """Return verified bytes or a bounded status. Do not follow reparse points."""
    rel = PurePosixPath(row["dataset_relative_path"])
    if (not rel.parts or rel.is_absolute() or ".." in rel.parts
            or any(":" in part or "\\" in part for part in rel.parts)):
        return "UNSAFE_PATH", None
    path = root
    try:
        for part in rel.parts:
            path = path / part
            metadata = path.lstat()
            if path.is_symlink() or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                return "UNSAFE_PATH", None
        if not stat.S_ISREG(metadata.st_mode):
            return "UNSAFE_PATH", None
        digest = hashlib.sha256()
        data = bytearray()
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(64 * 1024), b""):
                digest.update(block)
                if len(data) <= MAX_PARSE_BYTES:
                    data.extend(block[:MAX_PARSE_BYTES + 1 - len(data)])
        if digest.hexdigest() != row["file_sha256"]:
            return "HASH_MISMATCH", None
        if len(data) > MAX_PARSE_BYTES:
            return "VERIFIED_OVER_PARSE_LIMIT", None
        return "VERIFIED", bytes(data)
    except FileNotFoundError:
        return "SOURCE_MISSING", None
    except OSError:
        return "SOURCE_UNREADABLE", None


def documented_script_lines(text, known_paths):
    """Match literal script references from command examples, with no shell evaluation."""
    shell_fence = False
    fence_marker = None
    for line_number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        match = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
        if match:
            marker, info = match.groups()
            if fence_marker is None:
                fence_marker = marker
                shell_fence = info.strip().casefold() in {"sh", "shell", "bash", "console", "shell-session"}
            elif not info.strip() and marker[0] == fence_marker[0] and len(marker) >= len(fence_marker):
                fence_marker, shell_fence = None, False
            continue
        for snippet in ([line] if shell_fence else re.findall(r"`([^`\n]+)`", line) if not fence_marker else []):
            token = COMMAND_START.match(snippet)
            if token:
                path = token["path"].removeprefix("./")
                if path in known_paths:
                    yield path, line_number


def python_module_entrypoints(data):
    """Return module guard line numbers only. Branch content and predicates stay private."""
    try:
        module = ast.parse(data)
    except (SyntaxError, ValueError, RecursionError):
        return []
    lines = []
    for statement in module.body:
        if not isinstance(statement, ast.If) or not isinstance(statement.test, ast.Compare):
            continue
        predicate = statement.test
        if len(predicate.ops) != 1 or not isinstance(predicate.ops[0], ast.Eq):
            continue
        left, right = predicate.left, predicate.comparators[0]
        if isinstance(left, ast.Constant):
            left, right = right, left
        if (isinstance(left, ast.Name) and left.id == "__name__"
                and isinstance(right, ast.Constant) and right.value == "__main__"):
            lines.append(statement.lineno)
    return lines


def _decode_doc(data):
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="strict")


def _span(node, line=None):
    result = {"file_node_id": node["node_id"], "file_sha256": node["file_sha256"]}
    if line is not None:
        result.update(line_start=line, line_end=line)
    return result


def case_context(case_id, inventory, files, claims, operations, coverage, root):
    entries, workflows, requirements, observables = [], [], [], []
    source_status = {}
    verified = {}
    for row in inventory:
        rel = row["relative_path"]
        state, data = verified_source(root, row)
        source_status[rel] = state
        if data is not None:
            verified[rel] = data
    known_scripts = {rel for rel in verified if PurePosixPath(rel).suffix.casefold() in SCRIPT_EXTENSIONS}
    if "SKILL.md" in verified:
        try:
            text = _decode_doc(verified["SKILL.md"])
        except UnicodeDecodeError:
            text = ""
        for rel, line in sorted(set(documented_script_lines(text, known_scripts))):
            entries.append({"target_file_node_id": files[rel]["node_id"], "classification": "EXPLICIT_DOCUMENTED",
                            "basis": "LITERAL_SCRIPT_REFERENCE", "callsite_verified": False,
                            "evidence": _span(files["SKILL.md"], line)})
        # Only record the existence and span of a declaration. Bin names remain in the pinned source.
        lines = text.splitlines()
        end = next((i for i, line in enumerate(lines[1:], 1) if line.strip() == "---"), 0) if lines and lines[0].strip() == "---" else 0
        for line_number, line in enumerate(lines[1:end], 2):
            match = BIN_DECLARATION.search(line)
            if match:
                try:
                    values = json.loads(match[1])
                except ValueError:
                    continue
                if values and all(isinstance(value, str) and value for value in values):
                    requirements.append({"kind": "DOCUMENTED_BIN_DECLARATION", "item_count": len(values),
                                         "evidence": _span(files["SKILL.md"], line_number)})
    for rel in sorted(known_scripts):
        node = files[rel]
        mg1 = coverage[rel]
        main_lines = python_module_entrypoints(verified[rel]) if mg1["language_id"] == "python" else []
        for line in main_lines:
            entries.append({"target_file_node_id": node["node_id"], "classification": "STRUCTURALLY_RESOLVED",
                            "basis": "PYTHON_MODULE_MAIN_GUARD", "callsite_verified": False, "evidence": _span(node, line)})
        if not main_lines and all(entry["target_file_node_id"] != node["node_id"] for entry in entries):
            entries.append({"target_file_node_id": node["node_id"], "classification": "INFERRED_CANDIDATE",
                            "basis": "RSA_SCRIPT_SUFFIX", "callsite_verified": False, "evidence": _span(node)})
    for node in claims:
        rel = node["relative_path"]
        if not source_status.get(rel, "").startswith("VERIFIED"):
            continue
        attrs = json.loads(node["attributes_json"])
        if attrs.get("mapping_status") != "VERIFIED":
            continue
        workflows.append({
            "claim_node_id": node["node_id"], "claim_category": attrs["claim_category"],
            "polarity": attrs["polarity"], "modality": attrs["modality"],
            "evidence": {**_span(files[rel]), "line_start": node["line_start"], "line_end": node["line_end"]},
            "status": "DOCUMENTED_CLAIM",
        })
    for node in operations:
        rel = node["relative_path"]
        if not source_status.get(rel, "").startswith("VERIFIED"):
            continue
        attrs = json.loads(node["attributes_json"])
        observables.append({
            "operation_node_id": node["node_id"], "operation_type": attrs["operation_type"],
            "callsite_id": attrs["callsite_id"], "analysis_status": node["analysis_status"], "runtime_observed": False,
            "evidence": {**_span(files[rel]), "line_start": node["line_start"], "line_end": node["line_end"]},
        })
    ready = {
        "execution_targets": "ENTRYPOINT_CANDIDATE" if any(e["classification"] != "INFERRED_CANDIDATE" for e in entries)
                             else "INFERRED_CANDIDATE" if entries else "UNSUPPORTED",
        "required_bins": "DECLARATION_REFERENCE" if requirements else "UNSUPPORTED",
        "skill_usage_descriptions": "GROUNDED_DOCUMENT_CLAIM" if workflows else "UNSUPPORTED",
        "static_risk_targets": "STATIC_OPERATION_EVIDENCE" if observables else "UNSUPPORTED",
        "trigger_surfaces": "UNSUPPORTED",
    }
    return {
        "case_id": case_id, "entrypoint_candidates": entries, "declared_workflows": workflows,
        "required_context_candidates": requirements, "observable_operation_candidates": observables,
        "trigger_conditions": [], "trigger_status": "UNKNOWN", "rsa_mapping_readiness": ready,
        "source_status_counts": dict(Counter(source_status.values())),
        "mg1_language_coverage": dict(Counter(str(row["language_id"] or "UNSUPPORTED") for row in coverage.values())),
    }


def enrich_packet(packet, context, nodes, files):
    case_id = packet["case_id"]
    anchors = {node_id for row in packet["selected_paths"] for node_id in row["node_ids"]}
    if packet["schema_version"] != PACKET_SCHEMA or context["case_id"] != case_id:
        raise ValueError("invalid V1 packet or case")
    if any(key not in nodes or nodes[key]["case_id"] != case_id for key in anchors):
        raise ValueError("unknown or cross-case anchor")
    anchored_files = {files[nodes[key]["relative_path"]]["node_id"] for key in anchors}
    entries = [
        {**row, "relationship_to_selected_path": "SAME_FILE_ONLY"}
        for row in context["entrypoint_candidates"] if row["target_file_node_id"] in anchored_files
    ]
    linked_claims = {row["node_id"] for row in packet["semantic_context"]}
    fields = {
        "entrypoint_candidates": entries,
        "declared_workflows": [dict(row, relationship_to_selected_path=(
            "UNADJUDICATED_SEMANTIC_LINK" if row["claim_node_id"] in linked_claims else "CASE_LEVEL_ONLY"
        )) for row in sorted(context["declared_workflows"], key=lambda r: (
            r["claim_node_id"] not in linked_claims, r["claim_node_id"]))],
        "required_context_candidates": context["required_context_candidates"],
        "observable_operation_candidates": [
            row for row in context["observable_operation_candidates"] if row["operation_node_id"] in anchors
        ],
    }
    truncated = {key: len(rows) - CONTEXT_LIMIT for key, rows in fields.items() if len(rows) > CONTEXT_LIMIT}
    fields = {key: rows[:CONTEXT_LIMIT] for key, rows in fields.items()}
    legal_files = {row["node_id"]: row["file_sha256"] for row in files.values()}
    refs = {}
    for row in (row for rows in fields.values() for row in rows):
        ref = row["evidence"]
        if legal_files.get(ref["file_node_id"]) != ref["file_sha256"]:
            raise ValueError("unknown or cross-case context evidence")
        refs[canonical_json(ref)] = ref
    return {
        **packet, "schema_version": SCHEMA, "input_schema_version": PACKET_SCHEMA, **fields,
        "trigger_conditions": [], "context_evidence_refs": [refs[key] for key in sorted(refs)],
        "context_status": {"entrypoint": "SAME_FILE_CANDIDATES" if entries else "UNRESOLVED",
                           "trigger": "UNKNOWN", "runtime_observation": "UNAVAILABLE"},
        "missing_context": ["PATH_TO_ENTRYPOINT", "TRIGGER_CONDITION", "RUNTIME_PRECONDITIONS"]
                           + ([] if fields["declared_workflows"] else ["DECLARED_WORKFLOW"]),
        "context_flags": ["STATIC_ONLY", "DOCUMENTATION_UNTRUSTED", "SAME_FILE_DOES_NOT_ESTABLISH_REACHABILITY"],
        "context_v2_truncated": truncated,
    }


def _group(rows, key="case_id"):
    result = defaultdict(list)
    for row in rows:
        result[row[key]].append(row)
    return result


def recover_context(graph_dir: Path, retrieval_dir: Path, inventory_dir: Path, mg1_dir: Path,
                    source_root: Path, output_dir: Path, *, validate_only=False):
    if any(output_dir.resolve().is_relative_to(path.resolve()) for path in
           (graph_dir, retrieval_dir, inventory_dir, mg1_dir, source_root)):
        raise ValueError("output must be outside input directories")
    started = time.perf_counter()
    graph_file = graph_dir / "graph_manifest.json"
    graph, graph_hash = _json(graph_file), _sha(graph_file)
    tree_hash = graph["dataset"]["tree_sha256"]
    packet_file = retrieval_dir / "graph_evidence_packets.jsonl"
    retrieval_file = retrieval_dir / "retrieval_manifest.json"
    retrieval = _json(retrieval_file)
    if (retrieval["provenance"]["graph_manifest_sha256"] != graph_hash
            or retrieval["provenance"]["dataset_tree_sha256"] != tree_hash
            or retrieval["artifacts"][packet_file.name] != _sha(packet_file)):
        raise ValueError("retrieval lineage mismatch")
    for name in ("canonical_nodes.parquet", "canonical_evidence.parquet", "rsa_case_crosswalk.parquet"):
        if graph["outputs"][name]["sha256"] != _sha(graph_dir / name):
            raise ValueError(f"canonical hash mismatch: {name}")
    for key, directory, manifest_name, filename in (
        ("inventory", inventory_dir, "inventory_manifest.json", "files.parquet"),
        ("mg1", mg1_dir, "manifest.json", "file_coverage.parquet"),
    ):
        manifest_path = directory / manifest_name
        manifest = _json(manifest_path)
        if (graph["inputs"][key]["manifest_sha256"] != _sha(manifest_path)
                or manifest["dataset_tree_sha256"] != tree_hash
                or manifest["outputs"][filename] != _sha(directory / filename)):
            raise ValueError(f"{key} lineage mismatch")
    inventory = _group(_rows(inventory_dir / "files.parquet"))
    mg1 = _group(_rows(mg1_dir / "file_coverage.parquet"))
    nodes = _index(_rows(graph_dir / "canonical_nodes.parquet"), "node_id")
    evidence = _index(_rows(graph_dir / "canonical_evidence.parquet"), "evidence_node_id")
    by_case = _group(nodes.values())
    crosswalk = _index(_rows(graph_dir / "rsa_case_crosswalk.parquet"), "canonical_case_id")
    if set(crosswalk) != set(inventory) or set(crosswalk) != set(mg1):
        raise ValueError("case inventory mismatch")
    packet_rows = _jsonl(packet_file)
    packet_keys = {(row["case_id"], row["hypothesis_id"], row["k"]) for row in packet_rows}
    packets_by_case = _group(packet_rows)
    if len(packet_keys) != len(packet_rows) or set(packets_by_case) - crosswalk.keys():
        raise ValueError("duplicate or unknown V1 packet case")
    for row in packet_rows:
        if any(ref not in evidence or evidence[ref]["case_id"] != row["case_id"]
               for ref in row["source_evidence_refs"]):
            raise ValueError("invalid V1 source evidence")
    source_root = source_root.resolve(strict=True)
    cases, packets, timings = [], [], []
    for case_id, identity in sorted(crosswalk.items()):
        tick = time.perf_counter()
        if identity["dataset_tree_sha256"] != tree_hash:
            raise ValueError("invalid crosswalk tree")
        members = by_case[case_id]
        files = _index([r for r in members if r["node_type"] == "File"], "relative_path")
        coverage = _index(mg1[case_id], "relative_path")
        inventory_index = _index(inventory[case_id], "relative_path")
        if (set(files) != set(coverage) or set(files) != set(inventory_index)
                or identity["skill_md_sha256"] != files.get("SKILL.md", {}).get("file_sha256")):
            raise ValueError("case files or SKILL.md hash differ")
        for rel, row in inventory_index.items():
            if (row["skill_id"] != identity["skill_id"] or row["file_sha256"] != files[rel]["file_sha256"]
                    or row["file_sha256"] != coverage[rel]["file_sha256"]):
                raise ValueError("file provenance mismatch")
        local = case_context(
            case_id, inventory[case_id], files, [n for n in members if n["node_type"] == "SemanticClaim"],
            [n for n in members if n["node_type"] == "Operation"], coverage, source_root,
        )
        cases.append(local)
        for packet in sorted(packets_by_case.get(case_id, ()), key=lambda row: (row["hypothesis_id"], row["k"])):
            packets.append(enrich_packet(packet, local, nodes, files))
        timings.append((time.perf_counter() - tick) * 1000)
    classes = ("EXPLICIT_DOCUMENTED", "STRUCTURALLY_RESOLVED", "INFERRED_CANDIDATE")
    readiness = {
        field: dict(Counter(row["rsa_mapping_readiness"][field] for row in cases))
        for field in sorted(cases[0]["rsa_mapping_readiness"])
    } if cases else {}
    source_counts = Counter()
    for row in cases:
        source_counts.update(row["source_status_counts"])
    sizes = [len(canonical_json(p).encode("utf-8")) for p in packets]
    metrics = {
        "schema_version": "rsa_context_coverage_v1", "status": "PASS", "cases": len(cases),
        "cases_with_hypotheses": len(packets_by_case), "packets": len(packets),
        "cases_by_entrypoint_class": {
            value: sum(any(r["classification"] == value for r in row["entrypoint_candidates"]) for row in cases)
            for value in classes
        },
        "cases_with_grounded_trigger": 0,
        "cases_workflow_only": sum(bool(r["declared_workflows"]) and not r["entrypoint_candidates"]
                                   and not r["observable_operation_candidates"] for r in cases),
        "cases_without_documented_or_structural_entrypoint": sum(
            not any(e["classification"] in classes[:2] for e in r["entrypoint_candidates"]) for r in cases),
        "cases_without_verified_execution_chain": len(cases),
        "packets_with_same_file_entrypoint_candidates": sum(bool(p["entrypoint_candidates"]) for p in packets),
        "packets_with_documented_workflows": sum(bool(p["declared_workflows"]) for p in packets),
        "resolvable_context_references": sum(len(p["context_evidence_refs"]) for p in packets),
        "unresolved_context_references": 0, "cross_case_violations": 0,
        "source_status_counts": dict(source_counts), "rsa_readiness": readiness,
        "packet_bytes": {"median": median(sizes) if sizes else None, "max": max(sizes, default=None)},
        "token_proxy": {"method": "ceil(utf8_bytes/4)", "median": median([math.ceil(s / 4) for s in sizes]) if sizes else None,
                        "max": math.ceil(max(sizes) / 4) if sizes else None},
    }
    artifacts = {
        "graph_evidence_packets_v2.jsonl": packets, "rsa_mapping_readiness.jsonl": [
            {"case_id": r["case_id"], "rsa_mapping_readiness": r["rsa_mapping_readiness"]}
            for r in cases
        ], "rsa_case_context.jsonl": cases, "context_validation.json": metrics,
    }
    if validate_only:
        saved = _json(output_dir / "context_manifest.json")
        if (saved["retrieval_manifest_sha256"] != _sha(retrieval_file)
                or saved["graph_manifest_sha256"] != graph_hash
                or saved["dataset_tree_sha256"] != tree_hash):
            raise ValueError("saved context provenance mismatch")
        for name, expected in artifacts.items():
            path = output_dir / name
            reader = _json if name.endswith(".json") else _jsonl
            if saved["artifacts"][name] != _sha(path) or reader(path) != expected:
                raise ValueError(f"context validation mismatch: {name}")
    else:
        output_dir.mkdir(parents=True, exist_ok=False)
        for name, value in artifacts.items():
            writer = _write_json if name.endswith(".json") else _write_jsonl
            writer(output_dir / name, value)
        _write_json(output_dir / "context_manifest.json", {
            "schema_version": "rsa_context_manifest_v1", "graph_manifest_sha256": graph_hash,
            "retrieval_manifest_sha256": _sha(retrieval_file), "dataset_tree_sha256": tree_hash,
            "elapsed_seconds": time.perf_counter() - started,
            "median_case_ms": median(timings) if timings else None,
            "p95_case_ms": sorted(timings)[math.ceil(.95 * len(timings)) - 1] if timings else None,
            "python_peak_bytes": tracemalloc.get_traced_memory()[1] if tracemalloc.is_tracing() else None,
            "python": platform.python_version(), "platform": platform.platform(), "pyarrow": pyarrow.__version__,
            "max_parse_bytes": MAX_PARSE_BYTES, "context_limit_per_group": CONTEXT_LIMIT,
            "artifacts": {name: _sha(output_dir / name) for name in artifacts},
        })
    return metrics
