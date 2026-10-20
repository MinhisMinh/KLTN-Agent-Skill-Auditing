"""MG1 Python AST entities and directly observed structural relations.

This module parses selected Python source bytes as inert text with the standard
library ``ast`` parser. It never imports or executes benchmark modules.
"""
from __future__ import annotations

import ast
import csv
import hashlib
import json
import platform
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .builder import _check_output_path
from .contracts import (
    AST_SCHEMA_VERSION,
    COVERAGE_COLUMNS,
    EDGE_SCHEMA,
    MG1_COVERAGE_COLUMNS,
    MG1_GRAPH_SCHEMA_VERSION,
    NODE_SCHEMA,
    TOOL_VERSION,
    EdgeType,
    NodeType,
    ProvenanceLevel,
    versioned_attributes,
    versioned_stable_id,
)
from .p1_adapter import P1SchemaError, sha256_file
from .validation import validate_graph_directory, validate_graph_rows


PYTHON_AST_PARSER_VERSION = f"python_ast_{sys.version_info.major}_{sys.version_info.minor}_mg1_v1"
P1_AST_FILE_COLUMNS = (
    "case_id",
    "archive_path",
    "relative_path",
    "extension",
    "size_bytes",
    "sha256",
    "decode_status",
    "static_analysis_status",
)

TRACKED_AST_TYPES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
    ast.ClassDef,
    ast.Import,
    ast.ImportFrom,
    ast.Call,
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
    ast.Match,
)
if hasattr(ast, "TryStar"):
    TRACKED_AST_TYPES = (*TRACKED_AST_TYPES, ast.TryStar)


def _json_attributes(row: dict[str, Any]) -> dict[str, Any]:
    value = json.loads(str(row["attributes_json"]))
    if not isinstance(value, dict):
        raise ValueError(f"node {row['node_id']} has non-object attributes_json")
    return value


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _ast_kind(node: ast.AST) -> str:
    return type(node).__name__


def _span(node: ast.AST) -> tuple[int, int, int | None, int | None]:
    line_start = int(getattr(node, "lineno", 1))
    line_end = int(getattr(node, "end_lineno", line_start) or line_start)
    column_start = getattr(node, "col_offset", None)
    column_end = getattr(node, "end_col_offset", None)
    return line_start, line_end, column_start, column_end


def _entity_details(node: ast.AST) -> dict[str, Any]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return {"declared_name": node.name}
    if isinstance(node, ast.Lambda):
        return {"declared_name": None, "name_status": "not_applicable"}
    if isinstance(node, ast.Import):
        return {
            "imported_modules": sorted(alias.name for alias in node.names),
            "import_level": 0,
        }
    if isinstance(node, ast.ImportFrom):
        prefix = "." * int(node.level or 0)
        module = prefix + (node.module or "")
        return {
            "imported_modules": sorted(
                f"{module}.{alias.name}".rstrip(".") for alias in node.names
            ),
            "import_level": int(node.level or 0),
        }
    if isinstance(node, ast.Call):
        symbol = _dotted_name(node.func)
        return {
            "callee_symbol": symbol,
            "callee_resolution_status": "syntactic_dotted_name" if symbol else "unresolved_syntax",
        }
    return {}


def _ast_node(
    case_id: str,
    relative_path: str,
    file_sha256: str,
    ast_kind: str,
    ordinal: int,
    line_start: int,
    line_end: int,
    column_start: int | None,
    column_end: int | None,
    details: dict[str, Any],
) -> dict[str, Any]:
    node_id = versioned_stable_id(
        AST_SCHEMA_VERSION,
        "node",
        case_id=case_id,
        node_type=NodeType.AST_ENTITY.value,
        relative_path=relative_path,
        parser_version=PYTHON_AST_PARSER_VERSION,
        ast_kind=ast_kind,
        ordinal=ordinal,
        line_start=line_start,
        column_start=column_start,
    )
    span_status = "available" if column_start is not None and column_end is not None else "file_extent"
    return {
        "node_id": node_id,
        "case_id": case_id,
        "node_type": NodeType.AST_ENTITY.value,
        "relative_path": relative_path,
        "attributes_json": versioned_attributes(
            AST_SCHEMA_VERSION,
            ast_kind=ast_kind,
            parser_version=PYTHON_AST_PARSER_VERSION,
            line_start=line_start,
            line_end=line_end,
            column_start=column_start,
            column_end=column_end,
            span_status=span_status,
            evidence_level=ProvenanceLevel.STATIC_STRUCTURE.value,
            **details,
        ),
        "evidence_ref": f"p1:file-sha256:{file_sha256}:L{line_start}-L{line_end}",
    }


def _ast_edge(
    edge_type: EdgeType,
    case_id: str,
    source_node_id: str,
    target_node_id: str,
    evidence_ref: str,
) -> dict[str, Any]:
    return {
        "edge_id": versioned_stable_id(
            AST_SCHEMA_VERSION,
            "edge",
            case_id=case_id,
            edge_type=edge_type.value,
            source_node_id=source_node_id,
            target_node_id=target_node_id,
            evidence_ref=evidence_ref,
        ),
        "case_id": case_id,
        "source_node_id": source_node_id,
        "target_node_id": target_node_id,
        "edge_type": edge_type.value,
        "evidence_ref": evidence_ref,
        "provenance_level": ProvenanceLevel.STATIC_STRUCTURE.value,
        "attributes_json": versioned_attributes(
            AST_SCHEMA_VERSION,
            relationship_semantics=(
                "file_to_module_root"
                if edge_type == EdgeType.FILE_HAS_AST_ROOT
                else "nearest_retained_ast_ancestor"
            ),
        ),
    }


def extract_python_structure(
    *,
    case_id: str,
    relative_path: str,
    file_node_id: str,
    file_sha256: str,
    text: str,
    max_entities: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Parse inert Python text and return retained AST nodes and containment edges."""
    tree = ast.parse(text, filename=relative_path, type_comments=True)
    file_line_count = max(1, len(text.splitlines()))
    root = _ast_node(
        case_id,
        relative_path,
        file_sha256,
        "Module",
        0,
        1,
        file_line_count,
        None,
        None,
        {"module_status": "parsed"},
    )
    nodes = [root]
    edges = [
        _ast_edge(
            EdgeType.FILE_HAS_AST_ROOT,
            case_id,
            file_node_id,
            root["node_id"],
            root["evidence_ref"],
        )
    ]
    stack: list[tuple[ast.AST, str]] = [
        (child, root["node_id"]) for child in reversed(list(ast.iter_child_nodes(tree)))
    ]
    ordinal = 1
    limit_exceeded = False
    while stack:
        current, retained_parent_id = stack.pop()
        next_parent_id = retained_parent_id
        if isinstance(current, TRACKED_AST_TYPES):
            if len(nodes) >= max_entities:
                limit_exceeded = True
                break
            line_start, line_end, column_start, column_end = _span(current)
            node = _ast_node(
                case_id,
                relative_path,
                file_sha256,
                _ast_kind(current),
                ordinal,
                line_start,
                line_end,
                column_start,
                column_end,
                _entity_details(current),
            )
            ordinal += 1
            nodes.append(node)
            edges.append(
                _ast_edge(
                    EdgeType.AST_CONTAINS_ENTITY,
                    case_id,
                    retained_parent_id,
                    node["node_id"],
                    node["evidence_ref"],
                )
            )
            next_parent_id = node["node_id"]
        children = list(ast.iter_child_nodes(current))
        stack.extend((child, next_parent_id) for child in reversed(children))
    return nodes, edges, limit_exceeded


def _load_mg0(graph_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], list[dict[str, str]]]:
    validate_graph_directory(graph_dir)
    manifest = json.loads((graph_dir / "graph_manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != "mg0_graph_v1":
        raise ValueError("MG1 requires an MG0 graph as its base")
    nodes = pq.read_table(graph_dir / "graph_nodes.parquet").to_pylist()
    edges = pq.read_table(graph_dir / "graph_edges.parquet").to_pylist()
    with (graph_dir / "graph_coverage.csv").open(encoding="utf-8", newline="") as handle:
        coverage = list(csv.DictReader(handle))
    return nodes, edges, manifest, coverage


def _load_p1_files(p1_dir: Path, selected_cases: set[str]) -> list[dict[str, Any]]:
    path = p1_dir / "file_features.parquet"
    if not path.is_file():
        raise FileNotFoundError(path)
    schema = pq.ParquetFile(path).schema_arrow
    missing = [name for name in P1_AST_FILE_COLUMNS if name not in schema.names]
    if missing:
        raise P1SchemaError(
            "file_features.parquet is missing MG1 columns: " + ", ".join(missing)
        )
    rows = pq.read_table(path, columns=list(P1_AST_FILE_COLUMNS)).to_pylist()
    selected = [row for row in rows if row["case_id"] in selected_cases]
    keys = [(row["case_id"], row["relative_path"]) for row in selected]
    if len(keys) != len(set(keys)):
        raise P1SchemaError("file_features.parquet has duplicate selected file keys")
    return sorted(selected, key=lambda row: (row["case_id"], row["relative_path"]))


def _expected_archive_hash(p1_dir: Path) -> tuple[Path, str]:
    path = p1_dir / "dataset_manifest.json"
    if not path.is_file():
        raise FileNotFoundError(path)
    manifest = json.loads(path.read_text(encoding="utf-8"))
    expected = manifest.get("inputs", {}).get("archive_sha256")
    if not isinstance(expected, str) or len(expected) != 64:
        raise ValueError("P1 dataset_manifest.json has no valid archive_sha256")
    return path, expected


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def build_mg1_graph(
    *,
    mg0_dir: Path,
    p1_dir: Path,
    archive_path: Path,
    output_dir: Path,
    max_entities_per_file: int = 10_000,
    max_source_bytes: int = 16_777_216,
    protected_dataset_root: Path | None = None,
) -> dict[str, Any]:
    if max_entities_per_file <= 0:
        raise ValueError("--max-entities-per-file must be positive")
    if max_source_bytes <= 0:
        raise ValueError("--max-source-bytes must be positive")
    mg0_dir = mg0_dir.expanduser().resolve()
    p1_dir = p1_dir.expanduser().resolve()
    archive_path = archive_path.expanduser().resolve()
    if not archive_path.is_file():
        raise FileNotFoundError(archive_path)
    protected = (
        protected_dataset_root.expanduser().resolve()
        if protected_dataset_root is not None
        else (Path.cwd() / "Project" / "Dataset").resolve()
    )
    output_dir = _check_output_path(output_dir, protected, p1_dir)

    base_nodes, base_edges, base_manifest, base_coverage = _load_mg0(mg0_dir)
    selected_cases = {
        str(row["case_id"])
        for row in base_nodes
        if row["node_type"] == NodeType.SKILL.value
    }
    file_nodes = {
        (str(row["case_id"]), str(row["relative_path"])): row
        for row in base_nodes
        if row["node_type"] == NodeType.FILE.value
    }
    p1_files = _load_p1_files(p1_dir, selected_cases)
    p1_keys = {(str(row["case_id"]), str(row["relative_path"])) for row in p1_files}
    if p1_keys != set(file_nodes):
        missing = sorted(set(file_nodes) - p1_keys)
        extra = sorted(p1_keys - set(file_nodes))
        raise ValueError(
            f"MG0/P1 selected file keys disagree; missing={missing[:3]}, extra={extra[:3]}"
        )

    dataset_manifest_path, expected_archive_hash = _expected_archive_hash(p1_dir)
    observed_archive_hash = sha256_file(archive_path)
    if observed_archive_hash != expected_archive_hash:
        raise ValueError(
            "Canonical archive SHA-256 does not match the P1 dataset manifest"
        )

    ast_nodes: list[dict[str, Any]] = []
    ast_edges: list[dict[str, Any]] = []
    per_case: dict[str, Counter[str]] = defaultdict(Counter)
    parse_status = Counter()
    with zipfile.ZipFile(archive_path, "r") as archive:
        archive_names = Counter(info.filename for info in archive.infolist())
        for row in p1_files:
            if row["extension"] != ".py":
                continue
            case_id = str(row["case_id"])
            relative_path = str(row["relative_path"])
            per_case[case_id]["python_file_count"] += 1
            if row["decode_status"] != "decoded":
                per_case[case_id]["ast_not_available_file_count"] += 1
                parse_status["not_available"] += 1
                continue
            archive_member = str(row["archive_path"])
            if archive_names[archive_member] != 1:
                raise ValueError(
                    f"Expected exactly one canonical archive member for {case_id}/{relative_path}"
                )
            info = archive.getinfo(archive_member)
            if info.file_size != row["size_bytes"]:
                raise ValueError(
                    f"Archive size does not match P1 size_bytes for {case_id}/{relative_path}"
                )
            if info.file_size > max_source_bytes:
                per_case[case_id]["ast_not_available_file_count"] += 1
                parse_status["source_size_limit"] += 1
                continue
            data = archive.read(archive_member)
            observed_file_hash = hashlib.sha256(data).hexdigest()
            if observed_file_hash != row["sha256"]:
                raise ValueError(
                    f"Archive bytes do not match P1 SHA-256 for {case_id}/{relative_path}"
                )
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(
                    f"P1 marks {case_id}/{relative_path} decoded but UTF-8 decoding failed"
                ) from exc
            try:
                file_ast_nodes, file_ast_edges, limit_exceeded = extract_python_structure(
                    case_id=case_id,
                    relative_path=relative_path,
                    file_node_id=str(file_nodes[(case_id, relative_path)]["node_id"]),
                    file_sha256=str(row["sha256"]),
                    text=text,
                    max_entities=max_entities_per_file,
                )
            except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:
                if row["static_analysis_status"] == "python_ast_parsed":
                    raise ValueError(
                        f"MG1 parse failed for P1-parsed file {case_id}/{relative_path}: {type(exc).__name__}"
                    ) from exc
                per_case[case_id]["ast_parse_error_file_count"] += 1
                parse_status["parse_error"] += 1
                continue
            if row["static_analysis_status"] == "python_ast_parse_error":
                raise ValueError(
                    f"MG1 parsed a file recorded as P1 parse error: {case_id}/{relative_path}"
                )
            ast_nodes.extend(file_ast_nodes)
            ast_edges.extend(file_ast_edges)
            per_case[case_id]["ast_parsed_file_count"] += 1
            per_case[case_id]["ast_entity_node_count"] += len(file_ast_nodes)
            per_case[case_id]["ast_root_edge_count"] += 1
            per_case[case_id]["ast_contains_edge_count"] += len(file_ast_edges) - 1
            if limit_exceeded:
                per_case[case_id]["ast_entity_limit_exceeded_file_count"] += 1
                parse_status["parsed_entity_limit_exceeded"] += 1
            else:
                parse_status["parsed"] += 1

    nodes = [*base_nodes, *ast_nodes]
    edges = [*base_edges, *ast_edges]
    node_rank = {item.value: index for index, item in enumerate(NodeType)}
    edge_rank = {item.value: index for index, item in enumerate(EdgeType)}
    nodes.sort(key=lambda row: (row["case_id"], node_rank[row["node_type"]], row["node_id"]))
    edges.sort(
        key=lambda row: (
            row["case_id"],
            edge_rank[row["edge_type"]],
            row["source_node_id"],
            row["target_node_id"],
        )
    )

    coverage: list[dict[str, Any]] = []
    for base_row in sorted(base_coverage, key=lambda row: row["case_id"]):
        case_id = base_row["case_id"]
        counters = per_case[case_id]
        row: dict[str, Any] = {key: base_row[key] for key in base_row}
        row["node_count"] = int(row["node_count"]) + counters["ast_entity_node_count"]
        row["edge_count"] = int(row["edge_count"]) + counters["ast_root_edge_count"] + counters["ast_contains_edge_count"]
        for field in MG1_COVERAGE_COLUMNS[len(COVERAGE_COLUMNS) :]:
            row[field] = counters[field]
        coverage.append(row)

    expected = dict(base_manifest["expected_graph_counts"])
    expected.update(
        {
            "ASTEntity": len(ast_nodes),
            "FILE_HAS_AST_ROOT": sum(
                row["ast_root_edge_count"] for row in coverage
            ),
            "AST_CONTAINS_ENTITY": sum(
                row["ast_contains_edge_count"] for row in coverage
            ),
        }
    )
    validation = validate_graph_rows(
        nodes,
        edges,
        expected_counts=expected,
        schema_version=MG1_GRAPH_SCHEMA_VERSION,
    )
    validation["ast_coverage"] = {
        "parser_version": PYTHON_AST_PARSER_VERSION,
        "parse_status_counts": dict(sorted(parse_status.items())),
        "python_file_count": sum(row["python_file_count"] for row in coverage),
        "ast_entity_node_count": len(ast_nodes),
        "entity_limit_exceeded_file_count": sum(
            row["ast_entity_limit_exceeded_file_count"] for row in coverage
        ),
    }
    if validation["status"] != "valid":
        raise ValueError(
            "MG1 graph construction failed validation: "
            + "; ".join(validation["errors"])
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    pq.write_table(
        pa.Table.from_pylist(nodes, schema=NODE_SCHEMA),
        output_dir / "graph_nodes.parquet",
        compression="zstd",
    )
    pq.write_table(
        pa.Table.from_pylist(edges, schema=EDGE_SCHEMA),
        output_dir / "graph_edges.parquet",
        compression="zstd",
    )
    with (output_dir / "graph_coverage.csv").open(
        "x", encoding="utf-8", newline=""
    ) as handle:
        writer = csv.DictWriter(handle, fieldnames=list(MG1_COVERAGE_COLUMNS))
        writer.writeheader()
        writer.writerows(coverage)

    manifest = {
        "schema_version": MG1_GRAPH_SCHEMA_VERSION,
        "ast_schema_version": AST_SCHEMA_VERSION,
        "tool": {"name": "kltn-auditor-mg1", "version": TOOL_VERSION},
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_directories": {
            "mg0_graph": str(mg0_dir),
            "p1_artifacts": str(p1_dir),
        },
        "source_artifacts": {
            "canonical_archive": {
                "sha256": observed_archive_hash,
                "size_bytes": archive_path.stat().st_size,
            },
            "p1_dataset_manifest": {"sha256": sha256_file(dataset_manifest_path)},
            "p1_file_features": {"sha256": sha256_file(p1_dir / "file_features.parquet")},
            "mg0_graph_nodes": {"sha256": sha256_file(mg0_dir / "graph_nodes.parquet")},
            "mg0_graph_edges": {"sha256": sha256_file(mg0_dir / "graph_edges.parquet")},
            "mg0_manifest": {"sha256": sha256_file(mg0_dir / "graph_manifest.json")},
        },
        "run_options": {
            "selected_case_count": len(selected_cases),
            "case_selection": "inherited_from_mg0",
            "language": "python",
            "parser_version": PYTHON_AST_PARSER_VERSION,
            "max_entities_per_file": max_entities_per_file,
            "max_source_bytes": max_source_bytes,
            "retained_ast_kinds": sorted({item.__name__ for item in TRACKED_AST_TYPES}),
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "pyarrow": pa.__version__,
        },
        "expected_graph_counts": expected,
        "ast_parse_status_counts": dict(sorted(parse_status.items())),
        "validation_status": validation["status"],
        "errors": [],
        "contains_predicted_risk_edges": False,
        "contains_behavioral_edges": False,
    }
    _write_json(output_dir / "graph_manifest.json", manifest)
    _write_json(output_dir / "graph_validation.json", validation)
    return {
        "output_dir": str(output_dir),
        "node_counts_by_type": validation["node_counts_by_type"],
        "edge_counts_by_type": validation["edge_counts_by_type"],
        "ast_coverage": validation["ast_coverage"],
        "validation_status": validation["status"],
        "selected_case_count": len(selected_cases),
    }
