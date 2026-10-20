"""Read and validate whitelisted columns from immutable P1 Parquet artifacts."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from .contracts import CASE_COLUMNS, FILE_COLUMNS, FINDING_CATEGORIES, FINDING_COLUMNS


class P1SchemaError(ValueError):
    """Raised when immutable P1 artifacts do not satisfy the MG0 input contract."""


@dataclass(frozen=True)
class P1GraphInput:
    cases: list[dict[str, Any]]
    files: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    selected_case_ids: tuple[str, ...]
    source_hashes: dict[str, str]
    source_row_counts: dict[str, int]


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _require_columns(path: Path, required: tuple[str, ...]) -> pa.Schema:
    schema = pq.ParquetFile(path).schema_arrow
    missing = [name for name in required if name not in schema.names]
    if missing:
        raise P1SchemaError(f"{path.name} is missing required columns: {', '.join(missing)}")
    return schema


def _require_nonempty_string(row: dict[str, Any], field: str, artifact: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value:
        raise P1SchemaError(f"{artifact} contains an empty or non-string {field}")
    return value


def _validate_case_rows(rows: list[dict[str, Any]]) -> set[str]:
    case_ids = [_require_nonempty_string(row, "case_id", "case_features.parquet") for row in rows]
    if len(case_ids) != len(set(case_ids)):
        raise P1SchemaError("case_features.parquet contains duplicate case_id values")
    if not case_ids:
        raise P1SchemaError("case_features.parquet contains no cases")
    return set(case_ids)


def _validate_file_rows(rows: list[dict[str, Any]], case_ids: set[str]) -> set[tuple[str, str]]:
    keys: list[tuple[str, str]] = []
    for row in rows:
        case_id = _require_nonempty_string(row, "case_id", "file_features.parquet")
        relative_path = _require_nonempty_string(row, "relative_path", "file_features.parquet")
        if case_id not in case_ids:
            raise P1SchemaError(f"file_features.parquet has orphan case_id: {case_id}")
        size = row.get("size_bytes")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise P1SchemaError(
                f"file_features.parquet has invalid size_bytes for ({case_id}, {relative_path})"
            )
        for field in ("role", "extension", "decode_status", "static_analysis_status"):
            value = row.get(field)
            if value is not None and not isinstance(value, str):
                raise P1SchemaError(
                    f"file_features.parquet has non-string {field} for ({case_id}, {relative_path})"
                )
        keys.append((case_id, relative_path))
    if len(keys) != len(set(keys)):
        raise P1SchemaError(
            "file_features.parquet contains duplicate (case_id, relative_path) keys"
        )
    return set(keys)


def _validate_finding_rows(
    rows: list[dict[str, Any]], case_ids: set[str], file_keys: set[tuple[str, str]]
) -> None:
    finding_ids: list[str] = []
    for row in rows:
        finding_id = _require_nonempty_string(row, "finding_id", "security_features.parquet")
        case_id = _require_nonempty_string(row, "case_id", "security_features.parquet")
        relative_path = _require_nonempty_string(
            row, "relative_path", "security_features.parquet"
        )
        if case_id not in case_ids:
            raise P1SchemaError(f"security_features.parquet has orphan case_id: {case_id}")
        if (case_id, relative_path) not in file_keys:
            raise P1SchemaError(
                "security_features.parquet has an orphan file key: "
                f"({case_id}, {relative_path})"
            )
        for field in ("rule_id", "category", "matcher", "symbol", "ruleset_version"):
            _require_nonempty_string(row, field, "security_features.parquet")
        if row["category"] not in FINDING_CATEGORIES:
            raise P1SchemaError(
                f"finding {finding_id} has unsupported category: {row['category']}"
            )
        start = row.get("line_start")
        end = row.get("line_end")
        if not isinstance(start, int) or isinstance(start, bool) or start < 1:
            raise P1SchemaError(f"finding {finding_id} has invalid line_start")
        if not isinstance(end, int) or isinstance(end, bool) or end < start:
            raise P1SchemaError(f"finding {finding_id} has invalid line_end")
        column_start = row.get("column_start")
        column_end = row.get("column_end")
        if (column_start is None) != (column_end is None):
            raise P1SchemaError(f"finding {finding_id} has a partial column span")
        if column_start is not None and (
            not isinstance(column_start, int)
            or isinstance(column_start, bool)
            or not isinstance(column_end, int)
            or isinstance(column_end, bool)
            or column_start < 0
            or column_end < 0
            or (end == start and column_end < column_start)
        ):
            raise P1SchemaError(f"finding {finding_id} has an invalid column span")
        metric = row.get("metric_value")
        if metric is not None and (
            not isinstance(metric, (int, float)) or isinstance(metric, bool)
        ):
            raise P1SchemaError(f"finding {finding_id} has invalid metric_value")
        finding_ids.append(finding_id)
    if len(finding_ids) != len(set(finding_ids)):
        raise P1SchemaError("security_features.parquet contains duplicate finding_id values")


def load_p1_graph_input(p1_dir: Path, limit_cases: int | None = None) -> P1GraphInput:
    p1_dir = p1_dir.expanduser().resolve()
    if limit_cases is not None and limit_cases <= 0:
        raise ValueError("--limit-cases must be a positive integer")
    paths = {
        "case_features.parquet": p1_dir / "case_features.parquet",
        "file_features.parquet": p1_dir / "file_features.parquet",
        "security_features.parquet": p1_dir / "security_features.parquet",
    }
    missing = [str(path) for path in paths.values() if not path.is_file()]
    if missing:
        raise FileNotFoundError("Missing required P1 artifacts: " + ", ".join(missing))

    _require_columns(paths["case_features.parquet"], CASE_COLUMNS)
    _require_columns(paths["file_features.parquet"], FILE_COLUMNS)
    _require_columns(paths["security_features.parquet"], FINDING_COLUMNS)

    # Column projection is a security boundary: prohibited label/provenance columns
    # are never materialized in this process.
    all_cases = pq.read_table(paths["case_features.parquet"], columns=list(CASE_COLUMNS)).to_pylist()
    all_files = pq.read_table(paths["file_features.parquet"], columns=list(FILE_COLUMNS)).to_pylist()
    all_findings = pq.read_table(
        paths["security_features.parquet"], columns=list(FINDING_COLUMNS)
    ).to_pylist()

    case_ids = _validate_case_rows(all_cases)
    file_keys = _validate_file_rows(all_files, case_ids)
    _validate_finding_rows(all_findings, case_ids, file_keys)

    selected = tuple(sorted(case_ids)[:limit_cases] if limit_cases is not None else sorted(case_ids))
    selected_set = set(selected)
    cases = sorted(
        (row for row in all_cases if row["case_id"] in selected_set),
        key=lambda row: row["case_id"],
    )
    files = sorted(
        (row for row in all_files if row["case_id"] in selected_set),
        key=lambda row: (row["case_id"], row["relative_path"]),
    )
    findings = sorted(
        (row for row in all_findings if row["case_id"] in selected_set),
        key=lambda row: (row["case_id"], row["relative_path"], row["finding_id"]),
    )
    return P1GraphInput(
        cases=cases,
        files=files,
        findings=findings,
        selected_case_ids=selected,
        source_hashes={name: sha256_file(path) for name, path in sorted(paths.items())},
        source_row_counts={
            "case_features.parquet": len(all_cases),
            "file_features.parquet": len(all_files),
            "security_features.parquet": len(all_findings),
        },
    )
