"""Build read-only, case-level features from existing P1 artifacts.

Do not use labels, source or review metadata as predictor inputs.
Does not import, execute or install anything from Skill packages.
"""
from __future__ import annotations
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterable, Any
import csv
import json

RULES = (
    "API_DESERIALIZE", "API_DYNAMIC_CODE", "API_DYNAMIC_IMPORT", "API_ENV_ACCESS",
    "API_FILE_DELETE", "API_FILE_WRITE", "API_NETWORK", "API_PACKAGE_INSTALL",
    "API_PERSISTENCE", "API_PRIVILEGE", "API_PROCESS_EXEC", "API_SHELL_TOOL",
    "ENC_BASE64_LONG", "ENC_HEX_ESCAPE_DENSE", "ENC_HIGH_ENTROPY_LINE",
    "ENC_LONG_LINE", "ENC_UNICODE_ESCAPE_DENSE",
)
ALLOWED_CASE_NUMERIC = (
    "n_files", "total_lines", "total_bytes", "total_code_lines", "total_tokens",
    "root_skill_md_tokens", "n_python_ast_parsed", "n_python_ast_parse_errors",
    "total_ast_nodes", "total_cyclomatic_complexity",
)

def build_feature_rows(
    case_rows: Iterable[dict[str, Any]],
    file_rows: Iterable[dict[str, Any]],
    finding_rows: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    cases = list(case_rows)
    files = list(file_rows)
    findings = list(finding_rows)
    ids = [str(row["case_id"]) for row in cases]
    if len(ids) != len(set(ids)) or not ids:
        raise ValueError("case_id must be present, unique and nonempty")
    known = set(ids)
    f_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for row in findings:
        case_id = str(row["case_id"])
        rule = str(row.get("rule_id"))
        if case_id not in known:
            raise ValueError(f"orphan finding case_id: {case_id}")
        if rule not in RULES:
            raise ValueError(f"unexpected P1 rule_id: {rule}")
        f_counts[case_id][rule] += 1
    file_states: dict[str, Counter[str]] = defaultdict(Counter)
    for row in files:
        case_id = str(row["case_id"])
        if case_id not in known:
            raise ValueError(f"orphan file case_id: {case_id}")
        file_states[case_id][str(row.get("static_analysis_status") or "unknown")] += 1
    out: list[dict[str, Any]] = []
    for case in sorted(cases, key=lambda x: str(x["case_id"])):
        case_id = str(case["case_id"])
        record: dict[str, Any] = {"case_id": case_id}
        for key in ALLOWED_CASE_NUMERIC:
            record[key] = case.get(key)
        for rule in RULES:
            record[f"count_{rule}"] = f_counts[case_id][rule]
            record[f"has_{rule}"] = int(f_counts[case_id][rule] > 0)
        states = file_states[case_id]
        for state in ("python_ast_parsed", "python_ast_parse_error", "lexical_only", "encoding_scan_only", "not_decoded"):
            record[f"files_{state}"] = states[state]
        record["n_uncovered_python_files"] = states["python_ast_parse_error"]
        record["python_ast_available"] = int(states["python_ast_parsed"] > 0)
        out.append(record)
    return out

def write_csv_strict(path: Path, rows: list[dict[str, Any]]) -> None:
    if path.exists():
        raise FileExistsError(f"Refusing to overwrite {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        raise ValueError("no rows")
    with path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

def run_p1_export(input_dir: Path, output_dir: Path) -> dict[str, int]:
    if output_dir.exists():
        raise FileExistsError(f"Refusing existing output dir: {output_dir}")
    import pyarrow.parquet as pq  # Provided by the existing KLTN EDA project.
    required = ("case_features.parquet", "file_features.parquet", "security_features.parquet")
    paths = [input_dir / name for name in required]
    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(path)
    case_columns = ["case_id"] + [c for c in ALLOWED_CASE_NUMERIC if c in pq.ParquetFile(paths[0]).schema_arrow.names]
    file_columns = ["case_id", "static_analysis_status"]
    finding_columns = ["case_id", "rule_id"]
    cases = pq.read_table(paths[0], columns=case_columns).to_pylist()
    files = pq.read_table(paths[1], columns=file_columns).to_pylist()
    findings = pq.read_table(paths[2], columns=finding_columns).to_pylist()
    rows = build_feature_rows(cases, files, findings)
    output_dir.mkdir(parents=True, exist_ok=False)
    write_csv_strict(output_dir / "static_features.csv", rows)
    result = {"cases": len(rows), "files": len(files), "findings": len(findings), "features": len(rows[0]) - 1}
    (output_dir / "export_summary.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
