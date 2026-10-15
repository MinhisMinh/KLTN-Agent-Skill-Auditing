from __future__ import annotations

import csv
import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable


def json_ready(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, set):
        return sorted(value)
    if isinstance(value, dict):
        return {str(key): json_ready(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_ready(item) for item in value]
    return value


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(json_ready(value), ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fieldnames = list(rows[0])
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value for key, value in row.items()})


def write_parquet(path: Path, rows: list[dict[str, Any]]) -> None:
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise RuntimeError("Writing Parquet requires pyarrow") from exc
    table = pa.Table.from_pylist(rows)
    pq.write_table(table, path, compression="zstd")


def numeric_summary(rows: list[dict[str, Any]], fields: list[str]) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    total = len(rows)
    for field in fields:
        values = sorted(float(row[field]) for row in rows if row.get(field) is not None)
        if not values:
            output.append({"feature": field, "n": 0, "missing": total})
            continue

        def quantile(probability: float) -> float:
            if len(values) == 1:
                return values[0]
            position = (len(values) - 1) * probability
            lower = math.floor(position)
            upper = math.ceil(position)
            if lower == upper:
                return values[lower]
            return values[lower] * (upper - position) + values[upper] * (position - lower)

        output.append(
            {
                "feature": field,
                "n": len(values),
                "missing": total - len(values),
                "mean": statistics.fmean(values),
                "sd": statistics.stdev(values) if len(values) > 1 else 0.0,
                "min": values[0],
                "p25": quantile(0.25),
                "median": quantile(0.5),
                "p75": quantile(0.75),
                "p90": quantile(0.9),
                "p95": quantile(0.95),
                "p99": quantile(0.99),
                "max": values[-1],
            }
        )
    return output


def create_figures(output_dir: Path, case_rows: list[dict[str, Any]]) -> list[str]:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return []
    figure_dir = output_dir / "figures"
    figure_dir.mkdir(parents=True, exist_ok=True)
    generated: list[str] = []

    labels = Counter(str(row.get("judgment")) for row in case_rows)
    fig, ax = plt.subplots(figsize=(7, 4))
    names = sorted(labels)
    ax.bar(names, [labels[name] for name in names])
    ax.set_xlabel("Dataset judgment")
    ax.set_ylabel("Cases")
    ax.set_title("SkillTrustBench case labels")
    fig.tight_layout()
    path = figure_dir / "judgment_distribution.png"
    fig.savefig(path, dpi=160)
    plt.close(fig)
    generated.append(str(path))

    fig, ax = plt.subplots(figsize=(7, 4))
    ax.hist([row["n_files"] for row in case_rows], bins="auto")
    ax.set_xlabel("Files per case")
    ax.set_ylabel("Cases")
    ax.set_title("Files per case")
    fig.tight_layout()
    path = figure_dir / "files_per_case.png"
    fig.savefig(path, dpi=160)
    plt.close(fig)
    generated.append(str(path))
    return generated


def markdown_report(
    manifest: dict[str, Any],
    quality: dict[str, Any],
    case_rows: list[dict[str, Any]],
    file_rows: list[dict[str, Any]],
    duplicate_groups: list[dict[str, Any]],
    static_quality: dict[str, Any] | None = None,
) -> str:
    reconciled = Counter(row["reconciliation_status"] for row in file_rows)
    decoded = Counter(row["decode_status"] for row in file_rows)
    judgments = Counter(str(row.get("judgment")) for row in case_rows)
    lines = [
        "# SkillTrustBench EDA Report",
        "",
        "> Status: OBSERVED by the recorded pipeline run. Dataset labels are benchmark annotations, not independently proven behavior.",
        "",
        "## Inputs",
        "",
        f"- Archive: `{manifest['inputs']['archive_path']}`",
        f"- Archive SHA-256: `{manifest['inputs']['archive_sha256']}`",
        f"- Ground truth: `{manifest['inputs']['ground_truth_path']}`",
        f"- Tokenizer: `{manifest['parameters']['tokenizer_resolved']}`",
        "- License status: unresolved; no local license file was supplied to this run.",
        "",
        "## Integrity",
        "",
        f"- Canonical case files in ZIP: {len(file_rows)}",
        f"- Ground-truth cases: {len(case_rows)}",
        f"- Reconciliation status: {dict(sorted(reconciled.items()))}",
        f"- Decode status: {dict(sorted(decoded.items()))}",
        f"- Duplicate file-hash groups: {len(duplicate_groups)} (empty files remain separately marked).",
        f"- Duplicate archive names: {len(quality['archive']['duplicate_archive_names'])}",
        f"- Unsafe/path-sensitive entries: {len(quality['archive']['unsafe_entries'])}",
        "",
        "## Dataset labels",
        "",
        f"Case counts by judgment: {dict(sorted(judgments.items()))}.",
        "",
        "## Interpretation boundary",
        "",
        "LOC and token values describe static archive contents. Security labels come from `ground_truth.json`. Near-duplicate edges are similarity candidates at the configured threshold and require review before being treated as provenance-equivalent families.",
        "",
    ]
    if static_quality is not None:
        lines.extend(
            [
                "## P1 static analysis",
                "",
                f"- Ruleset: `{static_quality['ruleset_version']}`",
                f"- Python parser: `{static_quality['python_ast_version']}`",
                f"- Static findings: {static_quality['finding_count']}",
                f"- Analysis status: {static_quality['status_counts']}",
                f"- Truncated findings: {static_quality['truncated_finding_count']}",
                "- Findings are static indicators with evidence spans; they are not verified vulnerabilities or executed behavior.",
                "",
            ]
        )
    return "\n".join(lines)

