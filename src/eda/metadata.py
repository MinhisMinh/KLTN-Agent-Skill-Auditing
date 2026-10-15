from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


LIST_FIELDS = ("risk_labels", "attack_pattern", "vuln_signals")
STABLE_FIELDS = (
    "id",
    "judgment",
    "source",
    "base_category",
    "primary_pattern",
    "skill_path",
)


def load_ground_truth(path: Path) -> dict[str, Any]:
    root = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(root, dict) or not isinstance(root.get("test_cases"), list):
        raise ValueError("ground_truth.json must be an object with a test_cases array")
    return root


def validate_metadata(root: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, Any], list[dict[str, str]]]:
    cases = root["test_cases"]
    by_id: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    schema: dict[str, dict[str, Any]] = defaultdict(lambda: {"present": 0, "non_null": 0, "types": set()})
    links: list[dict[str, str]] = []
    for index, case in enumerate(cases):
        if not isinstance(case, dict):
            raise ValueError(f"test_cases[{index}] is not an object")
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id:
            raise ValueError(f"test_cases[{index}].id must be a non-empty string")
        if case_id in by_id:
            duplicates.append(case_id)
        by_id[case_id] = case
        for key, value in case.items():
            schema[key]["present"] += 1
            if value is not None:
                schema[key]["non_null"] += 1
                schema[key]["types"].add(type(value).__name__)
        for field in LIST_FIELDS:
            value = case.get(field, [])
            if not isinstance(value, list):
                raise ValueError(f"{case_id}.{field} must be an array")
            for item in value:
                links.append({"case_id": case_id, "label_type": field, "label": str(item)})
    schema_report = {
        field: {
            "present": details["present"],
            "missing": len(cases) - details["present"],
            "non_null": details["non_null"],
            "null_or_missing": len(cases) - details["non_null"],
            "types": sorted(details["types"]),
        }
        for field, details in sorted(schema.items())
    }
    metadata = root.get("metadata", {})
    declared_total = metadata.get("total_cases") if isinstance(metadata, dict) else None
    taxonomy = set((root.get("risk_taxonomy") or {}).keys())
    unknown_risk_labels = sorted(
        {link["label"] for link in links if link["label_type"] == "risk_labels"} - taxonomy
    )
    quality = {
        "test_case_count": len(cases),
        "unique_id_count": len(by_id),
        "duplicate_ids": sorted(set(duplicates)),
        "declared_total_cases": declared_total,
        "declared_total_matches": declared_total == len(cases),
        "judgment_values": sorted({str(case.get("judgment")) for case in cases}),
        "unknown_risk_labels": unknown_risk_labels,
        "schema": schema_report,
    }
    return by_id, quality, links


def base_case_row(case: dict[str, Any]) -> dict[str, Any]:
    row = {field: case.get(field) for field in STABLE_FIELDS}
    row["case_id"] = row.pop("id")
    for field in LIST_FIELDS:
        values = case.get(field, [])
        row[field] = json.dumps(values, ensure_ascii=False, separators=(",", ":"))
        row[f"n_{field}"] = len(values)
    for field in ("family_id", "subfamily_id", "encoding", "trigger_type"):
        row[field] = case.get(field)
    return row


def categorical_tables(cases: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    tables: dict[str, list[dict[str, Any]]] = {}
    for field in ("judgment", "source", "base_category"):
        counts = Counter(str(case.get(field)) for case in cases)
        tables[f"{field}_distribution"] = [
            {field: value, "case_count": count} for value, count in sorted(counts.items())
        ]
    cross = Counter((str(case.get("source")), str(case.get("judgment"))) for case in cases)
    tables["source_by_judgment"] = [
        {"source": source, "judgment": judgment, "case_count": count}
        for (source, judgment), count in sorted(cross.items())
    ]
    return tables
