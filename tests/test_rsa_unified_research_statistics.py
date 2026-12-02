from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from auditor.research.rsa_statistics import TREE, describe, validate

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results/graph/rsa_data/unified_research_statistics/full_v1"


def test_distribution_definition_is_deterministic() -> None:
    result = describe("x", [0, 1, 2, 3], "items", "case", "fixture")
    assert result["n"] == 4
    assert result["zero_count"] == 1
    assert result["median"] == 1.5
    assert result["q1"] == 0.75
    assert result["quantile_method"] == "linear; index=(n-1)*p"


def test_full_research_artifact_integrity() -> None:
    if not (OUT / "summary_manifest.json").exists():
        pytest.skip("full research artifact unavailable")
    result = validate(OUT)
    assert result["status"] == "PASS"
    assert result["checks"]["case_rows"] == 100
    assert result["checks"]["file_rows"] == 375
    assert result["checks"]["orphan_edges"] == 0
    assert result["checks"]["cross_case_edges"] == 0


def test_token_and_accuracy_boundaries_are_explicit() -> None:
    if not (OUT / "summary_manifest.json").exists():
        pytest.skip("full research artifact unavailable")
    manifest = json.loads((OUT / "summary_manifest.json").read_text(encoding="utf-8"))
    assert manifest["dataset_tree_sha256"] == TREE
    assert manifest["token_policy"]["exact_model_tokenizer"] == "NOT_EVALUATED"
    missing = list(csv.DictReader((OUT / "missing_metrics_register.csv").open(encoding="utf-8")))
    assert any(row["metric"] == "precision_recall_f1" and row["status"] == "NOT EVALUATED" for row in missing)


def test_labels_are_descriptive_only_and_not_in_graph_schema() -> None:
    if not (OUT / "summary_manifest.json").exists():
        pytest.skip("full research artifact unavailable")
    graph_manifest = json.loads((OUT / "graph_manifest.json").read_text(encoding="utf-8"))
    assert graph_manifest["label_isolation"] is True
    with (OUT / "cases_all.csv").open(encoding="utf-8") as handle:
        assert "label_descriptive_only" in next(csv.reader(handle))
