from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pyarrow.parquet as pq
import pytest

from auditor.graph.canonical import _cid, inspect_canonical, validate_canonical_graph


ROOT = Path(__file__).resolve().parents[1]
GRAPH = ROOT / "results/graph/canonical/rsa_full_v1"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_full() -> Path:
    if not (GRAPH / "graph_manifest.json").is_file():
        pytest.skip("RSA canonical Full artifact is not present")
    return GRAPH


def test_canonical_ids_are_deterministic_and_case_scoped() -> None:
    first = _cid("File", "case_a", "inventory", "same-name/SKILL.md")
    assert first == _cid("File", "case_a", "inventory", "same-name/SKILL.md")
    assert first != _cid("File", "case_b", "inventory", "same-name/SKILL.md")
    assert first != _cid("File", "case_a", "semantic", "same-name/SKILL.md")


def test_full_crosswalk_uses_exact_identity_and_has_no_ambiguity() -> None:
    graph = require_full()
    rows = pq.read_table(graph / "rsa_case_crosswalk.parquet").to_pylist()
    assert len(rows) == len({row["canonical_case_id"] for row in rows}) == 100
    assert {row["mapping_status"] for row in rows} == {"VERIFIED"}
    assert {row["mapping_method"] for row in rows} == {
        "MANIFEST_TREE_HASH_AND_EXACT_SKILL_MD_SHA256"
    }
    assert all(len(row["skill_md_sha256"]) == 64 for row in rows)


def test_independent_integrity_validation_passes() -> None:
    result = validate_canonical_graph(require_full(), write_report=False)
    assert result["status"] == "PASS"
    for key in (
        "duplicate_node_ids", "duplicate_edge_ids", "orphan_endpoints",
        "cross_case_edges", "label_leakage_violations", "secret_leakage_violations",
        "invented_runtime_evidence",
    ):
        assert result["checks"][key] == 0


def test_unresolved_flows_and_ioc_lookup_status_are_preserved() -> None:
    graph = require_full()
    validation = json.loads((graph / "graph_validation.json").read_text(encoding="utf-8"))
    assert validation["checks"]["flow_status_counts"] == {
        "POSSIBLE_BUT_UNRESOLVED": 321,
        "STATICALLY_SUPPORTED": 22,
    }
    assert validation["checks"]["threat_intel_status_counts"] == {
        "FOUND": 393,
        "NOT_FOUND": 2,
    }


def test_unknown_or_empty_evidence_is_not_reported_as_failed() -> None:
    rows = pq.read_table(require_full() / "canonical_case_coverage.parquet").to_pylist()
    assert all(row["semantic_view_status"] == "AVAILABLE" for row in rows)
    assert any(row["semantic_claim_count"] == 0 for row in rows)
    assert any(row["operation_count"] == 0 and row["code_view_status"] == "AVAILABLE" for row in rows)
    assert any(row["ioc_occurrence_count"] == 0 and row["ioc_view_status"] == "AVAILABLE" for row in rows)


def test_manifest_binds_one_dataset_and_immutable_upstream_hashes() -> None:
    graph = require_full()
    manifest = json.loads((graph / "graph_manifest.json").read_text(encoding="utf-8"))
    assert manifest["dataset"]["case_count"] == 100
    assert manifest["dataset"]["tree_sha256"] == "c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2"
    assert manifest["boundaries"]["upstream_mutated"] is False
    for name, spec in manifest["outputs"].items():
        assert sha(graph / name) == spec["sha256"]


def test_inspection_pack_is_label_free_and_handles_empty_sections() -> None:
    graph = require_full()
    coverage = pq.read_table(graph / "canonical_case_coverage.parquet").to_pylist()
    case_id = next(row["case_id"] for row in coverage if row["semantic_claim_count"] == 0)
    pack = inspect_canonical(graph, case_id)
    assert pack["semantic_claims"] == []
    assert pack["provenance"]["labels_included"] is False
    encoded = json.dumps(pack, ensure_ascii=False).lower()
    assert "data/skills/benign/" not in encoded
    assert "data/skills/malicious/" not in encoded

