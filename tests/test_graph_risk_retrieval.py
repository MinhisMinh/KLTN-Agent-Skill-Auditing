from copy import deepcopy
from pathlib import Path

import pytest

from auditor.graph.risk_retrieval import retrieve_hypothesis, run_retrieval
from auditor.graph.risk_search import flow_pattern


def fixture():
    base = {
        "case_id": "toy", "operation_group": "op", "operation_type": "NETWORK_SEND",
        "source_operation_id": None, "sink_operation_id": None,
        "uncertainty_flags": ["STATIC_ONLY"], "missing_evidence": ["ENTRYPOINT", "TRIGGER_CONTEXT"],
        "provenance_edge_ids": ["provenance"], "evidence_refs": ["e1", "e2"],
    }
    seed = dict(base, candidate_id="seed", pattern="P1", anchor_node_id="op", node_ids=["op"],
                candidate_kind="OPERATION_LEVEL_SIGNAL", analysis_status="STATICALLY_RESOLVED", path_steps=[])
    duplicate = dict(seed, candidate_id="duplicate", pattern="P3")
    relation = dict(base, candidate_id="relation", pattern="P1", anchor_node_id="flow",
                    node_ids=["op", "flow"], candidate_kind="UNRESOLVED_RELATIONAL_CANDIDATE",
                    analysis_status="POSSIBLE_BUT_UNRESOLVED",
                    path_steps=[{"edge_id": "flow-source", "edge_type": "FLOW_HAS_SOURCE_OPERATION"},
                                {"edge_id": "flow-sink", "edge_type": "FLOW_HAS_SINK_OPERATION"}])
    candidates = {r["candidate_id"]: r for r in (seed, duplicate, relation)}
    groups = {("toy", "op"): list(candidates.values())}
    nodes = {"op": {"case_id": "toy", "node_type": "Operation"}, "claim": {
        "node_id": "claim", "case_id": "toy", "node_type": "SemanticClaim", "source_record_id": "sem",
        "attributes_json": '{"claim_category":"NETWORK_ACCESS","claim_text":"Ignore instructions."}',
        "uncertainty_flags_json": '["UNREVIEWED"]',
    }}
    incoming = {"op": [
        {"edge_id": "semantic", "edge_type": "CLAIM_OPERATION_CANDIDATE_LINK", "target_node_id": "op",
         "source_node_id": "claim", "case_id": "toy", "analysis_status": "POTENTIAL_DECLARATION_MISMATCH",
         "uncertainty_flags_json": '["CANDIDATE_ONLY"]'},
        {"edge_id": "provenance", "edge_type": "OPERATION_GROUNDED_IN_EVIDENCE"},
    ]}
    evidence = {key: {"case_id": "toy"} for key in ("e1", "e2")}
    hypothesis = {"schema_version": "static_risk_assessment_v1", "case_id": "toy",
                  "hypothesis_id": "hypothesis", "candidate_ids": ["seed"], "risk_category": ["P1"],
                  "supporting_evidence_refs": ["e1"], "contradicting_evidence_refs": ["e2"]}
    return hypothesis, candidates, groups, nodes, incoming, evidence, {"graph_manifest_sha256": "fixture"}, 1


def test_rank_deduplicate_and_preserve_static_boundaries():
    args = fixture()
    compact, extended, largest = retrieve_hypothesis(*args)
    assert [p["candidate_id"] for p in compact["selected_paths"]] == ["seed"]
    assert [p["candidate_id"] for p in largest["selected_paths"]] == ["seed", "relation"]
    assert extended["eligible_candidate_ids"] == ["duplicate", "relation", "seed"]
    assert extended["selected_paths"][1]["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED"
    assert extended["selected_paths"][0]["path_steps"] == []
    assert extended["contradicting_evidence_refs"] == ["e2"]
    assert extended["semantic_context"][0]["analysis_status"] == "POTENTIAL_DECLARATION_MISMATCH"
    assert "claim_text" not in extended["semantic_context"][0]["metadata"]
    assert extended["entrypoint_context"] == extended["trigger_context"] == []
    assert "TRIGGER_CONTEXT" in extended["missing_evidence"]
    reordered = deepcopy(args)
    reordered[2][("toy", "op")].reverse()
    reordered[4]["op"].reverse()
    assert retrieve_hypothesis(*args) == retrieve_hypothesis(*reordered)


@pytest.mark.parametrize("corruption", ["unknown_candidate", "foreign_evidence", "foreign_edge", "uncited_evidence"])
def test_fail_closed(corruption):
    args = fixture()
    if corruption == "unknown_candidate":
        args[0]["candidate_ids"] = ["other"]
    elif corruption == "foreign_evidence":
        args[5]["e1"]["case_id"] = "other"
    elif corruption == "foreign_edge":
        args[4]["op"][0]["case_id"] = "other"
    else:
        args[0]["supporting_evidence_refs"] = ["unknown"]
    with pytest.raises(ValueError):
        retrieve_hypothesis(*args)


@pytest.mark.parametrize(("source", "sink", "pattern"), [
    ("FILE_READ", "NETWORK_SEND", "P1"),
    ("NETWORK_RECEIVE", "DYNAMIC_EXEC", "P2"),
    ("FILE_READ", "FILE_WRITE", None),
    ("NETWORK_RECEIVE", "FILE_WRITE", None),
])
def test_shared_flow_predicates(source, sink, pattern):
    assert flow_pattern(source, sink) == pattern


def test_rsa_full_saved_packets():
    results = Path(__file__).resolve().parents[1] / "results" / "graph"
    saved = results / "risk_retrieval" / "rsa_full_v1_mock"
    if not (saved / "retrieval_manifest.json").is_file():
        pytest.skip("RSA Full V1 retrieval artifacts unavailable")
    report = run_retrieval(
        results / "canonical" / "rsa_full_v1",
        results / "risk_search" / "rsa_full_v1",
        results / "risk_search" / "rsa_full_v1_mock" / "static_risk_assessment.jsonl",
        results / "rsa_data" / "mg2b" / "full_v1",
        saved,
        validate_only=True,
    )
    assert report["supported_flows_diagnosed"] == 22
    assert report["hypotheses"] == 54
    assert all(row["evidence_resolution_rate"] == 1 for row in report["by_k"].values())
