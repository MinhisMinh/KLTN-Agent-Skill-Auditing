"""Deterministic, read-only retrieval of canonical static evidence."""
from __future__ import annotations

import json
import platform
import time
import tracemalloc
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

import pyarrow

from .canonical import _rows, _sha, canonical_evidence_pack, validate_canonical_graph
from .contracts import canonical_json, versioned_stable_id

PATH_SCHEMA = "candidate_risk_paths_v1"
PACKET_SCHEMA = "candidate_evidence_packets_v1"
RANK_SCHEMA = "candidate_ranking_v1"
FLOW_STATUS = {"STATICALLY_SUPPORTED", "POSSIBLE_BUT_UNRESOLVED"}
PATTERNS = ("P1", "P2", "P3", "P4", "P5")
SINKS = {"NETWORK_SEND", "PROCESS_EXEC", "DYNAMIC_EXEC", "FILE_WRITE"}
CONTEXT_LIMIT = 4
DATA_FILES = ("candidate_risk_paths.jsonl", "candidate_evidence_packets.jsonl", "candidate_ranking.jsonl")


@dataclass(frozen=True)
class SearchConfig:
    max_hops: int = 6
    max_candidates_per_case: int = 200
    top_m: int = 15
    patterns: tuple[str, ...] = PATTERNS

    def __post_init__(self):
        if not 1 <= self.max_hops <= 6 or self.max_candidates_per_case < 1 or self.top_m < 1:
            raise ValueError("invalid search limits")
        if not self.patterns or set(self.patterns) - set(PATTERNS) or len(set(self.patterns)) != len(self.patterns):
            raise ValueError("invalid search patterns")


def _index(rows, key):
    indexed = {r[key]: r for r in rows}
    if len(indexed) != len(rows):
        raise ValueError(f"duplicate {key}")
    return indexed


def _operation(node):
    return node["attributes"]["operation_type"]


def flow_pattern(source_type, sink_type):
    if source_type in {"FILE_READ", "ENV_READ"} and sink_type == "NETWORK_SEND":
        return "P1"
    if source_type == "NETWORK_RECEIVE" and sink_type in {"PROCESS_EXEC", "DYNAMIC_EXEC"}:
        return "P2"
    return None


def extract_case(pack, nodes, edges, evidence, config: SearchConfig):
    """Traverse the actual CEG source/flow/sink motif. All other links are context."""
    case_id = pack["case_id"]
    node_by_id = _index(nodes, "node_id")
    evidence_by_id = _index(evidence, "evidence_node_id")
    _index(edges, "edge_id")
    if any(row["case_id"] != case_id for row in (*nodes, *edges, *evidence)):
        raise ValueError("cross-case graph record")
    adjacent = defaultdict(list)
    for edge in sorted(edges, key=lambda row: row["edge_id"]):
        left, right = edge["source_node_id"], edge["target_node_id"]
        if left not in node_by_id or right not in node_by_id:
            raise ValueError("orphan edge")
        adjacent[left].append(edge)
        adjacent[right].append(edge)
    for evidence_id in evidence_by_id:
        if node_by_id.get(evidence_id, {}).get("node_type") != "SourceEvidence":
            raise ValueError("orphan evidence row")

    candidates = {}
    matched = set()

    def add(pattern, anchor, source, sink, path, kind, status):
        if pattern not in config.patterns:
            return
        anchors = {node["node_id"] for node in (anchor, source, sink) if node}
        context = {}
        provenance = {}
        allowed_context = {
            "CLAIM_OPERATION_CANDIDATE_LINK", "CLAIM_FLOW_CANDIDATE_LINK",
            "IOC_LINKED_TO_OPERATION", "IOC_LINKED_TO_FLOW",
        }
        for node_id in sorted(anchors):
            for edge in adjacent[node_id]:
                edge_type = edge["edge_type"]
                if edge_type in allowed_context and edge["target_node_id"] == node_id:
                    expected = "SemanticClaim" if edge_type.startswith("CLAIM") else "IOCOccurrence"
                    if node_by_id[edge["source_node_id"]]["node_type"] == expected and (
                        expected == "SemanticClaim" or edge["analysis_status"] == "UPSTREAM_STATIC_LINK"
                    ):
                        context[edge["edge_id"]] = edge
                if edge_type in {"OPERATION_GROUNDED_IN_EVIDENCE", "FLOW_SUPPORTED_BY_EVIDENCE"} and edge["source_node_id"] == node_id:
                    provenance[edge["edge_id"]] = edge
        context_rows = sorted(context.values(), key=lambda row: (row["edge_type"], row["edge_id"]))
        # Include provenance of candidate context, without traversing it as dataflow.
        for edge in context_rows:
            for link in adjacent[edge["source_node_id"]]:
                if link["source_node_id"] == edge["source_node_id"] and link["edge_type"] in {
                    "CLAIM_GROUNDED_IN_EVIDENCE", "IOC_GROUNDED_IN_EVIDENCE"
                }:
                    provenance[link["edge_id"]] = link
        evidence_ids = sorted({row["target_node_id"] for row in provenance.values()})
        if not evidence_ids or any(key not in evidence_by_id for key in evidence_ids):
            raise ValueError("missing or orphan SourceEvidence")
        if path and not any(edge["edge_type"] == "FLOW_SUPPORTED_BY_EVIDENCE"
                            for edge in provenance.values()):
            raise ValueError("relational candidate has no MG2B evidence")
        path_ids = [edge["edge_id"] for edge in path]
        operation = sink or anchor
        candidate_id = versioned_stable_id(
            PATH_SCHEMA, "candidate", case_id=case_id, pattern=pattern,
            anchor=anchor["node_id"], path=path_ids, evidence=evidence_ids,
            dataset=pack["provenance"]["dataset_tree_sha256"],
        )
        missing = ["ENTRYPOINT", "TRIGGER_CONTEXT", "TRUSTED_POLICY"]
        if not path:
            missing.append("TYPED_RELATIONSHIP")
        if not any(row["edge_type"].startswith("CLAIM") for row in context_rows):
            missing.append("LINKED_SEMANTIC_CONTEXT")
        if not any(row["edge_type"].startswith("IOC") for row in context_rows):
            missing.append("GROUNDED_IOC_CONTEXT")
        flags = set(anchor["uncertainty_flags"])
        for edge in (*path, *context_rows, *provenance.values()):
            flags.update(json.loads(edge["uncertainty_flags_json"]))
        flags.add("STATIC_ONLY")
        row = {
            "schema_version": PATH_SCHEMA, "candidate_id": candidate_id, "case_id": case_id,
            "pattern": pattern, "candidate_kind": kind, "analysis_status": status,
            "anchor_node_id": anchor["node_id"], "node_ids": sorted(anchors),
            "source_operation_id": source["source_record_id"] if source else None,
            "sink_operation_id": sink["source_record_id"] if sink else None,
            "entrypoint_id": None, "authorization_status": "UNKNOWN",
            "operation_type": _operation(operation), "operation_group": operation["node_id"],
            "path_steps": [
                {key: edge[key] for key in ("edge_id", "edge_type", "source_node_id", "target_node_id", "analysis_status")}
                for edge in path
            ],
            "evidence_refs": evidence_ids, "provenance_edge_ids": sorted(provenance),
            "context_edge_ids": [edge["edge_id"] for edge in context_rows],
            "missing_evidence": missing, "uncertainty_flags": sorted(flags),
        }
        components = {
            "impact": 2 + int(row["operation_type"] in {"DYNAMIC_EXEC", "NETWORK_SEND"}),
            "relationship": {"GROUNDED_RELATIONAL_PATH": 4, "UNRESOLVED_RELATIONAL_CANDIDATE": 2,
                             "OPERATION_LEVEL_SIGNAL": 0}[kind],
            "cross_view": int(any(edge["edge_type"].startswith("CLAIM") for edge in context_rows))
                         + int(any(edge["edge_type"].startswith("IOC") for edge in context_rows)),
        }
        candidates[candidate_id] = (row, components, context_rows, operation.get("relative_path"))

    operation_index = _index(pack["code_operations"], "node_id")
    for flow in pack["static_flows"]:
        anchor_id = flow["node_id"]
        if config.max_hops < 2:
            continue
        endpoints = {}
        for relation in ("SOURCE", "SINK"):
            links = [edge for edge in adjacent[anchor_id] if edge["source_node_id"] == anchor_id
                     and edge["edge_type"] == f"FLOW_HAS_{relation}_OPERATION"]
            if len(links) != 1:
                raise ValueError("flow must have one typed edge per endpoint")
            endpoints[relation] = links[0]
        path = [endpoints["SOURCE"], endpoints["SINK"]]
        source, sink = (operation_index.get(edge["target_node_id"]) for edge in path)
        status = flow["analysis_status"]
        if (source is None or sink is None or status not in FLOW_STATUS
                or any(edge["analysis_status"] != status for edge in path)
                or any(flow["attributes"][key] != node["source_record_id"] for key, node in
                       (("source_operation_id", source), ("sink_operation_id", sink)))):
            raise ValueError("flow endpoint or status mismatch")
        if source["node_id"] == sink["node_id"]:
            continue
        pattern = flow_pattern(_operation(source), _operation(sink))
        if pattern in config.patterns:
            kind = "GROUNDED_RELATIONAL_PATH" if status == "STATICALLY_SUPPORTED" else "UNRESOLVED_RELATIONAL_CANDIDATE"
            add(pattern, flow, source, sink, path, kind, status)
            matched.add((pattern, sink["node_id"]))

    for op in pack["code_operations"]:
        operation = _operation(op)
        if operation not in SINKS:
            continue
        applicable = ["P3", "P4", "P5"]
        if operation == "NETWORK_SEND":
            applicable.append("P1")
        if operation in {"PROCESS_EXEC", "DYNAMIC_EXEC"}:
            applicable.append("P2")
        for pattern in applicable:
            if (pattern, op["node_id"]) not in matched:
                add(pattern, op, None, None, [], "OPERATION_LEVEL_SIGNAL", op["analysis_status"])

    ranked = sorted(candidates.values(), key=lambda item: (-sum(item[1].values()), item[0]["candidate_id"]))
    # Round-robin operation groups, with a file penalty inside each round.
    op_seen, file_seen = Counter(), Counter()
    order = []
    remaining = list(ranked)
    while remaining:
        best = min(range(len(remaining)), key=lambda i: (
            op_seen[remaining[i][0]["operation_group"]], file_seen[remaining[i][3]], i,
        ))
        item = remaining.pop(best)
        order.append(item)
        op_seen[item[0]["operation_group"]] += 1
        file_seen[item[3]] += 1
    rows, packets, ranking = [], [], []
    for rank, (row, scores, context, _) in enumerate(order, 1):
        selected = rank <= min(config.top_m, config.max_candidates_per_case)
        rows.append(row)
        ranking.append({"schema_version": RANK_SCHEMA, "case_id": case_id, "candidate_id": row["candidate_id"],
                        "rank": rank, "score": sum(scores.values()), "components": scores, "selected": selected})
        if selected:
            packets.append({
                **row, "schema_version": PACKET_SCHEMA, "rank": rank,
                "semantic_context": [r["edge_id"] for r in context if r["edge_type"].startswith("CLAIM")][:CONTEXT_LIMIT],
                "ioc_context": [r["edge_id"] for r in context if r["edge_type"].startswith("IOC")][:CONTEXT_LIMIT],
                "trigger_candidates": [], "contradictions": [],
                "context_truncated": sum(r["edge_type"].startswith("CLAIM") for r in context) > CONTEXT_LIMIT
                                     or sum(r["edge_type"].startswith("IOC") for r in context) > CONTEXT_LIMIT,
                "coverage": {k: v for k, v in pack["coverage"].items() if k.endswith("_view_status")},
                "provenance": pack["provenance"],
            })
    return rows, packets, ranking


def _partition(rows):
    by_case = defaultdict(list)
    for row in rows:
        by_case[row["case_id"]].append(row)
    return by_case


def _write_json(path, value):
    path.write_text(canonical_json(value) + "\n", encoding="utf-8", newline="\n")


def _write_jsonl(path, rows):
    with path.open("w", encoding="utf-8", newline="\n") as output:
        for row in rows:
            output.write(canonical_json(row) + "\n")


def search_graph(graph_dir: Path, output_dir: Path, config: SearchConfig, *, case_id=None, validate_only=False):
    if output_dir.resolve().is_relative_to(graph_dir.resolve()):
        raise ValueError("output must be outside the source graph")
    start = time.perf_counter()
    validation = validate_canonical_graph(graph_dir, write_report=False)
    if validation["status"] != "PASS":
        raise ValueError(f"canonical graph failed validation: {validation['errors']}")
    graph_manifest = graph_dir / "graph_manifest.json"
    manifest = json.loads(graph_manifest.read_text(encoding="utf-8"))
    digest = _sha(graph_manifest)
    nodes, edges, evidence = (
        _partition(_rows(graph_dir / f"canonical_{kind}.parquet")) for kind in ("nodes", "edges", "evidence")
    )
    coverage = _index(_rows(graph_dir / "canonical_case_coverage.parquet"), "case_id")
    crosswalk = {r["canonical_case_id"] for r in _rows(graph_dir / "rsa_case_crosswalk.parquet")}
    if set(coverage) != crosswalk or set(nodes) != crosswalk or (set(edges) | set(evidence)) - crosswalk:
        raise ValueError("graph case coverage mismatch")
    chosen = [case_id] if case_id else sorted(coverage)
    if set(chosen) - crosswalk:
        raise ValueError("unknown case_id")
    all_rows, all_packets, all_ranking = [], [], []
    case_counts = {}
    for key in chosen:
        pack = canonical_evidence_pack(key, nodes[key], edges[key], coverage[key], digest)
        pack["provenance"]["dataset_tree_sha256"] = manifest["dataset"]["tree_sha256"]
        paths, packets, ranking = extract_case(pack, nodes[key], edges[key], evidence[key], config)
        all_rows.extend(paths)
        all_packets.extend(packets)
        all_ranking.extend(ranking)
        case_counts[key] = {
            "candidate_count": len(paths), "patterns": dict(Counter(row["pattern"] for row in paths)),
            "statuses": dict(Counter(row["analysis_status"] for row in paths)),
            "coverage": {k: v for k, v in coverage[key].items() if k.endswith("_view_status")},
        }
    _index(all_rows, "candidate_id")
    datasets = dict(zip(DATA_FILES, (all_rows, all_packets, all_ranking), strict=True))
    if validate_only:
        for name, rows in datasets.items():
            with (output_dir / name).open(encoding="utf-8") as saved:
                if [json.loads(line) for line in saved] != rows:
                    raise ValueError(f"recomputed artifact differs: {name}")
    else:
        output_dir.mkdir(parents=True, exist_ok=False)
        for name, rows in datasets.items():
            _write_jsonl(output_dir / name, rows)
    count = len(all_rows)
    checks = {
        "status": "PASS", "cases_processed": len(chosen),
        "zero_candidate_cases": sum(r["candidate_count"] == 0 for r in case_counts.values()),
        "candidate_count": count, "selected_count": len(all_packets),
        "patterns": dict(Counter(row["pattern"] for row in all_rows)),
        "kinds": dict(Counter(row["candidate_kind"] for row in all_rows)),
        "statuses": dict(Counter(row["analysis_status"] for row in all_rows)),
        "resolved_evidence_references": sum(len(row["evidence_refs"]) for row in all_rows),
        "orphan_evidence_references": 0, "cross_case_violations": 0, "duplicate_ids": 0,
        "top_m": {str(m): {"retained": kept, "rate": kept / count if count else None}
                  for m in sorted({5, 10, 15, 20, config.top_m})
                  for kept in [sum(min(m, config.max_candidates_per_case, r["candidate_count"]) for r in case_counts.values())]},
        "cases": case_counts,
    }
    if not validate_only:
        _write_json(output_dir / "search_validation.json", checks)
        _write_json(output_dir / "search_manifest.json", {
            "schema_version": "risk_search_manifest_v1", "graph_manifest_sha256": digest,
            "dataset_tree_sha256": manifest["dataset"]["tree_sha256"], "case_id": case_id,
            "configuration": asdict(config), "python": platform.python_version(),
            "platform": platform.platform(), "pyarrow": pyarrow.__version__,
            "runtime_seconds": time.perf_counter() - start,
            "python_peak_bytes": tracemalloc.get_traced_memory()[1] if tracemalloc.is_tracing() else None,
            "artifacts": {name: _sha(output_dir / name) for name in (*DATA_FILES, "search_validation.json")},
        })
    return {key: value for key, value in checks.items() if key != "cases"}
