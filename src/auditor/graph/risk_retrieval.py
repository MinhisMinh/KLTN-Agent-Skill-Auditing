"""Read-only retrieval and coverage accounting for canonical static evidence."""
from __future__ import annotations

import json
import math
import platform
import time
import tracemalloc
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

import pyarrow

from .canonical import _rows, _sha
from .contracts import canonical_json, versioned_stable_id
from .risk_auditor import ASSESSMENT, QUESTIONS
from .risk_search import DATA_FILES, SearchConfig, _index, _partition, _write_json, _write_jsonl, flow_pattern, search_graph

PACKET_SCHEMA = "graph_evidence_packet_v1"
DIAGNOSTIC_SCHEMA = "search_coverage_diagnostics_v1"
K_VALUES = (1, 3, 5)
CONTEXT_TYPES = {
    "AST_REPRESENTS_OPERATION": ("ASTEntity", "Operation", "execution_context"),
    "CLAIM_OPERATION_CANDIDATE_LINK": ("SemanticClaim", "Operation", "semantic_context"),
    "CLAIM_FLOW_CANDIDATE_LINK": ("SemanticClaim", "StaticFlow", "semantic_context"),
    "IOC_LINKED_TO_OPERATION": ("IOCOccurrence", "Operation", "ioc_context"),
    "IOC_LINKED_TO_FLOW": ("IOCOccurrence", "StaticFlow", "ioc_context"),
}
CONTEXT_METADATA = {
    "ASTEntity": ("language_id", "native_kind", "normalized_kind"),
    "SemanticClaim": ("claim_category", "polarity", "modality", "mapping_status", "review_status"),
    "IOCOccurrence": ("ioc_type", "source_kind", "observation_status", "resolution_status"),
}
CONTEXT_KEYS = ("entrypoint_context", "execution_context", "semantic_context", "trigger_context", "ioc_context")


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _jsonl(path):
    with path.open(encoding="utf-8") as file:
        return [json.loads(line) for line in file if line.strip()]


def load_inputs(graph_dir, search_dir):
    graph = _json(graph_dir / "graph_manifest.json")
    manifest = _json(search_dir / "search_manifest.json")
    if manifest["graph_manifest_sha256"] != _sha(graph_dir / "graph_manifest.json"):
        raise ValueError("search artifact belongs to a different graph")
    for name in DATA_FILES:
        if manifest["artifacts"].get(name) != _sha(search_dir / name):
            raise ValueError(f"search hash mismatch: {name}")
    options = {**manifest["configuration"], "patterns": tuple(manifest["configuration"]["patterns"])}
    config = SearchConfig(**options)
    search_graph(graph_dir, search_dir, config, case_id=manifest["case_id"], validate_only=True)
    return graph, manifest, config


def coverage_diagnostics(graph_dir, mg2b_dir, graph, candidates, config):
    manifest_path = mg2b_dir / "rsa_mg2b_manifest.json"
    upstream = _json(manifest_path)
    if (_sha(manifest_path) != graph["inputs"]["mg2b"]["manifest_sha256"]
            or upstream["dataset_tree_sha256"] != graph["dataset"]["tree_sha256"]):
        raise ValueError("MG2B lineage differs from the canonical graph")
    flows_file, evidence_file = ("rsa_mg2b_flow_candidates.parquet", "rsa_mg2b_flow_evidence.parquet")
    for name in (flows_file, evidence_file):
        if _sha(mg2b_dir / name) != upstream["outputs"][name]:
            raise ValueError(f"MG2B artifact hash mismatch: {name}")
    nodes = _index(_rows(graph_dir / "canonical_nodes.parquet"), "node_id")
    evidence = _index(_rows(graph_dir / "canonical_evidence.parquet"), "evidence_node_id")
    by_source, edges, candidates_by_anchor, upstream_steps = (defaultdict(list) for _ in range(4))
    for node in nodes.values():
        if node["node_type"] == "StaticFlow":
            by_source[(node["case_id"], node["source_record_id"])].append(node)
    for edge in _rows(graph_dir / "canonical_edges.parquet"):
        edges[edge["source_node_id"]].append(edge)
    for candidate in candidates:
        if candidate["path_steps"]:
            candidates_by_anchor[candidate["anchor_node_id"]].append(candidate)
    for step in _rows(mg2b_dir / evidence_file):
        upstream_steps[(step["case_id"], step["flow_id"])].append(step)
    rows = []
    supported = [f for f in _rows(mg2b_dir / flows_file) if f["flow_status"] == "STATICALLY_SUPPORTED"]
    for flow in sorted(supported, key=lambda r: (r["case_id"], r["flow_id"])):
        key = flow["case_id"], flow["flow_id"]
        matches = by_source[key]
        node = matches[0] if len(matches) == 1 else None
        errors, endpoint_ids = [], []
        flow_id = node["node_id"] if node else None
        links = edges[flow_id]
        if not node:
            errors.append("missing_or_duplicate_canonical_flow")
        elif (node["analysis_status"] != flow["flow_status"] or node["relative_path"] != flow["relative_path"]
              or any(json.loads(node["attributes_json"])[f"{role}_operation_{suffix}"]
                     != flow[f"{role}_operation_{suffix}"]
                     for role in ("source", "sink") for suffix in ("id", "type"))):
            errors.append("canonical_flow_identity_or_status_mismatch")
        for role in ("source", "sink"):
            endpoint = [edge for edge in links if edge["edge_type"] == f"FLOW_HAS_{role.upper()}_OPERATION"]
            if len(endpoint) != 1:
                errors.append(f"{role}_edge_cardinality")
                continue
            edge = endpoint[0]
            op = nodes[edge["target_node_id"]]
            endpoint_ids.append(edge["edge_id"])
            if (op["case_id"] != key[0] or op["node_type"] != "Operation"
                    or op["source_record_id"] != flow[f"{role}_operation_id"]
                    or json.loads(op["attributes_json"])["operation_type"] != flow[f"{role}_operation_type"]
                    or edge["analysis_status"] != flow["flow_status"]):
                errors.append(f"{role}_edge_endpoint_or_status_mismatch")
        steps = [evidence[edge["target_node_id"]] for edge in links
                 if edge["edge_type"] == "FLOW_SUPPORTED_BY_EVIDENCE" and edge["target_node_id"] in evidence]
        def step_key(row, id_field):
            fields = ("case_id", "relative_path", "line_start", "line_end", "evidence_ref")
            return (row[id_field], *(row[field] for field in fields))
        if (not steps or Counter(step_key(r, "source_record_id") for r in steps)
                != Counter(step_key(r, "evidence_id") for r in upstream_steps[key])
                or len(steps) != sum(edge["edge_type"] == "FLOW_SUPPORTED_BY_EVIDENCE" for edge in links)
                or any(step["analysis_status"] != flow["flow_status"] for step in steps)):
            errors.append("canonical_source_evidence_mismatch")
        source, sink = flow["source_operation_type"], flow["sink_operation_type"]
        pattern = flow_pattern(source, sink)
        traversed = bool(node and not errors and config.max_hops >= 2)
        expected = traversed and pattern in config.patterns
        seen = [r["candidate_id"] for r in candidates_by_anchor[flow_id] if r["pattern"] == pattern
                and r["analysis_status"] == flow["flow_status"]]
        if bool(seen) != expected:
            errors.append("search_candidate_mismatch")
        rows.append({
            "case_id": key[0], "upstream_flow_id": key[1], "canonical_node_id": flow_id,
            "source_operation_type": source, "sink_operation_type": sink,
            "endpoint_edge_ids": endpoint_ids, "source_evidence_refs": sorted(r["evidence_node_id"] for r in steps),
            "traversed": traversed, "candidate_ids": seen, "errors": errors,
            "pattern_checks": {
                "P1": {"source_matches": source in {"FILE_READ", "ENV_READ"}, "sink_matches": sink == "NETWORK_SEND"},
                "P2": {"source_matches": source == "NETWORK_RECEIVE", "sink_matches": sink in {"PROCESS_EXEC", "DYNAMIC_EXEC"}},
            },
            "coverage_reason": ("GRAPH_OR_SEARCH_DEFECT" if errors else "MATCHED" if seen else
                                "OUTSIDE_P1_P2_OPERATION_PAIRS" if not pattern else
                                "HOP_BUDGET" if not traversed else "PATTERN_DISABLED"),
            "limitations": ["SEMANTIC_ASSOCIATIONS_ARE_CONTEXT", "CEG_LACKS_TYPED_ENTRYPOINT_AND_TRIGGER_EDGES"],
        })
    return {
        "schema_version": DIAGNOSTIC_SCHEMA, "status": "FAIL" if any(r["errors"] for r in rows) else "PASS",
        "mg2b_manifest_sha256": _sha(manifest_path), "flow_count": len(rows),
        "coverage_reasons": dict(Counter(r["coverage_reason"] for r in rows)), "flows": rows,
    }


def _context(anchors, case_id, nodes, incoming, limit):
    groups = {key: [] for key in CONTEXT_KEYS}
    for target in sorted(anchors):
        for edge in incoming.get(target, ()):
            if edge["edge_type"] not in CONTEXT_TYPES:
                continue
            source_type, target_type, group = CONTEXT_TYPES[edge["edge_type"]]
            source, destination = nodes[edge["source_node_id"]], nodes[target]
            if any(row["case_id"] != case_id for row in (edge, source, destination)):
                raise ValueError("cross-case context")
            if source["node_type"] != source_type or destination["node_type"] != target_type:
                raise ValueError("invalid context endpoint type")
            if source_type == "IOCOccurrence" and edge["analysis_status"] != "UPSTREAM_STATIC_LINK":
                continue
            attrs = json.loads(source["attributes_json"])
            groups[group].append({
                "edge_id": edge["edge_id"], "edge_type": edge["edge_type"],
                "node_id": source["node_id"], "anchor_node_id": target,
                "source_record_id": source["source_record_id"], "analysis_status": edge["analysis_status"],
                "metadata": {key: attrs[key] for key in CONTEXT_METADATA[source_type] if key in attrs},
                "uncertainty_flags": sorted(set(json.loads(edge["uncertainty_flags_json"]))
                                            | set(json.loads(source["uncertainty_flags_json"]))),
            })
    truncated = {key: len(rows) - limit for key, rows in groups.items() if len(rows) > limit}
    for key, rows in groups.items():
        rows.sort(key=lambda row: (row["analysis_status"] != "POTENTIAL_DECLARATION_MISMATCH", row["edge_id"]))
        groups[key] = rows[:limit]
    return groups, truncated


def _refs(values):
    if (not isinstance(values, list) or not all(isinstance(v, str) and v for v in values)
            or len(values) != len(set(values))):
        raise ValueError("invalid or duplicate hypothesis references")
    return set(values)


def retrieve_hypothesis(hypothesis, candidate_index, groups, nodes, incoming, evidence, provenance, limit):
    case_id = hypothesis["case_id"]
    seeds = _refs(hypothesis["candidate_ids"])
    supporting = _refs(hypothesis["supporting_evidence_refs"])
    contradicting = _refs(hypothesis["contradicting_evidence_refs"])
    if hypothesis["schema_version"] != ASSESSMENT or not seeds or not supporting or supporting & contradicting:
        raise ValueError("invalid hypothesis record")
    if not seeds <= candidate_index.keys():
        raise ValueError("unknown candidate")
    seed_rows = [candidate_index[key] for key in sorted(seeds)]
    if any(row["case_id"] != case_id for row in seed_rows):
        raise ValueError("cross-case hypothesis candidate")
    seed_refs = set().union(*(set(row["evidence_refs"]) for row in seed_rows))
    cited = supporting | contradicting
    if cited - seed_refs or any(not set(row["evidence_refs"]) & supporting for row in seed_rows):
        raise ValueError("evidence outside cited candidates")
    if any(ref not in evidence or evidence[ref]["case_id"] != case_id for ref in cited):
        raise ValueError("unknown or cross-case hypothesis evidence")
    categories = _refs(hypothesis["risk_category"])
    if categories != {row["pattern"] for row in seed_rows}:
        raise ValueError("hypothesis pattern does not match cited candidates")
    pool = {row["candidate_id"]: row for seed in seed_rows
            for row in groups[(case_id, seed["operation_group"])]}
    ranked = []
    for key, row in sorted(pool.items()):
        ctx, _ = _context(row["node_ids"], case_id, nodes, incoming, limit)
        scores = {
            "cited": int(key in seeds),
            "matching_pattern": int(row["pattern"] in categories),
            "supporting_reference_overlap": len(supporting.intersection(row["evidence_refs"])),
            "evidence_strength": {"GROUNDED_RELATIONAL_PATH": 2, "UNRESOLVED_RELATIONAL_CANDIDATE": 1,
                                  "OPERATION_LEVEL_SIGNAL": 0}[row["candidate_kind"]],
            "context_completeness": sum(bool(rows) for rows in ctx.values()),
            "review_value": int(bool(contradicting.intersection(row["evidence_refs"])) or
                                any(item["analysis_status"] == "POTENTIAL_DECLARATION_MISMATCH"
                                    for item in ctx["semantic_context"])),
        }
        ranked.append((row, scores))
    ranked.sort(key=lambda item: (*(-v for v in item[1].values()), item[0]["candidate_id"]))
    unique, seen = [], set()
    for row, scores in ranked:
        # Equivalent pattern variants share canonical endpoints and relationship IDs.
        signature = (row["anchor_node_id"], tuple(step["edge_id"] for step in row["path_steps"]))
        if signature not in seen:
            unique.append((row, scores))
            seen.add(signature)
    packets = []
    for k in K_VALUES:
        chosen = unique[:k]
        selected_ids = {row["candidate_id"] for row, _ in chosen}
        anchors = {node_id for row, _ in chosen for node_id in row["node_ids"]}
        context, truncated = _context(anchors, case_id, nodes, incoming, limit)
        # Preserve cited context even if deduplication or a small K excludes its path.
        unc = {flag for row, _ in chosen for flag in row["uncertainty_flags"]}
        unc.update(flag for row in seed_rows for flag in row["uncertainty_flags"])
        unc.update(flag for rows in context.values() for item in rows for flag in item["uncertainty_flags"])
        missing = {item for row, _ in chosen for item in row["missing_evidence"]}
        if context["semantic_context"]:
            missing.discard("LINKED_SEMANTIC_CONTEXT")
        if context["ioc_context"]:
            missing.discard("GROUNDED_IOC_CONTEXT")
        if not context["execution_context"]:
            missing.add("AST_OPERATION_CONTEXT")
        refs = cited | {ref for row, _ in chosen for ref in row["evidence_refs"]}
        if any(ref not in evidence or evidence[ref]["case_id"] != case_id for ref in refs):
            raise ValueError("invalid selected evidence reference")
        packets.append({
            "schema_version": PACKET_SCHEMA, "case_id": case_id, "hypothesis_id": hypothesis["hypothesis_id"],
            "risk_category": sorted(categories), "k": k, "candidate_ids": sorted(seeds),
            "eligible_candidate_ids": sorted(pool), "omitted_cited_candidate_ids": sorted(seeds - selected_ids),
            "selected_paths": [{
                **{key: row[key] for key in ("candidate_id", "pattern", "candidate_kind", "analysis_status",
                                             "anchor_node_id", "node_ids", "source_operation_id", "sink_operation_id",
                                             "operation_type", "path_steps", "evidence_refs", "provenance_edge_ids",
                                             "missing_evidence", "uncertainty_flags")},
                "ranking_components": scores,
            } for row, scores in chosen],
            "source_evidence_refs": sorted(refs),
            "supporting_evidence_refs": sorted(supporting), "contradicting_evidence_refs": sorted(contradicting),
            **context, "context_truncated": truncated, "missing_evidence": sorted(missing),
            "uncertainty_flags": sorted(unc), "provenance": provenance,
        })
    return packets


def _metrics(packets):
    count = len(packets)
    sizes = [len(canonical_json(packet).encode("utf-8")) for packet in packets]
    eligible = sum(len(packet["eligible_candidate_ids"]) for packet in packets)
    cited = sum(len(packet["candidate_ids"]) for packet in packets)
    omitted = sum(len(packet["omitted_cited_candidate_ids"]) for packet in packets)
    selected = sum(len(packet["selected_paths"]) for packet in packets)
    coverage = {key: sum(bool(p[key]) for p in packets) for key in CONTEXT_KEYS}
    refs = sum(len(p["source_evidence_refs"]) for p in packets)
    return {
        "packets": count, "selected_candidates": selected, "eligible_candidates": eligible,
        "retention": selected / eligible if eligible else None,
        "cited_candidate_retention": (cited - omitted) / cited if cited else None,
        "context_nonempty_packets": coverage,
        "context_completeness": sum(coverage.values()) / (count * len(CONTEXT_KEYS)) if count else None,
        "grounded_entrypoint_rate": coverage["entrypoint_context"] / count if count else None,
        "grounded_trigger_rate": coverage["trigger_context"] / count if count else None,
        "evidence_references": refs, "resolved_evidence_references": refs,
        "evidence_resolution_rate": 1.0 if refs else None,
        "packet_bytes": {"median": median(sizes) if sizes else None, "max": max(sizes, default=None)},
        "estimated_tokens": {"method": "ceil(utf8_bytes/4)", "median": median([math.ceil(s / 4) for s in sizes]) if sizes else None,
                             "max": math.ceil(max(sizes) / 4) if sizes else None},
    }


def validate_assessment_identity(row, selected_ids):
    candidates = _refs(row["candidate_ids"])
    evidence = _refs(row["supporting_evidence_refs"])
    question = row["question_code"]
    if not candidates <= selected_ids or question not in QUESTIONS:
        raise ValueError("hypothesis references outside the original audit inputs")
    expected = versioned_stable_id(
        ASSESSMENT, "hypothesis", case_id=row["case_id"], question=question,
        candidates=sorted(candidates), refs=sorted(evidence),
    )
    if row["hypothesis_id"] != expected:
        raise ValueError("hypothesis identity does not match its references")


def run_retrieval(graph_dir: Path, search_dir: Path, assessment: Path, mg2b_dir: Path, output_dir: Path,
                  *, ks=K_VALUES, context_limit=4, validate_only=False):
    if any(output_dir.resolve().is_relative_to(path.resolve()) for path in
           (graph_dir, search_dir, assessment.parent, mg2b_dir)):
        raise ValueError("output must be outside the input directories")
    if not ks or set(ks) - set(K_VALUES) or not 1 <= context_limit <= 20:
        raise ValueError("invalid K or context limit")
    start = time.perf_counter()
    graph, search_manifest, config = load_inputs(graph_dir, search_dir)
    candidates = _jsonl(search_dir / DATA_FILES[0])
    candidate_index = _index(candidates, "candidate_id")
    diagnostics = coverage_diagnostics(graph_dir, mg2b_dir, graph, candidates, config)
    if diagnostics["status"] != "PASS":
        if not validate_only:
            output_dir.mkdir(parents=True, exist_ok=False)
            _write_json(output_dir / "search_coverage_diagnostics.json", diagnostics)
        raise ValueError("supported flow coverage reconciliation failed")
    audit_manifest = assessment.parent / "audit_manifest.json"
    search_hash = _sha(search_dir / "search_manifest.json")
    assessments = _index(_jsonl(assessment), "hypothesis_id")
    selected_ids = {row["candidate_id"] for row in _jsonl(search_dir / DATA_FILES[1])}
    for row in assessments.values():
        validate_assessment_identity(row, selected_ids)
    if audit_manifest.is_file():
        audit = _json(audit_manifest)
        if (audit["search_manifest_sha256"] != search_hash or audit["status"] != "PASS"
                or audit["hypothesis_count"] != len(assessments)):
            raise ValueError("assessment lineage, status or count differs from audit manifest")
    provenance = {
        "dataset_tree_sha256": graph["dataset"]["tree_sha256"],
        "graph_manifest_sha256": search_manifest["graph_manifest_sha256"],
        "search_manifest_sha256": search_hash, "assessment_sha256": _sha(assessment),
    }
    groups, incoming = defaultdict(list), defaultdict(list)
    for row in candidates:
        groups[(row["case_id"], row["operation_group"])].append(row)
    nodes = _index(_rows(graph_dir / "canonical_nodes.parquet"), "node_id")
    evidence = _index(_rows(graph_dir / "canonical_evidence.parquet"), "evidence_node_id")
    for edge in _rows(graph_dir / "canonical_edges.parquet"):
        if edge["edge_type"] in CONTEXT_TYPES:
            incoming[edge["target_node_id"]].append(edge)
    durations, packets = [], []
    for key in sorted(assessments):
        begun = time.perf_counter()
        result = retrieve_hypothesis(assessments[key], candidate_index, groups, nodes, incoming,
                                     evidence, provenance, context_limit)
        durations.append((time.perf_counter() - begun) * 1000)
        packets.extend(packet for packet in result if packet["k"] in ks)
    checks = {
        "status": "PASS", "hypotheses": len(assessments), "supported_flows_diagnosed": diagnostics["flow_count"],
        "cross_case_violations": 0, "unsupported_references": 0,
        "by_k": {str(k): _metrics([p for p in packets if p["k"] == k]) for k in sorted(set(ks))},
    }
    filenames = ("search_coverage_diagnostics.json", "graph_evidence_packets.jsonl", "retrieval_validation.json")
    if validate_only:
        saved = _json(output_dir / "retrieval_manifest.json")
        if (saved["provenance"] != provenance
                or saved["configuration"] != {"k": sorted(set(ks)), "context_limit_per_type": context_limit,
                                              "context_hops": 1}
                or any(saved["artifacts"].get(name) != _sha(output_dir / name) for name in filenames)):
            raise ValueError("saved retrieval manifest mismatch")
        if (_json(output_dir / filenames[0]) != diagnostics or _jsonl(output_dir / filenames[1]) != packets
                or _json(output_dir / filenames[2]) != checks):
            raise ValueError("saved retrieval output differs from recomputation")
    else:
        output_dir.mkdir(parents=True, exist_ok=False)
        _write_json(output_dir / filenames[0], diagnostics)
        _write_jsonl(output_dir / filenames[1], packets)
        _write_json(output_dir / filenames[2], checks)
        _write_json(output_dir / "retrieval_manifest.json", {
            "schema_version": "graph_retrieval_manifest_v1", "provenance": provenance,
            "configuration": {"k": sorted(set(ks)), "context_limit_per_type": context_limit, "context_hops": 1},
            "python": platform.python_version(), "platform": platform.platform(), "pyarrow": pyarrow.__version__,
            "elapsed_seconds": time.perf_counter() - start,
            "median_hypothesis_ms": median(durations) if durations else None,
            "p95_hypothesis_ms": sorted(durations)[math.ceil(0.95 * len(durations)) - 1] if durations else None,
            "python_peak_bytes": tracemalloc.get_traced_memory()[1] if tracemalloc.is_tracing() else None,
            "artifacts": {name: _sha(output_dir / name) for name in filenames},
        })
    return checks
