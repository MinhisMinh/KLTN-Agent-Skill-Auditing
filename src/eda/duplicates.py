from __future__ import annotations

from collections import defaultdict
from typing import Any

from .text_features import simhash, text_shingles


class DisjointSet:
    def __init__(self, values: list[str]):
        self.parent = {value: value for value in values}

    def find(self, value: str) -> str:
        while self.parent[value] != value:
            self.parent[value] = self.parent[self.parent[value]]
            value = self.parent[value]
        return value

    def union(self, left: str, right: str) -> None:
        a, b = self.find(left), self.find(right)
        if a != b:
            self.parent[max(a, b)] = min(a, b)


def exact_groups(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        groups[record["sha256"]].append(record)
    output = []
    for digest, members in groups.items():
        case_ids = sorted({member["case_id"] for member in members})
        if len(members) > 1:
            output.append(
                {
                    "sha256": digest,
                    "size_bytes": members[0]["size_bytes"],
                    "file_count": len(members),
                    "case_count": len(case_ids),
                    "case_ids": case_ids,
                    "paths": sorted(member["archive_path"] for member in members),
                    "is_empty": members[0]["size_bytes"] == 0,
                }
            )
    return sorted(output, key=lambda row: (-row["case_count"], -row["file_count"], row["sha256"]))


def near_root_skill_edges(
    records: list[dict[str, Any]],
    threshold: float,
    shingle_size: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    roots = [record for record in records if record["is_case_root_skill_md"] and record["normalized_text"] is not None]
    by_normalized: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in roots:
        by_normalized[record["normalized_sha256"]].append(record)
    representatives = [members[0] for members in by_normalized.values()]
    shingles: dict[str, set[int]] = {}
    signatures: dict[str, int] = {}
    for record in representatives:
        values = text_shingles(record["normalized_text"], shingle_size)
        if values:
            shingles[record["case_id"]] = values
            signature = simhash(values)
            if signature is not None:
                signatures[record["case_id"]] = signature
    buckets: dict[tuple[int, int], list[str]] = defaultdict(list)
    for case_id, signature in signatures.items():
        for band in range(4):
            buckets[(band, (signature >> (band * 16)) & 0xFFFF)].append(case_id)
    candidates: set[tuple[str, str]] = set()
    skipped_large_buckets = 0
    for members in buckets.values():
        unique = sorted(set(members))
        if len(unique) > 500:
            skipped_large_buckets += 1
            continue
        for index, left in enumerate(unique):
            for right in unique[index + 1 :]:
                candidates.add((left, right))
    edges: list[dict[str, Any]] = []
    for left, right in sorted(candidates):
        a, b = shingles[left], shingles[right]
        score = len(a & b) / len(a | b)
        if score >= threshold:
            edges.append(
                {
                    "case_id_a": left,
                    "case_id_b": right,
                    "method": f"word_{shingle_size}gram_jaccard_v1",
                    "similarity": score,
                    "threshold": threshold,
                }
            )
    diagnostics = {
        "eligible_root_skills": len(roots),
        "unique_normalized_root_skills": len(representatives),
        "candidate_pairs": len(candidates),
        "accepted_pairs": len(edges),
        "skipped_large_lsh_buckets": skipped_large_buckets,
    }
    return edges, diagnostics


def leakage_clusters(
    case_ids: list[str],
    cases_by_id: dict[str, dict[str, Any]],
    case_fingerprints: dict[str, str],
    records: list[dict[str, Any]],
    near_edges: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    dsu = DisjointSet(case_ids)
    evidence: list[dict[str, Any]] = []

    def connect(members: list[str], evidence_type: str, value: str) -> None:
        unique = sorted(set(member for member in members if member in dsu.parent))
        if len(unique) < 2:
            return
        anchor = unique[0]
        for member in unique[1:]:
            dsu.union(anchor, member)
        evidence.append({"evidence_type": evidence_type, "value": value, "case_ids": unique})

    fingerprint_groups: dict[str, list[str]] = defaultdict(list)
    for case_id, fingerprint in case_fingerprints.items():
        fingerprint_groups[fingerprint].append(case_id)
    for fingerprint, members in fingerprint_groups.items():
        connect(members, "exact_case_fingerprint", fingerprint)

    root_hash_groups: dict[str, list[str]] = defaultdict(list)
    for record in records:
        if record["is_case_root_skill_md"]:
            root_hash_groups[record["normalized_sha256"]].append(record["case_id"])
    for digest, members in root_hash_groups.items():
        connect(members, "normalized_root_skill_sha256", digest)

    family_groups: dict[str, list[str]] = defaultdict(list)
    for case_id, case in cases_by_id.items():
        family_id = case.get("family_id")
        if family_id:
            family_groups[str(family_id)].append(case_id)
    for family_id, members in family_groups.items():
        connect(members, "dataset_family_id", family_id)

    for edge in near_edges:
        dsu.union(edge["case_id_a"], edge["case_id_b"])
        evidence.append(
            {
                "evidence_type": "near_root_skill",
                "value": f"{edge['similarity']:.6f}",
                "case_ids": [edge["case_id_a"], edge["case_id_b"]],
            }
        )

    clusters: dict[str, list[str]] = defaultdict(list)
    for case_id in case_ids:
        clusters[dsu.find(case_id)].append(case_id)
    rows = []
    for members in clusters.values():
        ordered = sorted(members)
        cluster_id = f"cluster_{ordered[0]}"
        for case_id in ordered:
            rows.append({"case_id": case_id, "leakage_cluster_id": cluster_id, "cluster_size": len(ordered)})
    return sorted(rows, key=lambda row: row["case_id"]), evidence
