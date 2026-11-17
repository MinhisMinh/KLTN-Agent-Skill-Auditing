"""Read-only IOC artifact inventory and dependency audit.

The script never moves, deletes, validates, or rewrites run directories. It
materializes only the requested inventory JSON outside those directories.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MANIFEST_NAMES = ("manifest.json", "vt_manifest.json", "graph_delta_manifest.json")
VALIDATION_NAMES = ("extraction_validation.json", "enrichment_validation.json", "graph_delta_validation.json")
PRIMARY_NAMES = (
    "ioc_records.parquet",
    "vt_enrichment.parquet",
    "ioc_graph_nodes.parquet",
    "ioc_graph_edges.parquet",
    "pipeline_events.jsonl",
    "source_inventory.json",
    "extraction_failures.json",
    "quota_state.json",
)
TEXT_SUFFIXES = {".json", ".jsonl", ".md", ".py", ".toml", ".yaml", ".yml", ".txt", ".ps1", ".sh"}

ACTIVE = {
    "rsa_ioc_full_20261114_v3",
    "rsa_vt_live_full_20261114T074114Z",
    "rsa_ioc_graph_delta_live_20261114T074114Z",
}
RESEARCH = {
    *(f"ioc_offline_pilot_20261114_v{i}" for i in range(1, 5)),
    *(f"ioc_vt_dry_run_20261114_v{i}" for i in range(1, 5)),
    *(f"ioc_graph_delta_pilot_20261114_v{i}" for i in range(1, 5)),
    "rsa_ioc_smoke_20261114_v1",
    "rsa_vt_dry_run_smoke_20261114_v1",
    "rsa_vt_dry_run_full_20261114_v5",
    "rsa_ioc_graph_delta_full_20261114_v3",
}
ARCHIVE = {
    "rsa_ioc_full_20261114_v1",
    "rsa_ioc_full_20261114_v2",
    *(f"rsa_vt_dry_run_full_20261114_v{i}" for i in range(1, 5)),
    "rsa_ioc_graph_delta_full_20261114_v1",
    "rsa_ioc_graph_delta_full_20261114_v2",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def strings(value: Any):
    if isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, str):
        yield value


def first_trace_timestamp(path: Path) -> str | None:
    if not path.is_file():
        return None
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                return json.loads(line).get("timestamp_utc")
    return None


def artifact_type(manifest: dict[str, Any]) -> str:
    schema = manifest.get("schema_version")
    if schema == "ioc_records_v1":
        return "IOC_EXTRACTION"
    if schema == "vt_enrichment_v1":
        return "VT_LIVE" if manifest.get("mode") == "LIVE" else "VT_DRY_RUN"
    if schema == "ioc_graph_delta_v1":
        return "IOC_GRAPH_DELTA"
    return "UNKNOWN"


def dataset_id(name: str, manifest: dict[str, Any]) -> str:
    material = " ".join(strings(manifest)).lower()
    if name.startswith("rsa_") or "rsa_data" in material:
        return "RSA"
    if "skilltrustbench" in material or name.startswith("ioc_"):
        return "SkillTrustBench"
    return "UNKNOWN"


def decision(name: str) -> tuple[str, str, str]:
    if name in ACTIVE:
        return "KEEP_ACTIVE", "Current validated RSA extraction/live-enrichment/live-delta chain.", "active_pipeline"
    if name in RESEARCH:
        if "pilot" in name:
            reason = "Preserves pilot evolution, failure/false-positive evidence, or a docs/research-decision citation."
        elif "smoke" in name:
            reason = "Preserves harmless smoke-test and adapter/VT gate evidence."
        else:
            reason = "Cited pre-live RSA dry-run/graph evidence required for reproducibility."
        return "KEEP_RESEARCH_EVIDENCE", reason, "research_evidence"
    if name in ARCHIVE:
        return (
            "ARCHIVE_CANDIDATE",
            "Superseded validated RSA run; not current, but manifest/trace provenance forbids deletion. Move only as a dependency group after approval.",
            "superseded_reproducible_run",
        )
    return "REVIEW_REQUIRED", "No approved classification rule; preserve in place.", "unclassified"


def iter_reference_files(repo: Path, ioc_root: Path, output: Path):
    roots = [repo / name for name in ("src", "tests", "docs", "experiments", "results", "scripts")]
    roots += [repo / "AGENTS.md", repo / "README.md", repo / "pyproject.toml", repo / "pytest.ini"]
    for root in roots:
        if not root.exists():
            continue
        candidates = [root] if root.is_file() else root.rglob("*")
        for path in candidates:
            if not path.is_file() or path == output:
                continue
            try:
                path.relative_to(ioc_root)
                continue
            except ValueError:
                pass
            if path.suffix.lower() not in TEXT_SUFFIXES or path.stat().st_size > 5 * 1024 * 1024:
                continue
            yield path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--ioc-root", type=Path, default=Path("results/ioc"))
    parser.add_argument("--output", type=Path, default=Path("results/ioc/artifact_inventory.json"))
    args = parser.parse_args()
    repo = args.repo.resolve()
    ioc_root = (repo / args.ioc_root).resolve() if not args.ioc_root.is_absolute() else args.ioc_root.resolve()
    output = (repo / args.output).resolve() if not args.output.is_absolute() else args.output.resolve()
    archive_root = (repo / "results/ioc_archive/rsa_pre_live_20261114").resolve()
    archive_manifest_path = archive_root / "archive_manifest.json"
    archive_manifest = (
        json.loads(archive_manifest_path.read_text(encoding="utf-8-sig"))
        if archive_manifest_path.is_file()
        else None
    )

    directories = [(path, "ACTIVE_ROOT") for path in ioc_root.iterdir() if path.is_dir()]
    if archive_manifest:
        directories.extend((archive_root / item["folder"], "ARCHIVE") for item in archive_manifest["moved_directories"])
    directories.sort(key=lambda item: item[0].name)
    raw: dict[str, dict[str, Any]] = {}
    hash_owners: dict[str, list[str]] = defaultdict(list)
    total_bytes = 0

    for directory, location in directories:
        manifest_path = next((directory / name for name in MANIFEST_NAMES if (directory / name).is_file()), None)
        validation_path = next((directory / name for name in VALIDATION_NAMES if (directory / name).is_file()), None)
        manifest = read_json(manifest_path) if manifest_path else {}
        validation = read_json(validation_path) if validation_path else {}
        files = sorted(path for path in directory.rglob("*") if path.is_file())
        size_bytes = sum(path.stat().st_size for path in files)
        total_bytes += size_bytes
        hashes: dict[str, str] = {}
        for path in files:
            if path.name in PRIMARY_NAMES or path == manifest_path or path == validation_path:
                rel = path.relative_to(directory).as_posix()
                hashes[rel] = sha256(path)
                hash_owners[hashes[rel]].append(f"{directory.name}/{rel}")
        required = {
            "ioc_records_v1": {"manifest.json", "ioc_records.parquet", "extraction_validation.json"},
            "vt_enrichment_v1": {"vt_manifest.json", "vt_enrichment.parquet", "enrichment_validation.json"},
            "ioc_graph_delta_v1": {"graph_delta_manifest.json", "ioc_graph_nodes.parquet", "ioc_graph_edges.parquet", "graph_delta_validation.json"},
        }.get(manifest.get("schema_version"), set())
        missing = sorted(name for name in required if not (directory / name).is_file())
        stale = bool(validation.get("valid") is True and manifest.get("validation_status") != "valid")
        integrity = "INCOMPLETE" if missing else ("COMPLETE_STALE_MANIFEST_VALIDATION" if stale else "COMPLETE")
        created = manifest.get("started_at_utc") or first_trace_timestamp(directory / "pipeline_events.jsonl")
        created_source = "manifest_or_trace"
        if not created and files:
            created = datetime.fromtimestamp(min(path.stat().st_mtime for path in files), timezone.utc).isoformat()
            created_source = "filesystem_mtime_fallback"
        dec, reason, role = decision(directory.name)
        if location == "ARCHIVE":
            dec = "ARCHIVED"
            reason = "Moved intact under the approved Phase B archive; file-level pre/post SHA-256 matched."
            role = "archived_superseded_run"
        raw[directory.name] = {
            "folder": directory.name,
            "location": location,
            "current_path": directory.relative_to(repo).as_posix(),
            "original_path": f"results/ioc/{directory.name}",
            "archive_manifest": archive_manifest_path.relative_to(repo).as_posix() if location == "ARCHIVE" else None,
            "run_id": manifest.get("run_id") or directory.name,
            "artifact_type": artifact_type(manifest),
            "dataset_id": dataset_id(directory.name, manifest),
            "created_at_utc": created,
            "created_timestamp_source": created_source,
            "manifest_path": manifest_path.relative_to(repo).as_posix() if manifest_path else None,
            "manifest_sha256": sha256(manifest_path) if manifest_path else None,
            "validation_path": validation_path.relative_to(repo).as_posix() if validation_path else None,
            "validation_status": "PASS" if validation.get("valid") is True else ("FAIL" if validation else "MISSING"),
            "validation_errors": validation.get("errors"),
            "manifest_validation_status": manifest.get("validation_status"),
            "schema_version": manifest.get("schema_version"),
            "record_count": manifest.get("record_count") or validation.get("record_count") or manifest.get("ioc_count"),
            "case_count": (manifest.get("dataset_scope") or {}).get("case_count"),
            "node_count": manifest.get("node_count"),
            "edge_count": manifest.get("edge_count"),
            "mode": manifest.get("mode"),
            "api_request_count": manifest.get("api_requests", manifest.get("api_request_count")),
            "git_commit": (manifest.get("git") or {}).get("commit") or manifest.get("git_commit"),
            "size_bytes": size_bytes,
            "file_count": len(files),
            "primary_sha256": hashes,
            "declared_inputs": [],
            "dependencies": [],
            "hash_dependency_candidates": {},
            "reverse_dependencies": [],
            "external_references": [],
            "integrity_status": integrity,
            "missing_required_files": missing,
            "role": role,
            "decision": dec,
            "reason": reason,
        }
        for value in strings(manifest):
            normalized = value.replace("\\", "/")
            if normalized.startswith("results/") or normalized.startswith("Project/") or normalized.startswith("D:/"):
                raw[directory.name]["declared_inputs"].append(normalized)

    # Resolve path- and hash-bound dependencies.
    for name, item in raw.items():
        deps: set[str] = set()
        for declared in item["declared_inputs"]:
            for candidate in raw:
                if f"results/ioc/{candidate}" in declared:
                    deps.add(candidate)
        manifest = read_json(repo / item["manifest_path"]) if item["manifest_path"] else {}
        for field in ("input_ioc_sha256", "input_vt_sha256"):
            value = manifest.get(field)
            candidates = sorted({owner.split("/", 1)[0] for owner in hash_owners.get(value, [])})
            if candidates:
                item["hash_dependency_candidates"][field] = candidates
                version = re.search(r"_v([0-9]+)$", name)
                same_version = [candidate for candidate in candidates if version and candidate.endswith(version.group(0))]
                active_candidates = [candidate for candidate in candidates if candidate in ACTIVE]
                preferred = same_version or active_candidates or (candidates if len(candidates) == 1 else [])
                if len(preferred) == 1:
                    deps.add(preferred[0])
        deps.discard(name)
        item["dependencies"] = sorted(deps)
    for name, item in raw.items():
        for dep in item["dependencies"]:
            raw[dep]["reverse_dependencies"].append(name)
    for item in raw.values():
        item["reverse_dependencies"].sort()
        item["declared_inputs"] = sorted(set(item["declared_inputs"]))

    # Exact run-ID references outside results/ioc.
    reference_files = list(iter_reference_files(repo, ioc_root, output))
    for path in reference_files:
        if path in {
            repo / "scripts" / "audit_ioc_artifacts.py",
            repo / "docs" / "ioc_artifact_cleanup_audit.md",
        }:
            continue
        if archive_root in path.parents:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for name, item in raw.items():
            if name in text:
                item["external_references"].append(path.relative_to(repo).as_posix())
    for item in raw.values():
        item["external_references"] = sorted(set(item["external_references"]))

    counts = defaultdict(int)
    bytes_by_decision = defaultdict(int)
    for item in raw.values():
        counts[item["decision"]] += 1
        bytes_by_decision[item["decision"]] += item["size_bytes"]
    git_branch = subprocess.check_output(["git", "branch", "--show-current"], cwd=repo, text=True).strip()
    git_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    inventory = {
        "schema_version": "ioc_artifact_inventory_v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository": str(repo),
        "git_branch": git_branch,
        "git_commit": git_commit,
        "scope": "results/ioc current runs plus approved results/ioc_archive RSA pre-live runs; nested files recursively audited",
        "summary": {
            "directory_count": len(raw),
            "current_directory_count": sum(item["location"] == "ACTIVE_ROOT" for item in raw.values()),
            "archived_directory_count": sum(item["location"] == "ARCHIVE" for item in raw.values()),
            "total_size_bytes": total_bytes,
            "decision_counts": dict(sorted(counts.items())),
            "bytes_by_decision": dict(sorted(bytes_by_decision.items())),
            "archive_relocatable_bytes": bytes_by_decision["ARCHIVE_CANDIDATE"],
            "archived_bytes": bytes_by_decision["ARCHIVED"],
            "deletable_bytes": bytes_by_decision["DELETE_CANDIDATE"],
        },
        "cleanup_actions_performed": [],
        "archive_actions_performed": (
            [
                {
                    "archive_manifest": archive_manifest_path.relative_to(repo).as_posix(),
                    "archive_manifest_sha256": sha256(archive_manifest_path),
                    "directory_count": archive_manifest["directory_count"],
                    "total_size_bytes": archive_manifest["total_size_bytes"],
                    "all_files_match": archive_manifest["all_files_match"],
                }
            ]
            if archive_manifest
            else []
        ),
        "artifacts": [raw[name] for name in sorted(raw)],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(inventory, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(inventory["summary"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
