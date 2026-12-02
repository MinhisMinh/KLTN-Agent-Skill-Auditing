"""Deterministic SEM2 source backfill and manual-review exports."""
from __future__ import annotations

import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any

import pyarrow.parquet as pq

from .loader import rsa_source_provenance


MAPPING_FIELDS = (
    "case_id", "skill_id", "claim_id", "original_folder",
    "original_relative_path", "source_line_start", "source_line_end",
    "mapping_method", "mapping_status", "candidate_count",
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _source_rows(dataset_root: Path) -> list[dict[str, Any]]:
    root = dataset_root.expanduser().resolve()
    provenance = rsa_source_provenance(root)
    if provenance is None:
        raise ValueError("dataset does not have the supported RSA data/skills layout")
    rows: list[dict[str, Any]] = []
    for case_id, item in sorted(provenance.items()):
        path = root.joinpath("data", "skills", item["original_relative_path"])
        if not path.is_file() or path.is_symlink():
            continue
        data = path.read_bytes()
        rows.append({
            "case_id": case_id,
            **item,
            "source_path_base": "data/skills",
            "source_file_sha256": hashlib.sha256(data).hexdigest(),
            "source_size_bytes": len(data),
        })
    return rows


def _decode(data: bytes) -> str | None:
    for encoding in ("utf-8", "cp1252"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            pass
    return None


def _semantic_flags(claim: dict[str, Any], excerpt: str, mapping_status: str) -> list[str]:
    flags: list[str] = []
    stripped = excerpt.strip()
    if mapping_status == "AMBIGUOUS":
        flags.append("AMBIGUOUS_SOURCE_MAPPING")
    if not stripped or all(line.lstrip().startswith(("#", "```")) for line in stripped.splitlines()):
        flags.append("HEADING_OR_CODE_FENCE_ONLY")
    target = str(claim.get("normalized_target") or "").strip().casefold()
    if target and target not in excerpt.casefold():
        flags.append("TARGET_NOT_LITERAL_IN_EVIDENCE")
    action_tokens = [token for token in str(claim.get("normalized_action") or "").casefold().split() if len(token) >= 4]
    if action_tokens and not any(token in excerpt.casefold() for token in action_tokens):
        flags.append("ACTION_NOT_LITERAL_IN_EVIDENCE")
    polarity = claim.get("polarity")
    has_negation = any(token in excerpt.casefold().split() for token in ("not", "never", "without", "không"))
    if polarity == "NEGATED" and not has_negation:
        flags.append("NEGATED_WITHOUT_LITERAL_NEGATION")
    if polarity == "AFFIRMED" and has_negation:
        flags.append("AFFIRMED_WITH_LITERAL_NEGATION")
    return flags


def backfill_sem2_run(*, dataset_root: Path, run_dir: Path, output_dir: Path) -> dict[str, Any]:
    """Create canonical review exports without changing the immutable source run."""
    source_root = dataset_root.expanduser().resolve()
    run_root = run_dir.expanduser().resolve()
    target = output_dir.expanduser().resolve()
    if target.exists():
        raise FileExistsError(f"output directory already exists: {target}")
    manifest = json.loads((run_root / "manifest.json").read_text(encoding="utf-8"))
    validation = json.loads((run_root / "run_validation.json").read_text(encoding="utf-8"))
    if manifest.get("completion_status") != "COMPLETED" or validation.get("status") != "valid":
        raise ValueError("source run is not a verified completed run")
    claims = pq.read_table(run_root / "semantic_claims.parquet").to_pylist()
    documents = {row["case_id"]: row for row in pq.read_table(run_root / "document_inventory.parquet").to_pylist()}
    sources = _source_rows(source_root)
    by_case = {row["case_id"]: row for row in sources}
    by_hash: dict[str, list[dict[str, Any]]] = {}
    for row in sources:
        by_hash.setdefault(row["source_file_sha256"], []).append(row)

    enriched: list[dict[str, Any]] = []
    mappings: list[dict[str, Any]] = []
    for claim in claims:
        document = documents.get(claim["case_id"], {})
        candidates: list[dict[str, Any]] = []
        method = "none"
        direct = by_case.get(claim["case_id"])
        if direct is not None and (not claim.get("skill_id") or claim.get("skill_id") == direct["skill_id"]):
            candidates = [direct]
            method = "known_rsa_identity"
        elif document.get("document_sha256"):
            candidates = by_hash.get(document["document_sha256"], [])
            method = "document_sha256"

        verified: list[tuple[dict[str, Any], str]] = []
        for candidate in candidates:
            if document.get("document_sha256") and candidate["source_file_sha256"] != document["document_sha256"]:
                continue
            path = source_root.joinpath("data", "skills", candidate["original_relative_path"])
            text = _decode(path.read_bytes())
            if text is None:
                continue
            lines = text.splitlines()
            start, end = int(claim["source_line_start"]), int(claim["source_line_end"])
            if start < 1 or end < start or end > len(lines):
                continue
            excerpt = "\n".join(lines[start - 1:end])
            if hashlib.sha256(excerpt.encode("utf-8")).hexdigest() == claim["source_excerpt_sha256"]:
                verified.append((candidate, excerpt))

        if len(verified) == 1:
            status, selected, excerpt = "VERIFIED", verified[0][0], verified[0][1]
        elif len(verified) > 1:
            status, selected, excerpt = "AMBIGUOUS", None, ""
        else:
            status, selected, excerpt = "UNRESOLVED", None, ""
        mapping = {
            "case_id": claim["case_id"], "skill_id": claim.get("skill_id"),
            "claim_id": claim["claim_id"],
            "original_folder": selected["original_folder"] if selected else None,
            "original_relative_path": selected["original_relative_path"] if selected else None,
            "source_line_start": claim["source_line_start"], "source_line_end": claim["source_line_end"],
            "mapping_method": method, "mapping_status": status,
            "candidate_count": len(verified) if verified else len(candidates),
        }
        mappings.append(mapping)
        row = dict(claim)
        row.update({
            "original_dataset": selected["original_dataset"] if selected else None,
            "original_folder": selected["original_folder"] if selected else None,
            "original_relative_path": selected["original_relative_path"] if selected else None,
            "source_file_sha256": selected["source_file_sha256"] if selected else None,
            "source_excerpt": excerpt or None,
            "mapping_method": method, "mapping_status": status,
            "mapping_candidate_count": mapping["candidate_count"],
            "review_status": "pending",
            "semantic_review_status": "pending",
            "semantic_review_flags": _semantic_flags(claim, excerpt, status) if excerpt else ["SOURCE_UNAVAILABLE"],
        })
        enriched.append(row)

    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{target.name}.", dir=target.parent))
    try:
        def jsonl(name: str, rows: list[dict[str, Any]]) -> None:
            with (staging / name).open("w", encoding="utf-8", newline="\n") as handle:
                for row in rows:
                    handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
        def csv_file(name: str, rows: list[dict[str, Any]]) -> None:
            with (staging / name).open("w", encoding="utf-8-sig", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=MAPPING_FIELDS, extrasaction="ignore")
                writer.writeheader(); writer.writerows(rows)
        jsonl("claims.jsonl", enriched)
        jsonl("source_manifest.jsonl", sources)
        csv_file("claim_source_mapping.csv", mappings)
        csv_file("unresolved_mappings.csv", [row for row in mappings if row["mapping_status"] != "VERIFIED"])
        reports = staging / "reports"; reports.mkdir()
        review_fields = list(MAPPING_FIELDS) + [
            "claim_text", "source_excerpt", "normalized_action", "normalized_target",
            "claim_category", "polarity", "modality", "extraction_status", "review_status",
            "semantic_review_status", "semantic_review_flags",
        ]
        with (reports / "manual_review.csv").open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=review_fields, extrasaction="ignore")
            writer.writeheader()
            for claim, mapping in zip(enriched, mappings):
                writer.writerow({**claim, **mapping, "semantic_review_flags": "|".join(claim["semantic_review_flags"])})
        counts = {status: sum(row["mapping_status"] == status for row in mappings) for status in ("VERIFIED", "AMBIGUOUS", "UNRESOLVED")}
        try:
            canonical_path = target.relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
            canonical_path = str(target)
        contract = {
            "schema_version": "semantic_current_graph_input_v1",
            "status": "READY" if not counts["AMBIGUOUS"] and not counts["UNRESOLVED"] else "REVIEW_REQUIRED",
            "claims_path": f"{canonical_path}/claims.jsonl",
            "source_manifest_path": f"{canonical_path}/source_manifest.jsonl",
            "join_key": "case_id",
            "claim_count": len(enriched),
            "mapping_counts": counts,
            "semantic_boundary": "source mapping is verified independently from semantic correctness",
        }
        (reports / "semantic_graph_input_contract.json").write_text(
            json.dumps(contract, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        artifact_names = (
            "claims.jsonl", "source_manifest.jsonl", "claim_source_mapping.csv",
            "unresolved_mappings.csv", "reports/manual_review.csv",
            "reports/semantic_graph_input_contract.json",
        )
        metadata = {
            "schema_version": "semantic_current_v1",
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_run": str(run_root), "source_run_id": manifest.get("run_id"),
            "source_run_manifest_sha256": _sha256(run_root / "manifest.json"),
            "source_dataset_root": str(source_root),
            "claim_count": len(enriched), "mapping_counts": counts,
            "mapping_semantics": "source verification is independent of semantic correctness",
            "artifacts": {
                name: {"sha256": _sha256(staging / name), "size_bytes": (staging / name).stat().st_size}
                for name in artifact_names
            },
        }
        (staging / "run_metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (staging / "README.md").write_text(
            "# Current semantic output\n\nGenerated from a verified completed SEM2 run. "
            "`mapping_status` verifies source identity and evidence bytes only; it does not validate semantic correctness.\n",
            encoding="utf-8",
        )
        os.replace(staging, target)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return {"claim_count": len(enriched), "mapping_counts": counts, "output_dir": str(target)}
