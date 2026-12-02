"""Verified selection and recoverable cleanup for semantic result directories."""
from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import shutil
from typing import Any


def _json(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else None
    except (OSError, ValueError):
        return None


def _production_candidate(directory: Path) -> dict[str, Any] | None:
    final = directory / "final"
    manifest = _json(final / "manifest.json")
    validation = _json(final / "run_validation.json")
    if not manifest or not validation:
        return None
    merge = manifest.get("merge", {})
    if (
        manifest.get("completion_status") != "COMPLETED"
        or validation.get("status") != "valid"
        or not merge.get("plan_id")
        or merge.get("expected_case_count") != merge.get("merged_case_count")
    ):
        return None
    try:
        created = datetime.fromisoformat(str(manifest["created_at_utc"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        return None
    return {
        "directory": directory.name,
        "run_dir": str(final.resolve()),
        "run_id": manifest.get("run_id"),
        "plan_id": merge.get("plan_id"),
        "created_at_utc": manifest["created_at_utc"],
        "created_timestamp": created.timestamp(),
        "extraction_fingerprint": manifest.get("extraction_fingerprint"),
        "model_id": manifest.get("model", {}).get("model_id"),
        "case_count": merge.get("merged_case_count"),
    }


def cleanup_inventory(semantic_root: Path) -> dict[str, Any]:
    root = semantic_root.expanduser().resolve()
    candidates: list[dict[str, Any]] = []
    directories = [path for path in root.iterdir() if path.is_dir() and path.name != "current"]
    checkpoint_files = sorted(root.glob("*.checkpoint.sqlite"), key=lambda path: path.name)
    file_entries = [{
        "directory": path.name, "entry_kind": "file", "action": "ARCHIVE_CHECKPOINT",
        "reason": "root-level historical recovery checkpoint",
    } for path in checkpoint_files]
    for directory in directories:
        candidate = _production_candidate(directory)
        if candidate is not None:
            candidates.append(candidate)
    if not candidates:
        current = _json(root / "current" / "run_metadata.json")
        if current and current.get("source_run_id") and current.get("mapping_counts") is not None:
            return {
                "schema_version": "semantic_cleanup_inventory_v1",
                "semantic_root": str(root),
                "selected_production": {
                    "directory": "current", "run_id": current["source_run_id"],
                    "run_dir": current.get("source_run"), "case_count": None,
                    "created_at_utc": current.get("created_at_utc"),
                },
                "entries": file_entries,
            }
        raise ValueError("no verified completed SEM2 production run found")
    candidates.sort(key=lambda row: (row["created_timestamp"], row["run_id"] or ""), reverse=True)
    latest_timestamp = candidates[0]["created_timestamp"]
    tied = [row for row in candidates if row["created_timestamp"] == latest_timestamp]
    if len(tied) != 1:
        raise ValueError("latest verified production run is ambiguous")
    selected = candidates[0]
    entries: list[dict[str, Any]] = []
    for directory in sorted(directories, key=lambda path: path.name):
        candidate = next((row for row in candidates if row["directory"] == directory.name), None)
        if directory.name == selected["directory"]:
            action, reason = "ARCHIVE_PRODUCTION_SOURCE", "canonical current is derived from this verified run"
        elif candidate is not None:
            action, reason = "ARCHIVE_SUPERSEDED_PRODUCTION", "older verified completed production run"
        else:
            action, reason = "ARCHIVE_EXPERIMENT_OR_INCOMPLETE", "not selected as completed production"
        entries.append({"directory": directory.name, "entry_kind": "directory", "action": action, "reason": reason})
    return {
        "schema_version": "semantic_cleanup_inventory_v1",
        "semantic_root": str(root),
        "selected_production": {key: value for key, value in selected.items() if key != "created_timestamp"},
        "entries": entries + file_entries,
    }


def archive_semantic_results(*, semantic_root: Path, archive_root: Path, dry_run: bool = True) -> dict[str, Any]:
    inventory = cleanup_inventory(semantic_root)
    if dry_run:
        return {**inventory, "mode": "dry_run", "modified": False}
    root = Path(inventory["semantic_root"])
    archive = archive_root.expanduser().resolve()
    if archive == root or root in archive.parents:
        raise ValueError("archive root must be outside the active semantic directory")
    archive.mkdir(parents=True, exist_ok=True)
    for entry in inventory["entries"]:
        source = (root / entry["directory"]).resolve()
        source.relative_to(root)
        destination = (archive / "_root_checkpoints" / entry["directory"]
                       if entry.get("entry_kind") == "file" else archive / entry["directory"])
        if destination.exists():
            raise FileExistsError(f"archive destination exists: {destination}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(source), str(destination))
        entry["archived_to"] = str(destination)
    selected_run_dir = inventory["selected_production"].get("run_dir")
    selected_source = Path(selected_run_dir).parent.name if selected_run_dir else None
    recorded = {entry["directory"] for entry in inventory["entries"]}
    for directory in sorted((path for path in archive.iterdir() if path.is_dir() and path.name != "_root_checkpoints"), key=lambda path: path.name):
        if directory.name in recorded:
            continue
        candidate = _production_candidate(directory)
        if directory.name == selected_source:
            action, reason = "ARCHIVE_PRODUCTION_SOURCE", "canonical current is derived from this verified run"
        elif candidate is not None:
            action, reason = "ARCHIVE_SUPERSEDED_PRODUCTION", "older verified completed production run"
        else:
            action, reason = "ARCHIVE_EXPERIMENT_OR_INCOMPLETE", "not selected as completed production"
        inventory["entries"].append({
            "directory": directory.name, "entry_kind": "directory", "action": action,
            "reason": reason, "archived_to": str(directory),
        })
    checkpoint_archive = archive / "_root_checkpoints"
    if checkpoint_archive.is_dir():
        for path in sorted(checkpoint_archive.iterdir(), key=lambda item: item.name):
            if path.name not in recorded:
                inventory["entries"].append({
                    "directory": path.name, "entry_kind": "file", "action": "ARCHIVE_CHECKPOINT",
                    "reason": "root-level historical recovery checkpoint", "archived_to": str(path),
                })
    inventory["entries"].sort(key=lambda entry: (entry.get("entry_kind", ""), entry["directory"]))
    metadata_path = root / "current" / "run_metadata.json"
    metadata = _json(metadata_path)
    if metadata is not None and inventory["selected_production"].get("directory") != "current":
        selected = inventory["selected_production"]
        metadata["source_run"] = str((archive / selected["directory"] / "final").resolve())
        metadata["source_run_location"] = "archived_recoverable"
        metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (root / "cleanup_inventory.json").write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (root / "README.md").write_text(
        "# Semantic results\n\n`current/` is the canonical review export. Historical, experimental, and recovery artifacts are stored in the adjacent semantic archive.\n",
        encoding="utf-8",
    )
    return {**inventory, "mode": "archive_old", "modified": True}
