"""Read-only input adapters for archive and directory-backed Skill datasets."""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from .util import sha256_file

TEXT_EXTENSIONS = {".md", ".txt", ".rst", ".html", ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".sh", ".bash", ".zsh", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf"}
DOC_NAMES = {"skill.md", "readme.md", "readme", "license", "changelog.md"}


@dataclass(frozen=True)
class DirectoryFile:
    case_id: str
    relative_path: str
    dataset_relative_path: str
    path: Path
    size_bytes: int
    sha256: str
    extraction_eligible: bool


@dataclass(frozen=True)
class DirectorySnapshot:
    root: Path
    layout: str
    case_ids: tuple[str, ...]
    files: tuple[DirectoryFile, ...]
    skipped: tuple[dict[str, str], ...]
    dataset_tree_sha256: str
    dataset_case_count: int
    dataset_file_count: int


def _rsa_stable(kind: str, *parts: str) -> str:
    return hashlib.sha256(("rsa_mg1_v1\0" + kind + "\0" + "\0".join(parts)).encode()).hexdigest()


def _case_id(prefix: str, dataset_relative_skill: str) -> str:
    if prefix == "rsa":
        return "rsa_" + _rsa_stable("skill", dataset_relative_skill)[:24]
    return "dir_" + hashlib.sha256(("ioc_directory_v1\0" + dataset_relative_skill).encode()).hexdigest()[:24]


def _safe_files(root: Path, skill_root: Path) -> tuple[list[Path], list[dict[str, str]]]:
    files: list[Path] = []
    skipped: list[dict[str, str]] = []
    stack = [skill_root]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as exc:
            skipped.append({"relative_path": current.relative_to(root).as_posix(), "reason": f"DIRECTORY_READ_ERROR:{type(exc).__name__}"})
            continue
        for entry in sorted(entries, key=lambda item: item.name, reverse=True):
            candidate = Path(entry.path)
            relative = candidate.relative_to(root).as_posix()
            try:
                if entry.is_symlink():
                    skipped.append({"relative_path": relative, "reason": "SYMLINK_NOT_FOLLOWED"})
                elif entry.is_dir(follow_symlinks=False):
                    stack.append(candidate)
                elif entry.is_file(follow_symlinks=False):
                    resolved = candidate.resolve(strict=True)
                    if root != resolved and root not in resolved.parents:
                        skipped.append({"relative_path": relative, "reason": "PATH_ESCAPE_REJECTED"})
                    else:
                        files.append(candidate)
                else:
                    skipped.append({"relative_path": relative, "reason": "UNSUPPORTED_FILESYSTEM_ENTRY"})
            except OSError as exc:
                skipped.append({"relative_path": relative, "reason": f"FILESYSTEM_ERROR:{type(exc).__name__}"})
    return sorted(files, key=lambda path: path.relative_to(skill_root).as_posix()), skipped


def _discover_skill_roots(root: Path) -> tuple[str, list[tuple[str, Path]]]:
    skills_root = root / "data" / "skills"
    rsa_classes = [(name, skills_root / name) for name in ("benign", "malicious")]
    if all(path.is_dir() and not path.is_symlink() for _, path in rsa_classes):
        result: list[tuple[str, Path]] = []
        for _class_name, class_root in rsa_classes:
            for entry in sorted(class_root.iterdir(), key=lambda path: path.name):
                if entry.is_dir() and not entry.is_symlink():
                    result.append((entry.relative_to(root).as_posix(), entry))
        return "rsa_data_skills_v1", result
    if (root / "SKILL.md").is_file() and not (root / "SKILL.md").is_symlink():
        return "single_skill_directory_v1", [(".", root)]
    result = []
    for entry in sorted(root.iterdir(), key=lambda path: path.name):
        if entry.is_dir() and not entry.is_symlink() and (entry / "SKILL.md").is_file() and not (entry / "SKILL.md").is_symlink():
            result.append((entry.relative_to(root).as_posix(), entry))
    if not result:
        raise ValueError("Unsupported directory layout: expected RSA data/skills/{benign,malicious} or Skill directories containing SKILL.md")
    return "flat_skill_directories_v1", result


def snapshot_directory(root: Path, requested_case_ids: set[str] | None = None,
                       limit_cases: int | None = None) -> DirectorySnapshot:
    supplied_root = root.expanduser()
    if supplied_root.is_symlink():
        raise ValueError("Benchmark directory root must not be a symlink")
    root = supplied_root.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(root)
    if limit_cases is not None and limit_cases <= 0:
        raise ValueError("--limit-cases must be positive")
    layout, skills = _discover_skill_roots(root)
    prefix = "rsa" if layout == "rsa_data_skills_v1" else "dir"
    identities = [(_case_id(prefix, relative), relative, path) for relative, path in skills]
    available = {case_id for case_id, _, _ in identities}
    missing = sorted((requested_case_ids or set()) - available)
    if missing:
        raise ValueError("Requested case IDs not found in directory input: " + ", ".join(missing))
    selected = [item for item in identities if not requested_case_ids or item[0] in requested_case_ids]
    selected.sort(key=lambda item: item[0])
    if limit_cases is not None:
        selected = selected[:limit_cases]
    if not selected:
        raise ValueError("No matching directory-backed Skill cases were found")
    all_files: list[DirectoryFile] = []
    skipped: list[dict[str, str]] = []
    for case_id, _dataset_relative_skill, skill_root in identities:
        skill_files, local_skips = _safe_files(root, skill_root)
        skipped.extend(local_skips)
        for path in skill_files:
            relative = path.relative_to(skill_root).as_posix()
            dataset_relative = path.relative_to(root).as_posix()
            suffix = path.suffix.casefold()
            eligible = suffix in TEXT_EXTENSIONS or path.name.casefold() in DOC_NAMES
            try:
                digest = sha256_file(path)
                size = path.stat().st_size
            except OSError as exc:
                skipped.append({"relative_path": dataset_relative, "reason": f"FILE_READ_ERROR:{type(exc).__name__}"})
                continue
            all_files.append(DirectoryFile(case_id, relative, dataset_relative, path, size, digest, eligible))
    all_files.sort(key=lambda row: (row.case_id, row.relative_path))
    tree_hash = hashlib.sha256("".join(f"{row.case_id}\0{row.relative_path}\0{row.sha256}\n" for row in all_files).encode()).hexdigest()
    selected_ids = {item[0] for item in selected}
    files = tuple(row for row in all_files if row.case_id in selected_ids)
    return DirectorySnapshot(root, layout, tuple(item[0] for item in selected), files,
                             tuple(sorted(skipped, key=lambda row: (row["relative_path"], row["reason"]))),
                             tree_hash, len(identities), len(all_files))
