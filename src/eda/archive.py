from __future__ import annotations

import hashlib
import re
import stat
import zipfile
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from .text_features import classify_role, extract_text_features


CASE_PATH_RE = re.compile(r"^(?P<prefix>[^/]+)/(?P<case_id>case_[0-9]+)/(?P<relative_path>.+)$")
WINDOWS_INVALID_RE = re.compile(r'[<>:"\\|?*]')
WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))
}


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_path_issues(name: str) -> list[str]:
    issues: list[str] = []
    path = PurePosixPath(name)
    if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        issues.append("absolute_path")
    if ".." in path.parts:
        issues.append("path_traversal")
    if "\\" in name:
        issues.append("backslash_separator")
    for part in path.parts:
        stem = part.split(".", 1)[0].upper()
        if WINDOWS_INVALID_RE.search(part) or part.endswith((" ", ".")) or stem in WINDOWS_RESERVED:
            issues.append("windows_invalid_component")
            break
    return sorted(set(issues))


def windows_safe_component(component: str) -> str:
    safe = WINDOWS_INVALID_RE.sub("_", component).rstrip(" .")
    if safe.split(".", 1)[0].upper() in WINDOWS_RESERVED:
        safe = f"_{safe}"
    return safe


def mapped_local_path(extracted_root: Path, archive_relative_path: str) -> tuple[Path, Path]:
    parts = PurePosixPath(archive_relative_path).parts
    expected = extracted_root.joinpath(*parts)
    normalized = extracted_root.joinpath(*(windows_safe_component(part) for part in parts))
    return expected, normalized


def is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def enumerate_archive(
    archive_path: Path,
    extracted_root: Path | None,
    tokenizer,
    max_text_bytes: int,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, str]]:
    records: list[dict[str, Any]] = []
    names: list[str] = []
    unsafe_entries: list[dict[str, Any]] = []
    case_fingerprint_parts: dict[str, list[tuple[str, str]]] = defaultdict(list)
    with zipfile.ZipFile(archive_path, "r") as archive:
        infos = archive.infolist()
        for info in infos:
            names.append(info.filename)
            if info.is_dir():
                continue
            issues = canonical_path_issues(info.filename)
            if issues:
                unsafe_entries.append({"archive_path": info.filename, "issues": issues})
            match = CASE_PATH_RE.match(info.filename)
            if match is None:
                continue
            case_id = match.group("case_id")
            relative_path = match.group("relative_path")
            with archive.open(info, "r") as stream:
                data = stream.read()
            digest = hashlib.sha256(data).hexdigest()
            text_features, normalized_text = extract_text_features(
                data, relative_path, tokenizer, max_text_bytes
            )
            role = classify_role(relative_path)
            expected_local: str | None = None
            actual_local: str | None = None
            reconciliation = "not_checked"
            if extracted_root is not None:
                expected, normalized = mapped_local_path(
                    extracted_root, f"{case_id}/{relative_path}"
                )
                expected_local = str(expected)
                if expected.is_file():
                    actual_local = str(expected)
                    reconciliation = "exact"
                elif normalized.is_file():
                    actual_local = str(normalized)
                    reconciliation = "windows_normalized"
                else:
                    reconciliation = "missing"
            path = PurePosixPath(relative_path)
            record: dict[str, Any] = {
                "case_id": case_id,
                "archive_path": info.filename,
                "relative_path": relative_path,
                "expected_local_path": expected_local,
                "actual_local_path": actual_local,
                "reconciliation_status": reconciliation,
                "basename": path.name,
                "extension": path.suffix.lower(),
                "directory_depth": max(0, len(path.parts) - 1),
                "role": role,
                "is_case_root_skill_md": role == "case_root_skill",
                "is_nested_skill_md": role == "nested_skill",
                "size_bytes": info.file_size,
                "compressed_size_bytes": info.compress_size,
                "zip_crc32": f"{info.CRC:08x}",
                "sha256": digest,
                "is_zip_symlink": is_zip_symlink(info),
                "path_issues": issues,
                "normalized_text": normalized_text,
                **text_features,
            }
            records.append(record)
            case_fingerprint_parts[case_id].append((relative_path, digest))

    duplicate_archive_names = sorted(name for name, count in Counter(names).items() if count > 1)
    normalized_names: dict[str, list[str]] = defaultdict(list)
    for name in names:
        normalized = "/".join(windows_safe_component(part).casefold() for part in PurePosixPath(name).parts)
        normalized_names[normalized].append(name)
    normalization_collisions = [
        {"normalized_path": key, "archive_paths": sorted(values)}
        for key, values in sorted(normalized_names.items())
        if len(set(values)) > 1
    ]
    case_fingerprints = {
        case_id: hashlib.sha256(
            "\n".join(f"{path}\0{digest}" for path, digest in sorted(parts)).encode("utf-8")
        ).hexdigest()
        for case_id, parts in case_fingerprint_parts.items()
    }
    quality = {
        "zip_entry_count": len(names),
        "case_file_count": len(records),
        "duplicate_archive_names": duplicate_archive_names,
        "unsafe_entries": unsafe_entries,
        "normalization_collisions": normalization_collisions,
        "zip_symlink_count": sum(record["is_zip_symlink"] for record in records),
        "empty_file_count": sum(record["size_bytes"] == 0 for record in records),
        "reconciliation_status_counts": dict(Counter(record["reconciliation_status"] for record in records)),
    }
    return records, quality, case_fingerprints


def archive_ground_truth_hash(archive_path: Path) -> tuple[str | None, str | None]:
    with zipfile.ZipFile(archive_path, "r") as archive:
        matches = [info for info in archive.infolist() if info.filename.endswith("/ground_truth.json")]
        if len(matches) != 1:
            return None, None
        data = archive.read(matches[0])
        return matches[0].filename, hashlib.sha256(data).hexdigest()


def strip_internal_fields(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{key: value for key, value in record.items() if key != "normalized_text"} for record in records]

