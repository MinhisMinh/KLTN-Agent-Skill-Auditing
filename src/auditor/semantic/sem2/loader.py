"""Safe bounded loading of selected root SKILL.md documents."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Iterable
import zipfile

CASE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
RSA_LAYOUT = ("data", "skills")
SOURCE_DECODING_VERSION = "sem2_source_decode_utf8_cp1252_v2"


@dataclass(frozen=True)
class Document:
    case_id: str
    skill_id: str | None
    document_path: str
    source_kind: str
    load_status: str
    content: str | None
    document_sha256: str | None
    size_bytes: int | None
    character_count: int | None
    line_count: int | None
    estimated_tokens: int | None
    failure_reason: str | None
    original_dataset: str | None = None
    original_folder: str | None = None
    original_relative_path: str | None = None


@dataclass(frozen=True)
class Segment:
    case_id: str
    document_path: str
    start_line: int
    end_line: int
    text: str
    numbered_text: str


def estimate_tokens(text: str) -> int:
    return math.ceil(len(text) / 4)


def load_case_ids(path: Path) -> tuple[str, ...]:
    text = path.read_text(encoding="utf-8-sig")
    values = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not values:
        raise ValueError("case IDs file is empty")
    invalid = [value for value in values if not CASE_ID_RE.fullmatch(value)]
    if invalid:
        raise ValueError("invalid case ID syntax")
    if len(values) != len(set(values)):
        raise ValueError("case IDs file contains duplicates")
    return tuple(sorted(values))


def _rsa_stable_skill_id(dataset_relative_skill_path: str) -> str:
    payload = "rsa_mg1_v1\0skill\0" + dataset_relative_skill_path
    return hashlib.sha256(payload.encode()).hexdigest()


def rsa_skill_sources(root: Path) -> dict[str, tuple[str, Path]] | None:
    """Return label-free case mappings for an RSA data/skills directory layout."""
    skills_root = root.joinpath(*RSA_LAYOUT)
    class_dirs = tuple(skills_root / name for name in ("benign", "malicious"))
    if not all(path.is_dir() for path in class_dirs):
        return None
    sources: dict[str, tuple[str, Path]] = {}
    for class_dir in class_dirs:
        for skill_dir in sorted(class_dir.iterdir(), key=lambda path: path.name):
            if skill_dir.is_symlink() or not skill_dir.is_dir():
                continue
            relative_skill = skill_dir.relative_to(root).as_posix()
            skill_id = _rsa_stable_skill_id(relative_skill)
            case_id = f"rsa_{skill_id[:24]}"
            if case_id in sources:
                raise ValueError(f"duplicate RSA case identity: {case_id}")
            sources[case_id] = (skill_id, skill_dir / "SKILL.md")
    return sources


def rsa_source_provenance(root: Path) -> dict[str, dict[str, str]] | None:
    """Return deterministic RSA provenance without deriving names from hashes."""
    sources = rsa_skill_sources(root)
    if sources is None:
        return None
    output: dict[str, dict[str, str]] = {}
    for case_id, (skill_id, source_path) in sources.items():
        relative = source_path.relative_to(root.joinpath(*RSA_LAYOUT)).as_posix()
        parts = PurePosixPath(relative).parts
        output[case_id] = {
            "skill_id": skill_id,
            "original_dataset": parts[0],
            "original_folder": parts[-2],
            "original_relative_path": relative,
        }
    return output


def rsa_dataset_tree_sha256(root: Path) -> str | None:
    """Reproduce rsa_inventory_v1 identity without reading labels into features."""
    sources = rsa_skill_sources(root)
    if sources is None:
        return None
    rows: list[tuple[str, str, str]] = []
    for case_id, (_, skill_md) in sources.items():
        skill_dir = skill_md.parent
        stack = [skill_dir]
        files: list[Path] = []
        while stack:
            current = stack.pop()
            entries = sorted(current.iterdir(), key=lambda path: path.name, reverse=True)
            for entry in entries:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    stack.append(entry)
                elif entry.is_file():
                    files.append(entry)
        for path in sorted(files, key=lambda item: item.relative_to(skill_dir).as_posix()):
            relative = path.relative_to(skill_dir).as_posix()
            rows.append((case_id, relative, hashlib.sha256(path.read_bytes()).hexdigest()))
    rows.sort()
    material = "".join(f"{case_id}\0{relative}\0{digest}\n" for case_id, relative, digest in rows)
    return hashlib.sha256(material.encode()).hexdigest()


def _decoded(case_id: str, path: str, kind: str, data: bytes, max_bytes: int, max_chars: int, max_tokens: int) -> Document:
    digest = hashlib.sha256(data).hexdigest()
    if len(data) > max_bytes:
        return Document(case_id, None, path, kind, "LIMIT_EXCEEDED", None, digest, len(data), None, None, None, "max_bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = data.decode("cp1252")
            kind = f"{kind}_cp1252"
        except UnicodeDecodeError:
            return Document(case_id, None, path, kind, "DECODE_ERROR", None, digest, len(data), None, None, None, "invalid_utf8_and_cp1252")
    tokens = estimate_tokens(text)
    if len(text) > max_chars or tokens > max_tokens:
        reason = "max_characters" if len(text) > max_chars else "max_tokens"
        return Document(case_id, None, path, kind, "LIMIT_EXCEEDED", None, digest, len(data), len(text), len(text.splitlines()), tokens, reason)
    return Document(case_id, None, path, kind, "LOADED", text, digest, len(data), len(text), len(text.splitlines()), tokens, None)


def _zip_documents(root: Path, case_ids: Iterable[str], limits: tuple[int, int, int]) -> list[Document]:
    output: list[Document] = []
    with zipfile.ZipFile(root) as archive:
        infos = archive.infolist()
        safe: list[zipfile.ZipInfo] = []
        for info in infos:
            path = PurePosixPath(info.filename.replace("\\", "/"))
            mode = info.external_attr >> 16
            if path.is_absolute() or ".." in path.parts or stat.S_ISLNK(mode):
                continue
            safe.append(info)
        for case_id in case_ids:
            matches = [i for i in safe if PurePosixPath(i.filename).name == "SKILL.md" and len(PurePosixPath(i.filename).parts) >= 2 and PurePosixPath(i.filename).parts[-2] == case_id]
            if len(matches) != 1:
                status = "MISSING" if not matches else "DUPLICATE"
                output.append(Document(case_id, None, f"{case_id}/SKILL.md", "zip", status, None, None, None, None, None, None, status.lower()))
                continue
            info = matches[0]
            output.append(_decoded(case_id, PurePosixPath(info.filename).as_posix(), "zip", archive.read(info), *limits))
    return output


def _directory_documents(root: Path, case_ids: Iterable[str], limits: tuple[int, int, int]) -> list[Document]:
    base = root.resolve()
    rsa_sources = rsa_skill_sources(base)
    rsa_provenance = rsa_source_provenance(base)
    output: list[Document] = []
    for case_id in case_ids:
        skill_id: str | None = None
        if rsa_sources is not None and case_id in rsa_sources:
            skill_id, candidate = rsa_sources[case_id]
            provenance = rsa_provenance[case_id] if rsa_provenance is not None else {}
            public_path = f"{case_id}/SKILL.md"
            source_kind = "rsa_directory"
        else:
            candidate = base / case_id / "SKILL.md"
            provenance = {
                "original_dataset": None,
                "original_folder": case_id,
                "original_relative_path": f"{case_id}/SKILL.md",
            }
            public_path = f"{case_id}/SKILL.md"
            source_kind = "directory"
        if not candidate.exists():
            output.append(Document(case_id, skill_id, public_path, source_kind, "MISSING", None, None, None, None, None, None, "missing"))
            continue
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(base)
        except (OSError, ValueError):
            output.append(Document(case_id, skill_id, public_path, source_kind, "PATH_ESCAPE", None, None, None, None, None, None, "path_escape"))
            continue
        if candidate.is_symlink() or not resolved.is_file():
            output.append(Document(case_id, skill_id, public_path, source_kind, "PATH_ESCAPE", None, None, None, None, None, None, "symlink_or_nonfile"))
            continue
        decoded = _decoded(case_id, public_path, source_kind, resolved.read_bytes(), *limits)
        output.append(Document(decoded.case_id, skill_id, decoded.document_path, decoded.source_kind,
                               decoded.load_status, decoded.content, decoded.document_sha256,
                               decoded.size_bytes, decoded.character_count, decoded.line_count,
                               decoded.estimated_tokens, decoded.failure_reason,
                               provenance.get("original_dataset"), provenance.get("original_folder"),
                               provenance.get("original_relative_path")))
    return output


def load_documents(benchmark_root: Path, case_ids: Iterable[str], *, max_bytes: int = 131072, max_characters: int = 100000, max_tokens: int = 24000) -> list[Document]:
    root = benchmark_root.expanduser().resolve()
    ids = tuple(sorted(case_ids))
    if not ids or any(not CASE_ID_RE.fullmatch(item) for item in ids):
        raise ValueError("selected case IDs must be non-empty and path-safe")
    if root.is_file() and zipfile.is_zipfile(root):
        return _zip_documents(root, ids, (max_bytes, max_characters, max_tokens))
    if root.is_dir():
        return _directory_documents(root, ids, (max_bytes, max_characters, max_tokens))
    raise FileNotFoundError(f"benchmark root is not a directory or ZIP: {root}")


def segment_document(document: Document, *, max_segment_tokens: int = 5000) -> list[Segment]:
    if document.load_status != "LOADED" or document.content is None:
        return []
    lines = document.content.splitlines()
    segments: list[Segment] = []
    start = 0
    current: list[str] = []
    for index, line in enumerate(lines):
        proposed = current + [line]
        if current and estimate_tokens("\n".join(proposed)) > max_segment_tokens:
            numbered = "\n".join(f"L{i + 1:06d}: {lines[i]}" for i in range(start, index))
            segments.append(Segment(document.case_id, document.document_path, start + 1, index, "\n".join(current), numbered))
            start = index
            current = [line]
        else:
            current = proposed
    if current or not lines:
        end = len(lines) if lines else 1
        numbered = "\n".join(f"L{i + 1:06d}: {lines[i]}" for i in range(start, len(lines)))
        segments.append(Segment(document.case_id, document.document_path, start + 1, end, "\n".join(current), numbered))
    return segments
