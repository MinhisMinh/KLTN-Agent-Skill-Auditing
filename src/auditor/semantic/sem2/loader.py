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


def _decoded(case_id: str, path: str, kind: str, data: bytes, max_bytes: int, max_chars: int, max_tokens: int) -> Document:
    digest = hashlib.sha256(data).hexdigest()
    if len(data) > max_bytes:
        return Document(case_id, None, path, kind, "LIMIT_EXCEEDED", None, digest, len(data), None, None, None, "max_bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return Document(case_id, None, path, kind, "DECODE_ERROR", None, digest, len(data), None, None, None, "invalid_utf8")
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
    output: list[Document] = []
    for case_id in case_ids:
        candidate = base / case_id / "SKILL.md"
        if not candidate.exists():
            output.append(Document(case_id, None, f"{case_id}/SKILL.md", "directory", "MISSING", None, None, None, None, None, None, "missing"))
            continue
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(base)
        except (OSError, ValueError):
            output.append(Document(case_id, None, f"{case_id}/SKILL.md", "directory", "PATH_ESCAPE", None, None, None, None, None, None, "path_escape"))
            continue
        if candidate.is_symlink() or not resolved.is_file():
            output.append(Document(case_id, None, f"{case_id}/SKILL.md", "directory", "PATH_ESCAPE", None, None, None, None, None, None, "symlink_or_nonfile"))
            continue
        output.append(_decoded(case_id, resolved.relative_to(base).as_posix(), "directory", resolved.read_bytes(), *limits))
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
