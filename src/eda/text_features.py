from __future__ import annotations

import hashlib
import io
import re
import tokenize
from pathlib import PurePosixPath
from typing import Any, Callable


TOKENIZER_VERSION = "unicode_wordpunct_v1"
TOKEN_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)
DOCUMENT_EXTENSIONS = {".md", ".txt", ".rst", ".adoc"}
CONFIG_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".xml"}
CODE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".sh", ".rb",
    ".rs", ".go", ".java", ".c", ".h", ".cpp", ".cs", ".swift", ".sql",
    ".css", ".html",
}


def build_tokenizer(name: str) -> tuple[Callable[[str], int], str]:
    if name == TOKENIZER_VERSION:
        return lambda text: len(TOKEN_RE.findall(text)), TOKENIZER_VERSION
    if name.startswith("tiktoken:"):
        encoding_name = name.split(":", 1)[1]
        try:
            import tiktoken  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "The requested tokenizer requires the optional 'tiktoken' package"
            ) from exc
        encoding = tiktoken.get_encoding(encoding_name)
        version = getattr(tiktoken, "__version__", "unknown")
        return lambda text: len(encoding.encode(text, disallowed_special=())), f"tiktoken:{encoding_name}@{version}"
    raise ValueError(f"Unsupported tokenizer: {name}")


def classify_role(relative_path: str) -> str:
    path = PurePosixPath(relative_path)
    lower_parts = [part.lower() for part in path.parts]
    if len(path.parts) == 1 and path.name == "SKILL.md":
        return "case_root_skill"
    if path.name == "SKILL.md":
        return "nested_skill"
    if lower_parts and lower_parts[0] in {"scripts", "script", "hooks"}:
        return "script"
    if lower_parts and lower_parts[0] in {"references", "reference", "docs", "doc"}:
        return "reference"
    if lower_parts and lower_parts[0] in {"assets", "asset", "images", "image"}:
        return "asset"
    suffix = path.suffix.lower()
    if suffix in CODE_EXTENSIONS:
        return "code"
    if suffix in DOCUMENT_EXTENSIONS:
        return "document"
    if suffix in CONFIG_EXTENSIONS:
        return "config"
    return "other"


def decode_text(data: bytes, max_text_bytes: int) -> tuple[str | None, str, str | None]:
    if len(data) > max_text_bytes:
        return None, "too_large", None
    if b"\x00" in data[:8192]:
        return None, "binary_nul", None
    try:
        return data.decode("utf-8"), "decoded", "utf-8"
    except UnicodeDecodeError:
        return None, "invalid_utf8", None


def physical_lines(text: str) -> list[str]:
    return text.splitlines()


def python_loc(text: str) -> tuple[int | None, int | None, str]:
    lines = physical_lines(text)
    comment_lines: set[int] = set()
    token_lines: set[int] = set()
    ignored = {
        tokenize.ENCODING,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENDMARKER,
        tokenize.COMMENT,
    }
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                comment_lines.update(range(token.start[0], token.end[0] + 1))
            elif token.type not in ignored and token.string.strip():
                token_lines.update(range(token.start[0], token.end[0] + 1))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return None, None, "python_tokenize_error"
    code_lines = {line for line in token_lines if 1 <= line <= len(lines)}
    return len(code_lines), len(comment_lines), "python_tokenize_v1"


def generic_loc(text: str, extension: str) -> tuple[int | None, int | None, str]:
    line_markers = ("//",) if extension not in {".sh", ".rb", ".sql"} else (("#",) if extension in {".sh", ".rb"} else ("--",))
    block_markers = extension not in {".sh", ".rb"}
    in_block = False
    code = 0
    comments = 0
    for raw in physical_lines(text):
        stripped = raw.strip()
        if not stripped:
            continue
        has_code = False
        has_comment = False
        cursor = stripped
        while cursor:
            if in_block:
                has_comment = True
                end = cursor.find("*/")
                if end < 0:
                    cursor = ""
                else:
                    in_block = False
                    cursor = cursor[end + 2 :].lstrip()
                continue
            if block_markers:
                start = cursor.find("/*")
            else:
                start = -1
            line_positions = [cursor.find(marker) for marker in line_markers]
            line_positions = [position for position in line_positions if position >= 0]
            line_start = min(line_positions) if line_positions else -1
            if line_start >= 0 and (start < 0 or line_start < start):
                has_code = has_code or bool(cursor[:line_start].strip())
                has_comment = True
                cursor = ""
            elif start >= 0:
                has_code = has_code or bool(cursor[:start].strip())
                has_comment = True
                in_block = True
                cursor = cursor[start + 2 :]
            else:
                has_code = has_code or bool(cursor.strip())
                cursor = ""
        code += int(has_code)
        comments += int(has_comment)
    return code, comments, "builtin_lexical_v1"


def loc_features(text: str, extension: str) -> tuple[int | None, int | None, str]:
    if extension not in CODE_EXTENSIONS:
        return None, None, "not_applicable"
    if extension == ".py":
        return python_loc(text)
    return generic_loc(text, extension)


def normalize_text(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"))


def text_shingles(text: str, size: int) -> set[int]:
    tokens = [token.casefold() for token in TOKEN_RE.findall(text)]
    if len(tokens) < size:
        return set()
    return {
        int.from_bytes(hashlib.blake2b("\x1f".join(tokens[i : i + size]).encode("utf-8"), digest_size=8).digest(), "big")
        for i in range(len(tokens) - size + 1)
    }


def simhash(shingles: set[int]) -> int | None:
    if not shingles:
        return None
    weights = [0] * 64
    for value in shingles:
        for bit in range(64):
            weights[bit] += 1 if value & (1 << bit) else -1
    result = 0
    for bit, weight in enumerate(weights):
        if weight >= 0:
            result |= 1 << bit
    return result


def extract_text_features(
    data: bytes,
    relative_path: str,
    tokenizer: Callable[[str], int],
    max_text_bytes: int,
) -> tuple[dict[str, Any], str | None]:
    extension = PurePosixPath(relative_path).suffix.lower()
    text, status, encoding = decode_text(data, max_text_bytes)
    result: dict[str, Any] = {
        "is_text": text is not None,
        "decode_status": status,
        "encoding": encoding,
        "total_lines": None,
        "blank_lines": None,
        "nonblank_lines": None,
        "code_lines": None,
        "comment_lines": None,
        "loc_method": "not_decoded",
        "token_count": None,
        "normalized_sha256": None,
    }
    if text is None:
        return result, None
    lines = physical_lines(text)
    blank = sum(not line.strip() for line in lines)
    code, comments, loc_method = loc_features(text, extension)
    normalized = normalize_text(text)
    result.update(
        total_lines=len(lines),
        blank_lines=blank,
        nonblank_lines=len(lines) - blank,
        code_lines=code,
        comment_lines=comments,
        loc_method=loc_method,
        token_count=tokenizer(text),
        normalized_sha256=hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
    )
    return result, normalized
