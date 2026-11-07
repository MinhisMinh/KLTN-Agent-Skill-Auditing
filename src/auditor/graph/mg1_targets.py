"""Conservative resource-target classification for MG1 structural facts."""
from __future__ import annotations

import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit


_HOST = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})\.)+[A-Za-z]{2,63}$")
_SECRET = re.compile(r"(?:password|passwd|secret|token|api[_-]?key|credential)", re.I)
_SCRIPT_SUFFIXES = {".py", ".sh", ".bash", ".js", ".mjs", ".cjs", ".ts", ".tsx"}
_CONFIG_SUFFIXES = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf"}


def bounded_value(value: str, *, context: str = "", limit: int = 512) -> tuple[str | None, list[str]]:
    flags: list[str] = []
    if _SECRET.search(context):
        return None, ["SENSITIVE_LITERAL_REDACTED"]
    cleaned = value.strip()
    if len(cleaned) > limit:
        cleaned = cleaned[:limit]
        flags.append("VALUE_TRUNCATED")
    return cleaned or None, flags


def classify_literal(value: str, *, callee: str = "", argument_name: str = "") -> list[tuple[str, str]]:
    """Return evidence-backed target types; never infer a read/write behavior."""
    output: list[tuple[str, str]] = []
    parsed = urlsplit(value)
    if parsed.scheme in {"http", "https", "ftp", "ftps", "ws", "wss"} and parsed.hostname:
        output.append(("URL", value))
        output.append(("HOSTNAME", parsed.hostname))
        if parsed.port is not None:
            output.append(("PORT", str(parsed.port)))
        return output
    if _HOST.fullmatch(value):
        output.append(("HOSTNAME", value.casefold()))
    if value.isdigit() and ("port" in argument_name.casefold() or "listen" in callee.casefold()):
        port = int(value)
        if 0 <= port <= 65535:
            output.append(("PORT", str(port)))
    normalized = value.replace("\\", "/")
    suffix = PurePosixPath(normalized).suffix.casefold()
    path_context = any(token in callee.casefold() for token in ("open", "file", "path", "read", "write", "exec", "spawn", "source"))
    looks_path = "/" in normalized or normalized.startswith((".", "~")) or suffix in (_SCRIPT_SUFFIXES | _CONFIG_SUFFIXES)
    if looks_path or path_context:
        if normalized.endswith("/"):
            output.append(("DIRECTORY_PATH", normalized))
        else:
            output.append(("FILE_PATH", normalized))
        if suffix in _SCRIPT_SUFFIXES or any(token in callee.casefold() for token in ("exec", "spawn", "source", "run")):
            output.append(("EXECUTABLE_SCRIPT_PATH", normalized))
        if suffix in _CONFIG_SUFFIXES:
            output.append(("CONFIG_FILE", normalized))
    if "mode" in argument_name.casefold() and re.fullmatch(r"[0-7]{3,4}", value):
        output.append(("PERMISSION_MODE", value))
    if argument_name and any(token in argument_name.casefold() for token in ("key", "option", "setting")):
        output.append(("CONFIG_KEY", value))
    # Preserve order while removing exact duplicates.
    return list(dict.fromkeys(output))
