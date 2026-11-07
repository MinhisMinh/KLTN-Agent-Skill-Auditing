"""Reference classification helpers; references never imply execution."""
from __future__ import annotations

from pathlib import PurePosixPath


SCRIPT_SUFFIXES = frozenset({".py", ".sh", ".bash", ".js", ".mjs", ".cjs", ".ts", ".tsx"})
CONFIG_SUFFIXES = frozenset({".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf"})


def reference_kind(value: str) -> str | None:
    suffix = PurePosixPath(value.replace("\\", "/")).suffix.casefold()
    if suffix in SCRIPT_SUFFIXES:
        return "SCRIPT"
    if suffix in CONFIG_SUFFIXES:
        return "CONFIG"
    return None
