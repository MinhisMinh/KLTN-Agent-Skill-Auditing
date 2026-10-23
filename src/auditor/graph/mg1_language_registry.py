"""Deterministic language selection for MG1 multilingual v2."""
from __future__ import annotations

import importlib.metadata
import re
from dataclasses import dataclass
from typing import Protocol

from .mg1_normalization import ParseResult
from .parsers import (
    BashStructuralParser,
    JavaScriptStructuralParser,
    JsonStructuralParser,
    PythonStructuralParser,
    TomlStructuralParser,
    TypeScriptStructuralParser,
    YamlStructuralParser,
)


class ParserAdapter(Protocol):
    language_id: str
    parser_name: str
    parser_version: str
    extensions: frozenset[str]

    def parse(
        self,
        data: bytes,
        *,
        max_entities: int,
        max_depth: int,
        max_parse_millis: int,
    ) -> ParseResult: ...


@dataclass(frozen=True)
class LanguageSelection:
    parser: ParserAdapter
    detection_method: str


_SHELL_INTERPRETER = re.compile(r"(?:^|/)(?:ba|da|k|z)?sh(?:\.exe)?$")


def is_shell_shebang(data: bytes) -> bool:
    first = data[:512].splitlines()[0] if data else b""
    if not first.startswith(b"#!"):
        return False
    try:
        tokens = first[2:].decode("utf-8").strip().split()
    except UnicodeDecodeError:
        return False
    if not tokens:
        return False
    executable = tokens[0].replace("\\", "/")
    if executable.endswith("/env") or executable == "env":
        candidates = [token for token in tokens[1:] if not token.startswith("-")]
        executable = candidates[0] if candidates else ""
    return bool(_SHELL_INTERPRETER.search(executable))


class LanguageRegistry:
    def __init__(self) -> None:
        parsers: tuple[ParserAdapter, ...] = (
            PythonStructuralParser(),
            BashStructuralParser(),
            JavaScriptStructuralParser(),
            TypeScriptStructuralParser(tsx=False),
            TypeScriptStructuralParser(tsx=True),
            JsonStructuralParser(),
            YamlStructuralParser(),
            TomlStructuralParser(),
        )
        self.parsers = parsers
        self.by_extension: dict[str, ParserAdapter] = {}
        for parser in parsers:
            for extension in parser.extensions:
                if extension in self.by_extension:
                    raise ValueError(f"duplicate language parser extension: {extension}")
                self.by_extension[extension] = parser
        self.shell = next(parser for parser in parsers if parser.language_id == "shell")

    def select(self, extension: str, data_prefix: bytes | None = None) -> LanguageSelection | None:
        normalized = (extension or "").casefold()
        parser = self.by_extension.get(normalized)
        if parser is not None:
            return LanguageSelection(parser, "extension")
        if data_prefix is not None and is_shell_shebang(data_prefix):
            return LanguageSelection(self.shell, "shebang")
        return None

    def manifest(self) -> dict[str, object]:
        packages = {}
        for name in (
            "tree-sitter",
            "tree-sitter-bash",
            "tree-sitter-javascript",
            "tree-sitter-typescript",
            "PyYAML",
        ):
            try:
                packages[name] = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                packages[name] = None
        return {
            "parsers": [
                {
                    "language_id": parser.language_id,
                    "parser_name": parser.parser_name,
                    "parser_version": parser.parser_version,
                    "extensions": sorted(parser.extensions),
                }
                for parser in self.parsers
            ],
            "dependency_versions": packages,
            "shebang_detection": {
                "enabled_for_unregistered_extensions": True,
                "recognized_interpreters": ["sh", "bash", "dash", "ksh", "zsh"],
            },
        }
