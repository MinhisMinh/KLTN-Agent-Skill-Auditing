"""Inert JSON, YAML, and TOML structural adapters.

JSON and TOML use the Python standard library.  YAML uses ``SafeLoader`` and
walks representation nodes without object construction or custom tags.
"""
from __future__ import annotations

import importlib.metadata
import json
import re
import time
import tomllib
from typing import Any

from ..mg1_normalization import (
    NormalizedEntityKind,
    ParseResult,
    SourceSpan,
    StructuralEntity,
    bounded_symbol,
)


_JSON_KEY = re.compile(r'"((?:\\.|[^"\\])*)"\s*:')
_TOML_TABLE = re.compile(r"^\s*\[\[?([^\]]+)\]\]?\s*(?:#.*)?$")
_TOML_KEY = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=")


def _version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "unavailable"


def _root(text: str, native_kind: str) -> StructuralEntity:
    return StructuralEntity(
        native_kind,
        NormalizedEntityKind.MODULE,
        SourceSpan(1, max(1, len(text.splitlines())), None, None),
        None,
        resolution_status="NOT_APPLICABLE",
    )


class _ConfigParser:
    language_id: str
    parser_name: str
    parser_version: str
    extensions: frozenset[str]

    def _failure(self, status: str, error: str, started: float) -> ParseResult:
        return ParseResult(
            self.language_id,
            self.parser_name,
            self.parser_version,
            status,
            None,
            error_type=error,
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )

    def _finish(
        self,
        entities: list[StructuralEntity],
        started: float,
        max_parse_millis: int,
        *,
        max_depth: int,
        entity_limited: bool = False,
        depth_limited: bool = False,
    ) -> ParseResult:
        elapsed = (time.perf_counter() - started) * 1000
        if elapsed > max_parse_millis:
            return self._failure("time_budget_exceeded", "ParseTimeBudgetExceeded", started)
        status = (
            "parsed_entity_limit_exceeded"
            if entity_limited
            else "parsed_depth_limit_exceeded"
            if depth_limited
            else "parsed"
        )
        return ParseResult(
            self.language_id,
            self.parser_name,
            self.parser_version,
            status,
            entities[0].native_kind,
            tuple(entities),
            max_depth,
            elapsed_ms=elapsed,
        )


class JsonStructuralParser(_ConfigParser):
    language_id = "json"
    parser_name = "python_json"
    parser_version = "python_json_stdlib_v2"
    extensions = frozenset({".json"})

    def parse(self, data: bytes, *, max_entities: int, max_depth: int, max_parse_millis: int) -> ParseResult:
        started = time.perf_counter()
        try:
            text = data.decode("utf-8")
            json.loads(text)
        except UnicodeDecodeError:
            return self._failure("decode_failure", "UnicodeDecodeError", started)
        except (json.JSONDecodeError, MemoryError, RecursionError) as exc:
            return self._failure("parse_error", type(exc).__name__, started)
        entities = [_root(text, "json_document")]
        limited = False
        for line_number, line in enumerate(text.splitlines(), 1):
            for match in _JSON_KEY.finditer(line):
                if len(entities) >= max_entities:
                    limited = True
                    break
                try:
                    key = json.loads(f'"{match.group(1)}"')
                except json.JSONDecodeError:
                    key = match.group(1)
                entities.append(
                    StructuralEntity(
                        "object_key",
                        NormalizedEntityKind.CONFIG_ENTRY,
                        SourceSpan(line_number, line_number, match.start(1), match.end(1)),
                        0,
                        bounded_symbol(str(key)),
                        "SYNTACTIC_CONFIG_KEY",
                    )
                )
            if limited:
                break
        return self._finish(
            entities,
            started,
            max_parse_millis,
            max_depth=1,
            entity_limited=limited,
        )


class TomlStructuralParser(_ConfigParser):
    language_id = "toml"
    parser_name = "python_tomllib"
    parser_version = "python_tomllib_stdlib_v2"
    extensions = frozenset({".toml"})

    def parse(self, data: bytes, *, max_entities: int, max_depth: int, max_parse_millis: int) -> ParseResult:
        started = time.perf_counter()
        try:
            text = data.decode("utf-8")
            tomllib.loads(text)
        except UnicodeDecodeError:
            return self._failure("decode_failure", "UnicodeDecodeError", started)
        except (tomllib.TOMLDecodeError, MemoryError, RecursionError) as exc:
            return self._failure("parse_error", type(exc).__name__, started)
        entities = [_root(text, "toml_document")]
        table = ""
        limited = False
        for line_number, line in enumerate(text.splitlines(), 1):
            table_match = _TOML_TABLE.match(line)
            if table_match:
                table = table_match.group(1).strip()
                continue
            key_match = _TOML_KEY.match(line)
            if not key_match:
                continue
            if len(entities) >= max_entities:
                limited = True
                break
            key = key_match.group(1)
            symbol = f"{table}.{key}" if table else key
            entities.append(
                StructuralEntity(
                    "key_value",
                    NormalizedEntityKind.CONFIG_ENTRY,
                    SourceSpan(line_number, line_number, key_match.start(1), key_match.end(1)),
                    0,
                    bounded_symbol(symbol),
                    "SYNTACTIC_CONFIG_KEY",
                )
            )
        return self._finish(
            entities,
            started,
            max_parse_millis,
            max_depth=1,
            entity_limited=limited,
        )


class YamlStructuralParser(_ConfigParser):
    language_id = "yaml"
    parser_name = "pyyaml_safe_compose"
    parser_version = f"pyyaml_{_version('PyYAML')}_safe_v2"
    extensions = frozenset({".yaml", ".yml"})

    def parse(self, data: bytes, *, max_entities: int, max_depth: int, max_parse_millis: int) -> ParseResult:
        started = time.perf_counter()
        try:
            import yaml
            from yaml.nodes import MappingNode, ScalarNode, SequenceNode

            text = data.decode("utf-8")
            documents = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
        except UnicodeDecodeError:
            return self._failure("decode_failure", "UnicodeDecodeError", started)
        except ImportError:
            return self._failure("parser_unavailable", "PyYAMLUnavailable", started)
        except Exception as exc:
            # PyYAML parser/scanner/composer exceptions are data failures.  No
            # exception text is exported because it can contain source data.
            if type(exc).__module__.startswith("yaml"):
                return self._failure("parse_error", type(exc).__name__, started)
            raise

        entities = [_root(text, "yaml_stream")]
        stack: list[tuple[Any, int, int]] = [
            (document, 0, 1) for document in reversed(documents) if document is not None
        ]
        visited: set[int] = set()
        limited = False
        depth_limited = False
        max_seen = 0
        while stack:
            node, parent, depth = stack.pop()
            if id(node) in visited:
                continue
            visited.add(id(node))
            max_seen = max(max_seen, depth)
            if depth > max_depth:
                depth_limited = True
                continue
            if isinstance(node, MappingNode):
                for key_node, value_node in reversed(node.value):
                    if len(entities) >= max_entities:
                        limited = True
                        break
                    symbol = bounded_symbol(key_node.value) if isinstance(key_node, ScalarNode) else None
                    mark_start = key_node.start_mark
                    mark_end = key_node.end_mark
                    entities.append(
                        StructuralEntity(
                            "mapping_entry",
                            NormalizedEntityKind.CONFIG_ENTRY,
                            SourceSpan(
                                mark_start.line + 1,
                                mark_end.line + 1,
                                mark_start.column,
                                mark_end.column,
                            ),
                            parent,
                            symbol,
                            "SYNTACTIC_CONFIG_KEY" if symbol else "UNRESOLVED_SYNTAX",
                        )
                    )
                    stack.append((value_node, len(entities) - 1, depth + 1))
                if limited:
                    break
            elif isinstance(node, SequenceNode):
                stack.extend((item, parent, depth + 1) for item in reversed(node.value))
        return self._finish(
            entities,
            started,
            max_parse_millis,
            max_depth=max_seen,
            entity_limited=limited,
            depth_limited=depth_limited,
        )
