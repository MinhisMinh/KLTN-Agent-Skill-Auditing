"""Python v2 adapter preserving MG1 v1 retained AST semantics."""
from __future__ import annotations

import ast
import sys
import time

from ..mg1_normalization import (
    NormalizedEntityKind,
    ParseResult,
    SourceSpan,
    StructuralEntity,
    bounded_symbol,
)


_TRACKED = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
    ast.ClassDef,
    ast.Import,
    ast.ImportFrom,
    ast.Call,
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
    ast.Match,
)
if hasattr(ast, "TryStar"):
    _TRACKED = (*_TRACKED, ast.TryStar)


def _kind(node: ast.AST) -> NormalizedEntityKind:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        return NormalizedEntityKind.FUNCTION
    if isinstance(node, ast.ClassDef):
        return NormalizedEntityKind.CLASS
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return NormalizedEntityKind.IMPORT
    if isinstance(node, ast.Call):
        return NormalizedEntityKind.CALL
    if isinstance(node, ast.If):
        return NormalizedEntityKind.CONDITIONAL
    if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
        return NormalizedEntityKind.LOOP
    if isinstance(node, (ast.Try, ast.With, ast.AsyncWith)) or (
        hasattr(ast, "TryStar") and isinstance(node, ast.TryStar)
    ):
        return NormalizedEntityKind.TRY
    return NormalizedEntityKind.OTHER


def _dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return None
    parts.append(current.id)
    return ".".join(reversed(parts))


def _symbol(node: ast.AST) -> tuple[str | None, str]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return bounded_symbol(node.name), "SYNTACTIC_DECLARATION"
    if isinstance(node, ast.Lambda):
        return None, "NOT_APPLICABLE"
    if isinstance(node, ast.Call):
        value = _dotted(node.func)
        return bounded_symbol(value), "SYNTACTIC_DOTTED_NAME" if value else "UNRESOLVED_DYNAMIC"
    if isinstance(node, ast.Import):
        return bounded_symbol(",".join(sorted(alias.name for alias in node.names))), "SYNTACTIC_IMPORT"
    if isinstance(node, ast.ImportFrom):
        prefix = "." * int(node.level or 0)
        return bounded_symbol(prefix + (node.module or "")), "SYNTACTIC_IMPORT"
    return None, "NOT_APPLICABLE"


def _span(node: ast.AST, fallback_lines: int) -> SourceSpan:
    start = int(getattr(node, "lineno", 1))
    end = int(getattr(node, "end_lineno", start) or start)
    column_start = getattr(node, "col_offset", None)
    column_end = getattr(node, "end_col_offset", None)
    if isinstance(node, ast.Module):
        return SourceSpan(1, fallback_lines, None, None)
    return SourceSpan(start, end, column_start, column_end)


class PythonStructuralParser:
    language_id = "python"
    parser_name = "python_ast"
    parser_version = f"python_ast_{sys.version_info.major}_{sys.version_info.minor}_mg1_v2"
    extensions = frozenset({".py"})

    def parse(
        self,
        data: bytes,
        *,
        max_entities: int,
        max_depth: int,
        max_parse_millis: int,
    ) -> ParseResult:
        started = time.perf_counter()
        try:
            text = data.decode("utf-8")
            tree = ast.parse(text, type_comments=True)
        except UnicodeDecodeError:
            return self._failure("decode_failure", "UnicodeDecodeError", started)
        except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:
            return self._failure("parse_error", type(exc).__name__, started)
        elapsed = (time.perf_counter() - started) * 1000
        if elapsed > max_parse_millis:
            return ParseResult(
                self.language_id,
                self.parser_name,
                self.parser_version,
                "time_budget_exceeded",
                None,
                error_type="ParseTimeBudgetExceeded",
                elapsed_ms=elapsed,
            )

        line_count = max(1, len(text.splitlines()))
        entities: list[StructuralEntity] = [
            StructuralEntity(
                "Module",
                NormalizedEntityKind.MODULE,
                _span(tree, line_count),
                None,
                resolution_status="NOT_APPLICABLE",
            )
        ]
        stack: list[tuple[ast.AST, int, int]] = [
            (child, 0, 1) for child in reversed(list(ast.iter_child_nodes(tree)))
        ]
        limit_exceeded = False
        depth_exceeded = False
        max_seen = 0
        while stack:
            current, retained_parent, depth = stack.pop()
            max_seen = max(max_seen, depth)
            if depth > max_depth:
                depth_exceeded = True
                continue
            next_parent = retained_parent
            if isinstance(current, _TRACKED):
                if len(entities) >= max_entities:
                    limit_exceeded = True
                    break
                symbol, resolution = _symbol(current)
                entities.append(
                    StructuralEntity(
                        type(current).__name__,
                        _kind(current),
                        _span(current, line_count),
                        retained_parent,
                        symbol,
                        resolution,
                    )
                )
                next_parent = len(entities) - 1
            children = list(ast.iter_child_nodes(current))
            stack.extend((child, next_parent, depth + 1) for child in reversed(children))
        status = (
            "parsed_entity_limit_exceeded"
            if limit_exceeded
            else "parsed_depth_limit_exceeded"
            if depth_exceeded
            else "parsed"
        )
        return ParseResult(
            self.language_id,
            self.parser_name,
            self.parser_version,
            status,
            "Module",
            tuple(entities),
            max_seen,
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )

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
