"""Pinned Tree-sitter adapters for Shell, JavaScript, and TypeScript.

Only parser APIs are invoked.  Analyzed programs are never executed, imported,
compiled for execution, or passed to a language runtime.
"""
from __future__ import annotations

import importlib.metadata
import re
import time
from typing import Any, Callable

from ..mg1_normalization import (
    NormalizedEntityKind,
    ParseResult,
    SourceSpan,
    StructuralEntity,
    bounded_symbol,
)


_SAFE_SYMBOL = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$.-]*$")
_SAFE_COMMAND = re.compile(r"^[A-Za-z0-9_./:+-]+$")


def _package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "unavailable"


def _node_span(node: Any) -> SourceSpan:
    start_row, start_column = node.start_point
    end_row, end_column = node.end_point
    line_end = end_row if end_column == 0 and end_row > start_row else end_row + 1
    return SourceSpan(start_row + 1, max(start_row + 1, line_end), start_column, end_column)


def _safe_text(node: Any | None, data: bytes, pattern: re.Pattern[str]) -> str | None:
    if node is None or node.end_byte - node.start_byte > 256:
        return None
    try:
        value = data[node.start_byte : node.end_byte].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return bounded_symbol(value) if pattern.fullmatch(value) else None


def _js_symbol(node: Any | None, data: bytes, depth: int = 0) -> str | None:
    if node is None or depth > 12:
        return None
    if node.type in {"identifier", "property_identifier", "private_property_identifier", "import"}:
        return _safe_text(node, data, _SAFE_SYMBOL)
    if node.type in {"member_expression", "optional_member_expression"}:
        left = _js_symbol(node.child_by_field_name("object"), data, depth + 1)
        right = _js_symbol(node.child_by_field_name("property"), data, depth + 1)
        return bounded_symbol(f"{left}.{right}") if left and right else None
    if node.type in {"parenthesized_expression"}:
        named = node.named_children
        return _js_symbol(named[0], data, depth + 1) if len(named) == 1 else None
    return None


def _strip_string_symbol(node: Any | None, data: bytes) -> str | None:
    if node is None or node.end_byte - node.start_byte > 258:
        return None
    try:
        raw = data[node.start_byte : node.end_byte].decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"'}:
        raw = raw[1:-1]
    return bounded_symbol(raw)


class _TreeSitterParser:
    extensions: frozenset[str]
    language_id: str
    parser_name: str
    parser_version: str
    retained: dict[str, NormalizedEntityKind]
    _language_factory: Callable[[], Any]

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
            from tree_sitter import Language, Parser

            parser = Parser(Language(self._language_factory()))
            parser.timeout_micros = max_parse_millis * 1000
            tree = parser.parse(data)
        except (ImportError, ModuleNotFoundError) as exc:
            return self._failure("parser_unavailable", type(exc).__name__, started)
        except (MemoryError, RecursionError, ValueError) as exc:
            return self._failure("parse_error", type(exc).__name__, started)
        elapsed = (time.perf_counter() - started) * 1000
        if tree is None:
            return self._failure("time_budget_exceeded", "TreeSitterTimeout", started)
        root = tree.root_node
        if root.has_error:
            return self._failure("parse_error", "TreeSitterSyntaxError", started)
        if elapsed > max_parse_millis:
            return self._failure("time_budget_exceeded", "ParseTimeBudgetExceeded", started)

        entities: list[StructuralEntity] = [
            StructuralEntity(
                root.type,
                NormalizedEntityKind.MODULE,
                _node_span(root),
                None,
                resolution_status="NOT_APPLICABLE",
            )
        ]
        stack: list[tuple[Any, int, int]] = [
            (child, 0, 1) for child in reversed(root.named_children)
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
            normalized = self.retained.get(current.type)
            if normalized is not None:
                if len(entities) >= max_entities:
                    limit_exceeded = True
                    break
                symbol, resolution, details = self._metadata(current, data)
                entities.append(
                    StructuralEntity(
                        current.type,
                        normalized,
                        _node_span(current),
                        retained_parent,
                        symbol,
                        resolution,
                        details,
                    )
                )
                next_parent = len(entities) - 1
            stack.extend(
                (child, next_parent, depth + 1)
                for child in reversed(current.named_children)
            )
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
            root.type,
            tuple(entities),
            max_seen,
            elapsed_ms=(time.perf_counter() - started) * 1000,
        )

    def _metadata(self, node: Any, data: bytes) -> tuple[str | None, str, dict[str, Any]]:
        return None, "NOT_APPLICABLE", {}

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


_BASH_RETAINED = {
    "function_definition": NormalizedEntityKind.FUNCTION,
    "command": NormalizedEntityKind.COMMAND,
    "command_substitution": NormalizedEntityKind.CALL,
    "pipeline": NormalizedEntityKind.OTHER,
    "redirected_statement": NormalizedEntityKind.OTHER,
    "file_redirect": NormalizedEntityKind.OTHER,
    "heredoc_redirect": NormalizedEntityKind.OTHER,
    "variable_assignment": NormalizedEntityKind.ASSIGNMENT,
    "environment_variable_assignment": NormalizedEntityKind.ASSIGNMENT,
    "if_statement": NormalizedEntityKind.CONDITIONAL,
    "case_statement": NormalizedEntityKind.CONDITIONAL,
    "for_statement": NormalizedEntityKind.LOOP,
    "c_style_for_statement": NormalizedEntityKind.LOOP,
    "while_statement": NormalizedEntityKind.LOOP,
    "until_statement": NormalizedEntityKind.LOOP,
    "simple_expansion": NormalizedEntityKind.DATA_LITERAL,
    "expansion": NormalizedEntityKind.DATA_LITERAL,
}


class BashStructuralParser(_TreeSitterParser):
    language_id = "shell"
    parser_name = "tree_sitter_bash"
    parser_version = f"tree_sitter_bash_{_package_version('tree-sitter-bash')}"
    extensions = frozenset({".sh"})
    retained = _BASH_RETAINED

    def __init__(self) -> None:
        try:
            import tree_sitter_bash

            self._language_factory = tree_sitter_bash.language
        except ImportError:
            self._language_factory = self._missing

    @staticmethod
    def _missing() -> Any:
        raise ModuleNotFoundError("tree_sitter_bash")

    def _metadata(self, node: Any, data: bytes) -> tuple[str | None, str, dict[str, Any]]:
        if node.type == "function_definition":
            symbol = _safe_text(node.child_by_field_name("name"), data, _SAFE_COMMAND)
            return symbol, "SYNTACTIC_DECLARATION" if symbol else "UNRESOLVED_SYNTAX", {}
        if node.type == "command":
            name = node.child_by_field_name("name")
            if name is not None and name.type == "command_name" and name.named_children:
                name = name.named_children[0]
            symbol = _safe_text(name, data, _SAFE_COMMAND)
            return symbol, "SYNTACTIC_LITERAL" if symbol else "UNRESOLVED_DYNAMIC", {}
        if node.type in {"simple_expansion", "expansion"}:
            symbol = _safe_text(node.child_by_field_name("name"), data, _SAFE_SYMBOL)
            return symbol, "SYNTACTIC_VARIABLE" if symbol else "UNRESOLVED_DYNAMIC", {}
        if node.type in {"file_redirect", "heredoc_redirect"}:
            operators = {">", ">>", "<", "<<", "<<<", "<>"}
            operator = next((child.type for child in node.children if child.type in operators), None)
            return None, "SYNTACTIC_REDIRECTION", {"shell_structure": node.type, "redirection_operator": operator}
        return None, "NOT_APPLICABLE", {"shell_structure": node.type}


_JS_RETAINED = {
    "function_declaration": NormalizedEntityKind.FUNCTION,
    "function_expression": NormalizedEntityKind.FUNCTION,
    "generator_function_declaration": NormalizedEntityKind.FUNCTION,
    "generator_function": NormalizedEntityKind.FUNCTION,
    "arrow_function": NormalizedEntityKind.FUNCTION,
    "method_definition": NormalizedEntityKind.FUNCTION,
    "class_declaration": NormalizedEntityKind.CLASS,
    "class": NormalizedEntityKind.CLASS,
    "import_statement": NormalizedEntityKind.IMPORT,
    "call_expression": NormalizedEntityKind.CALL,
    "new_expression": NormalizedEntityKind.CALL,
    "member_expression": NormalizedEntityKind.OTHER,
    "optional_member_expression": NormalizedEntityKind.OTHER,
    "lexical_declaration": NormalizedEntityKind.ASSIGNMENT,
    "variable_declaration": NormalizedEntityKind.ASSIGNMENT,
    "assignment_expression": NormalizedEntityKind.ASSIGNMENT,
    "if_statement": NormalizedEntityKind.CONDITIONAL,
    "switch_statement": NormalizedEntityKind.CONDITIONAL,
    "for_statement": NormalizedEntityKind.LOOP,
    "for_in_statement": NormalizedEntityKind.LOOP,
    "while_statement": NormalizedEntityKind.LOOP,
    "do_statement": NormalizedEntityKind.LOOP,
    "try_statement": NormalizedEntityKind.TRY,
    "await_expression": NormalizedEntityKind.OTHER,
}


class JavaScriptStructuralParser(_TreeSitterParser):
    language_id = "javascript"
    parser_name = "tree_sitter_javascript"
    parser_version = f"tree_sitter_javascript_{_package_version('tree-sitter-javascript')}"
    extensions = frozenset({".js", ".mjs", ".cjs", ".jsx"})
    retained = _JS_RETAINED

    def __init__(self) -> None:
        try:
            import tree_sitter_javascript

            self._language_factory = tree_sitter_javascript.language
        except ImportError:
            self._language_factory = self._missing

    @staticmethod
    def _missing() -> Any:
        raise ModuleNotFoundError("tree_sitter_javascript")

    def _metadata(self, node: Any, data: bytes) -> tuple[str | None, str, dict[str, Any]]:
        if node.type in {"function_declaration", "generator_function_declaration", "class_declaration", "method_definition"}:
            symbol = _safe_text(node.child_by_field_name("name"), data, _SAFE_SYMBOL)
            return symbol, "SYNTACTIC_DECLARATION" if symbol else "UNRESOLVED_SYNTAX", {}
        if node.type == "import_statement":
            symbol = _strip_string_symbol(node.child_by_field_name("source"), data)
            return symbol, "SYNTACTIC_IMPORT" if symbol else "UNRESOLVED_SYNTAX", {}
        if node.type in {"call_expression", "new_expression"}:
            target = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            symbol = _js_symbol(target, data)
            return symbol, "SYNTACTIC_DOTTED_NAME" if symbol else "UNRESOLVED_DYNAMIC", {}
        if node.type in {"member_expression", "optional_member_expression"}:
            symbol = _js_symbol(node, data)
            return symbol, "SYNTACTIC_DOTTED_NAME" if symbol else "UNRESOLVED_DYNAMIC", {}
        return None, "NOT_APPLICABLE", {}


class TypeScriptStructuralParser(JavaScriptStructuralParser):
    language_id = "typescript"
    extensions = frozenset({".ts", ".tsx"})

    def __init__(self, *, tsx: bool = False) -> None:
        self.tsx = tsx
        self.parser_name = "tree_sitter_tsx" if tsx else "tree_sitter_typescript"
        self.parser_version = f"{self.parser_name}_{_package_version('tree-sitter-typescript')}"
        self.extensions = frozenset({".tsx"} if tsx else {".ts"})
        try:
            import tree_sitter_typescript

            self._language_factory = (
                tree_sitter_typescript.language_tsx
                if tsx
                else tree_sitter_typescript.language_typescript
            )
        except ImportError:
            self._language_factory = self._missing

    @staticmethod
    def _missing() -> Any:
        raise ModuleNotFoundError("tree_sitter_typescript")
