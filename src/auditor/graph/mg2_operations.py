"""MG2A scope-aware extraction of security-operation candidates.

Python is parsed as inert text. Nothing from an analyzed package is imported,
compiled for execution, or invoked.
"""
from __future__ import annotations

import ast
import shlex
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

from .contracts import canonical_json, versioned_stable_id
from .mg2_api_catalog import API_CATALOG, BUILTIN_CATALOG_NAMES, APISpec
from .mg2_contracts import (
    AnalysisStatus,
    MG2A_CATALOG_VERSION,
    MG2A_SCHEMA_VERSION,
    OperationType,
    ResolutionStatus,
)


_SCOPE_NODES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


@dataclass(frozen=True)
class Binding:
    kind: str
    symbol: str | None = None


@dataclass
class Scope:
    node: ast.AST
    parent: "Scope | None"
    bindings: dict[str, set[Binding]]


class _LocalBindingCollector(ast.NodeVisitor):
    def __init__(self, root: ast.AST) -> None:
        self.root = root
        self.bindings: dict[str, set[Binding]] = defaultdict(set)

    def _other(self, name: str) -> None:
        self.bindings[name].add(Binding("other"))

    def _target(self, node: ast.AST) -> None:
        if isinstance(node, ast.Name):
            self._other(node.id)
        elif isinstance(node, (ast.Tuple, ast.List)):
            for item in node.elts:
                self._target(item)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            symbol = alias.name if alias.asname else alias.name.split(".", 1)[0]
            self.bindings[local].add(Binding("import", symbol))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level:
            for alias in node.names:
                self._other(alias.asname or alias.name)
            return
        module = node.module or ""
        for alias in node.names:
            local = alias.asname or alias.name
            if alias.name == "*":
                continue
            self.bindings[local].add(Binding("import", f"{module}.{alias.name}".strip(".")))

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self._other(node.id)

    def visit_arg(self, node: ast.arg) -> None:
        self._other(node.arg)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if node is self.root:
            self.generic_visit(node.args)
            for statement in node.body:
                self.visit(statement)
        else:
            self._other(node.name)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        if node is self.root:
            self.generic_visit(node.args)
            self.visit(node.body)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if node is self.root:
            for statement in node.body:
                self.visit(statement)
        else:
            self._other(node.name)

    def visit_Global(self, node: ast.Global) -> None:
        # A precise global/nonlocal symbol table is deferred. Marking it as an
        # alternate binding prevents a falsely resolved operation.
        for name in node.names:
            self._other(name)

    visit_Nonlocal = visit_Global


def _scope_for(node: ast.AST, parent: Scope | None) -> Scope:
    collector = _LocalBindingCollector(node)
    collector.visit(node)
    return Scope(node=node, parent=parent, bindings=dict(collector.bindings))


def _raw_dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _raw_dotted(node.value)
        return f"{parent}.{node.attr}" if parent else None
    return None


def _resolve_root(name: str, scope: Scope) -> tuple[str | None, ResolutionStatus, tuple[str, ...]]:
    current: Scope | None = scope
    while current is not None:
        bindings = current.bindings.get(name)
        if bindings:
            imports = sorted({item.symbol for item in bindings if item.kind == "import" and item.symbol})
            if len(bindings) == 1 and len(imports) == 1:
                return imports[0], ResolutionStatus.RESOLVED, tuple(imports)
            return None, ResolutionStatus.SHADOWED, tuple(imports)
        current = current.parent
    if name in BUILTIN_CATALOG_NAMES:
        return f"builtins.{name}", ResolutionStatus.RESOLVED, ()
    return name, ResolutionStatus.UNBOUND_NAME, ()


def _resolve_callee(node: ast.AST, scope: Scope) -> tuple[str | None, str | None, ResolutionStatus, tuple[str, ...]]:
    raw = _raw_dotted(node)
    if raw:
        root, *suffix = raw.split(".")
        resolved_root, status, import_candidates = _resolve_root(root, scope)
        resolved = ".".join([resolved_root, *suffix]) if resolved_root else None
        candidates = tuple(".".join([item, *suffix]) for item in import_candidates)
        return raw, resolved, status, candidates
    # Recognize Path(...).read_text()/write_text() without claiming arbitrary
    # receiver-type inference.
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):
        constructor_raw, constructor, status, alternatives = _resolve_callee(node.value.func, scope)
        candidate = f"{constructor}.{node.attr}" if constructor else None
        candidates = tuple(f"{item}.{node.attr}" for item in alternatives)
        display = f"{constructor_raw}(...).{node.attr}" if constructor_raw else None
        return display, candidate, status, candidates
    # A literal getattr attribute can identify a catalog candidate, but the
    # dynamic dispatch itself remains explicitly unresolved.
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and len(node.args) >= 2
        and isinstance(node.args[1], ast.Constant)
        and isinstance(node.args[1].value, str)
    ):
        receiver_raw, receiver, _, alternatives = _resolve_callee(node.args[0], scope)
        attribute = node.args[1].value
        candidate = f"{receiver}.{attribute}" if receiver else None
        candidates = tuple(f"{item}.{attribute}" for item in alternatives)
        return f"getattr({receiver_raw or '?'},{attribute!r})", candidate, ResolutionStatus.UNRESOLVED_DYNAMIC, candidates
    return None, None, ResolutionStatus.UNRESOLVED_DYNAMIC, ()


def _static_value(node: ast.AST | None, depth: int = 0) -> dict[str, Any]:
    if node is None:
        return {"status": "not_provided"}
    if depth > 3:
        return {"status": "unresolved", "expression_type": type(node).__name__}
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float, bool, type(None))):
        value = node.value
        if isinstance(value, str) and len(value) > 512:
            return {"status": "literal_truncated", "value": value[:512], "original_length": len(value)}
        return {"status": "literal", "value": value}
    if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) <= 16:
        return {"status": "literal_collection", "items": [_static_value(item, depth + 1) for item in node.elts]}
    return {"status": "unresolved", "expression_type": type(node).__name__}


def _argument(node: ast.Call, position: int | None, keyword: str | None) -> ast.AST | None:
    if keyword:
        for item in node.keywords:
            if item.arg == keyword:
                return item.value
    if position is not None and len(node.args) > position:
        return node.args[position]
    return None


def _target_summary(node: ast.AST | None, spec: APISpec) -> dict[str, Any]:
    value = _static_value(node)
    if value.get("status") != "literal" and value.get("status") != "literal_collection":
        return value
    if spec.operation_type in {OperationType.NETWORK_SEND, OperationType.NETWORK_RECEIVE}:
        literal = value.get("value")
        if isinstance(literal, str):
            try:
                parsed = urlsplit(literal)
                hostname = parsed.hostname or ""
                netloc = hostname
                if parsed.port is not None:
                    netloc = f"{hostname}:{parsed.port}"
                redacted = urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
                return {"status": "literal", "value": redacted, "userinfo_query_fragment_removed": redacted != literal}
            except ValueError:
                return {"status": "unresolved", "expression_type": "invalid_url_literal"}
    if spec.operation_type == OperationType.PROCESS_EXEC:
        executable: Any = None
        if value.get("status") == "literal" and isinstance(value.get("value"), str):
            try:
                tokens = shlex.split(value["value"], posix=True)
            except ValueError:
                tokens = []
            executable = tokens[0] if tokens else None
        elif value.get("status") == "literal_collection":
            items = value.get("items") or []
            if items and items[0].get("status") == "literal":
                executable = items[0].get("value")
        return {"status": "literal" if executable is not None else "unresolved", "value": executable, "arguments_exported": False}
    return value


def _path_receiver_argument(node: ast.Call, symbol: str) -> ast.AST | None:
    if symbol.startswith("pathlib.Path.") and isinstance(node.func, ast.Attribute):
        receiver = node.func.value
        if isinstance(receiver, ast.Call):
            return _argument(receiver, 0, None)
    return None


def _open_specs(node: ast.Call) -> list[tuple[OperationType, dict[str, Any]]]:
    mode_node = _argument(node, 1, "mode")
    mode = _static_value(mode_node)
    if mode_node is None:
        return [(OperationType.FILE_READ, {"mode": {"status": "default", "value": "r"}})]
    if mode.get("status") != "literal" or not isinstance(mode.get("value"), str):
        return [
            (OperationType.FILE_READ, {"mode": mode, "direction_status": "possible"}),
            (OperationType.FILE_WRITE, {"mode": mode, "direction_status": "possible"}),
        ]
    value = str(mode["value"])
    output: list[tuple[OperationType, dict[str, Any]]] = []
    if "r" in value or "+" in value:
        output.append((OperationType.FILE_READ, {"mode": mode}))
    if any(flag in value for flag in "wax") or "+" in value:
        output.append((OperationType.FILE_WRITE, {"mode": mode}))
    return output or [(OperationType.FILE_READ, {"mode": mode, "direction_status": "unrecognized"})]


def _operation_rows_for_call(
    *,
    node: ast.Call,
    scope: Scope,
    case_id: str,
    relative_path: str,
    file_sha256: str,
    ast_entity_id: str,
) -> list[dict[str, Any]]:
    raw, resolved, resolution, alternatives = _resolve_callee(node.func, scope)
    candidate_symbol = resolved if resolved in API_CATALOG else None
    if candidate_symbol is None:
        candidate_symbol = next((item for item in alternatives if item in API_CATALOG), None)
    if candidate_symbol is None and raw:
        direct = f"builtins.{raw}" if raw in BUILTIN_CATALOG_NAMES else raw
        if direct in API_CATALOG:
            candidate_symbol = direct
    if candidate_symbol is None:
        return []
    spec = API_CATALOG[candidate_symbol]
    variants: list[tuple[OperationType, dict[str, Any]]]
    if candidate_symbol == "builtins.open":
        variants = _open_specs(node)
    else:
        variants = [(spec.operation_type, {})]
    target_node = _argument(node, spec.target_argument, spec.target_keyword)
    if target_node is None:
        target_node = _path_receiver_argument(node, candidate_symbol)
    target = _target_summary(target_node, spec)
    line_start = int(node.lineno)
    line_end = int(node.end_lineno or node.lineno)
    column_start = int(node.col_offset)
    column_end = int(node.end_col_offset) if node.end_col_offset is not None else None
    evidence_ref = f"p1:file-sha256:{file_sha256}:L{line_start}-L{line_end}"
    rows: list[dict[str, Any]] = []
    for operation_type, extra in variants:
        if resolution != ResolutionStatus.RESOLVED:
            analysis_status = AnalysisStatus.POSSIBLE_BUT_UNRESOLVED
        elif spec.approximate:
            analysis_status = AnalysisStatus.APPROXIMATE_CATEGORY
        else:
            analysis_status = AnalysisStatus.STATICALLY_RESOLVED
        summary = {
            "target": target,
            "target_semantics": spec.target_keyword or ("path" if candidate_symbol.startswith("pathlib.Path.") else "not_applicable"),
            "non_target_arguments_exported": False,
            **extra,
        }
        operation_id = versioned_stable_id(
            MG2A_SCHEMA_VERSION,
            "operation",
            case_id=case_id,
            relative_path=relative_path,
            ast_entity_id=ast_entity_id,
            operation_type=operation_type.value,
            resolved_api_symbol=candidate_symbol,
        )
        rows.append(
            {
                "operation_id": operation_id,
                "case_id": case_id,
                "relative_path": relative_path,
                "ast_entity_id": ast_entity_id,
                "operation_type": operation_type.value,
                "callee_symbol": raw,
                "resolved_api_symbol": candidate_symbol,
                "resolution_status": resolution.value,
                "line_start": line_start,
                "line_end": line_end,
                "column_start": column_start,
                "column_end": column_end,
                "argument_summary": canonical_json(summary),
                "evidence_ref": evidence_ref,
                "catalog_version": MG2A_CATALOG_VERSION,
                "analysis_status": analysis_status.value,
            }
        )
    return rows


class _OperationVisitor(ast.NodeVisitor):
    def __init__(self, *, case_id: str, relative_path: str, file_sha256: str, call_ids: dict[tuple[int, int, int, int | None], str]) -> None:
        self.case_id = case_id
        self.relative_path = relative_path
        self.file_sha256 = file_sha256
        self.call_ids = call_ids
        self.scope: Scope | None = None
        self.rows: list[dict[str, Any]] = []
        self.callsite_count = 0
        self.candidate_call_count = 0
        self.missing_mg1_call_entity_count = 0

    def _visit_scope_body(self, node: ast.AST, body: Iterable[ast.AST]) -> None:
        previous = self.scope
        self.scope = _scope_for(node, previous)
        for item in body:
            self.visit(item)
        self.scope = previous

    def visit_Module(self, node: ast.Module) -> None:
        self._visit_scope_body(node, node.body)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        # Decorators, defaults, and annotations are evaluated outside the new
        # function-local scope.
        for item in node.decorator_list:
            self.visit(item)
        for item in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            if item.annotation:
                self.visit(item.annotation)
        if node.args.vararg and node.args.vararg.annotation:
            self.visit(node.args.vararg.annotation)
        if node.args.kwarg and node.args.kwarg.annotation:
            self.visit(node.args.kwarg.annotation)
        for item in (*node.args.defaults, *(value for value in node.args.kw_defaults if value is not None)):
            self.visit(item)
        if node.returns:
            self.visit(node.returns)
        self._visit_scope_body(node, node.body)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for item in (*node.args.defaults, *(value for value in node.args.kw_defaults if value is not None)):
            self.visit(item)
        self._visit_scope_body(node, (node.body,))

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for item in (*node.decorator_list, *node.bases, *(keyword.value for keyword in node.keywords)):
            self.visit(item)
        self._visit_scope_body(node, node.body)

    def visit_Call(self, node: ast.Call) -> None:
        assert self.scope is not None
        self.callsite_count += 1
        key = (int(node.lineno), int(node.end_lineno or node.lineno), int(node.col_offset), int(node.end_col_offset) if node.end_col_offset is not None else None)
        ast_entity_id = self.call_ids.get(key)
        provisional = _operation_rows_for_call(
            node=node,
            scope=self.scope,
            case_id=self.case_id,
            relative_path=self.relative_path,
            file_sha256=self.file_sha256,
            ast_entity_id=ast_entity_id or "missing",
        )
        if provisional:
            self.candidate_call_count += 1
            if ast_entity_id is None:
                self.missing_mg1_call_entity_count += 1
            else:
                self.rows.extend(provisional)
        self.generic_visit(node)


def extract_operations_from_source(
    *,
    case_id: str,
    relative_path: str,
    file_sha256: str,
    text: str,
    call_ids: dict[tuple[int, int, int, int | None], str],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    tree = ast.parse(text, filename=relative_path, type_comments=True)
    visitor = _OperationVisitor(
        case_id=case_id,
        relative_path=relative_path,
        file_sha256=file_sha256,
        call_ids=call_ids,
    )
    visitor.visit(tree)
    visitor.rows.sort(key=lambda row: (row["line_start"], row["column_start"], row["operation_type"], row["operation_id"]))
    return visitor.rows, {
        "callsite_count": visitor.callsite_count,
        "catalog_candidate_call_count": visitor.candidate_call_count,
        "missing_mg1_call_entity_count": visitor.missing_mg1_call_entity_count,
    }
