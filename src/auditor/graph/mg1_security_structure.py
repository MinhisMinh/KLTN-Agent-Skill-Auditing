"""Inert multilingual argument, target, binding, and reference extraction.

This extension records syntax facts only.  It never executes, imports, sources,
or compiles analyzed content and never emits behavior, dataflow, or risk edges.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Iterable

from .mg1_references import reference_kind
from .mg1_security_contracts import SCHEMA_VERSION
from .mg1_targets import bounded_value, classify_literal


def _id(record_type: str, **parts: Any) -> str:
    payload = json.dumps([SCHEMA_VERSION, record_type, sorted(parts.items())], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _flags(values: Iterable[str]) -> str:
    return json.dumps(sorted(set(values)), separators=(",", ":"))


def argument_fact_id_v2(*, case_id: str, relative_path: str, callsite_id: str,
                        occurrence: str, loc: "Location") -> str:
    return _id("argument", case_id=case_id, path=relative_path, callsite=callsite_id,
               occurrence=occurrence, line_start=loc.line_start, line_end=loc.line_end,
               column_start=loc.column_start, column_end=loc.column_end)


def binding_fact_id_v2(*, case_id: str, relative_path: str, entity_id: str, name: str,
                       kind: str, origin: str, shadowed: bool,
                       imported_from: str | None) -> str:
    return _id("binding", case_id=case_id, path=relative_path, entity=entity_id,
               name=name, kind=kind, origin=origin, shadowed=shadowed,
               imported_from=imported_from)


@dataclass(frozen=True)
class Location:
    line_start: int
    line_end: int
    column_start: int | None
    column_end: int | None


class FactSink:
    def __init__(self, case_id: str, relative_path: str, language_id: str, file_sha256: str,
                 structural_lookup: dict[tuple[Any, ...], tuple[str, str | None]] | None = None) -> None:
        self.case_id = case_id
        self.relative_path = relative_path
        self.language_id = language_id
        self.file_sha256 = file_sha256
        self.structural_lookup = structural_lookup or {}
        self.arguments: list[dict[str, Any]] = []
        self.targets: list[dict[str, Any]] = []
        self.bindings: list[dict[str, Any]] = []
        self.references: list[dict[str, Any]] = []

    def entity_id(self, loc: Location, native_kind: str) -> str:
        matched = self.structural_lookup.get(self.structural_key(loc, native_kind))
        if matched is not None:
            return matched[0]
        return _id("ast_entity", case_id=self.case_id, path=self.relative_path, sha256=self.file_sha256,
                   native=native_kind, line_start=loc.line_start, line_end=loc.line_end,
                   column_start=loc.column_start, column_end=loc.column_end)

    def callsite_id(self, loc: Location, symbol: str | None, native_kind: str) -> str:
        matched = self.structural_lookup.get(self.structural_key(loc, native_kind))
        if matched is not None and matched[1] is not None:
            return matched[1]
        return _id("callsite", case_id=self.case_id, path=self.relative_path, sha256=self.file_sha256,
                   native=native_kind, line_start=loc.line_start, line_end=loc.line_end,
                   column_start=loc.column_start, column_end=loc.column_end)

    @staticmethod
    def structural_key(loc: Location, native_kind: str) -> tuple[Any, ...]:
        return (native_kind, loc.line_start, loc.line_end, loc.column_start, loc.column_end)

    def common(self, loc: Location, *, ast_entity_id: str | None, callsite_id: str | None,
               resolution: str, uncertainty: Iterable[str]) -> dict[str, Any]:
        return {
            "case_id": self.case_id, "relative_path": self.relative_path,
            "ast_entity_id": ast_entity_id, "callsite_id": callsite_id,
            "language_id": self.language_id, "line_start": loc.line_start,
            "line_end": loc.line_end, "column_start": loc.column_start,
            "column_end": loc.column_end,
            "evidence_ref": f"file-sha256:{self.file_sha256}:L{loc.line_start}-L{loc.line_end}",
            "resolution_status": resolution, "uncertainty_flags": _flags(uncertainty),
            "schema_version": SCHEMA_VERSION,
        }

    def argument(self, loc: Location, *, entity: str, callsite: str, index: int | None,
                 name: str | None, role: str, occurrence: str, value_kind: str, value_type: str,
                 value: str | None, resolution: str, uncertainty: Iterable[str], callee: str = "") -> str:
        normalized, redaction = bounded_value(value, context=name or callee) if value is not None else (None, [])
        all_flags = [*uncertainty, *redaction]
        fact_id = argument_fact_id_v2(case_id=self.case_id, relative_path=self.relative_path,
                                      callsite_id=callsite, occurrence=occurrence, loc=loc)
        row = {"argument_fact_id": fact_id, **self.common(loc, ast_entity_id=entity, callsite_id=callsite,
               resolution=resolution, uncertainty=all_flags), "argument_index": index,
               "argument_name": name, "argument_role": role, "syntactic_occurrence": occurrence,
               "value_kind": value_kind,
               "value_type": value_type, "normalized_value": normalized}
        self.arguments.append(row)
        if value_kind == "VARIABLE" and normalized:
            self.target(loc, entity=entity, callsite=callsite, target_type="VARIABLE_REFERENCE",
                        value_kind=value_kind, value=normalized, source_argument=fact_id,
                        resolution="UNRESOLVED", uncertainty=[*all_flags, "BINDING_ORIGIN_REQUIRES_JOIN"])
        if value_kind == "LITERAL" and normalized is not None:
            for target_type, target_value in classify_literal(normalized, callee=callee, argument_name=name or ""):
                self.target(loc, entity=entity, callsite=callsite, target_type=target_type,
                            value_kind=value_kind, value=target_value, source_argument=fact_id,
                            resolution="RESOLVED_LITERAL", uncertainty=all_flags)
            kind = reference_kind(normalized)
            if kind:
                self.reference(loc, entity=entity, callsite=callsite, relation="REFERENCES",
                               kind=kind, value_kind="LITERAL", value=normalized,
                               resolution="RESOLVED_LITERAL", uncertainty=all_flags)
        return fact_id

    def target(self, loc: Location, *, entity: str | None, callsite: str | None, target_type: str,
               value_kind: str, value: str | None, source_argument: str | None,
               resolution: str, uncertainty: Iterable[str]) -> None:
        normalized, redaction = bounded_value(value or "", context=target_type) if value is not None else (None, [])
        fact_id = _id("target", case_id=self.case_id, path=self.relative_path, entity=entity,
                      callsite=callsite, target_type=target_type, value_kind=value_kind, value=normalized,
                      source_argument=source_argument)
        self.targets.append({"target_fact_id": fact_id, **self.common(loc, ast_entity_id=entity,
            callsite_id=callsite, resolution=resolution, uncertainty=[*uncertainty, *redaction]),
            "target_type": target_type, "value_kind": value_kind, "normalized_value": normalized,
            "source_argument_fact_id": source_argument})

    def binding(self, loc: Location, *, entity: str, name: str, kind: str, origin: str,
                shadowed: bool = False, imported_from: str | None = None,
                resolution: str = "RESOLVED_BINDING", uncertainty: Iterable[str] = ()) -> None:
        safe_name, flags = bounded_value(name)
        if not safe_name:
            return
        fact_id = binding_fact_id_v2(case_id=self.case_id, relative_path=self.relative_path,
                                     entity_id=entity, name=safe_name, kind=kind, origin=origin,
                                     shadowed=shadowed, imported_from=imported_from)
        row = {"binding_fact_id": fact_id, **self.common(loc, ast_entity_id=entity,
            callsite_id=None, resolution=resolution, uncertainty=[*uncertainty, *flags]),
            "binding_name": safe_name, "binding_kind": kind, "origin": origin,
            "shadowed": shadowed, "imported_from": imported_from}
        existing = next((item for item in self.bindings if item["binding_fact_id"] == fact_id), None)
        if existing is not None:
            if existing != row:
                raise ValueError("non-identical binding rows share a deterministic ID")
            return
        self.bindings.append(row)

    def reference(self, loc: Location, *, entity: str | None, callsite: str | None,
                  relation: str, kind: str, value_kind: str, value: str | None,
                  resolution: str, uncertainty: Iterable[str]) -> None:
        normalized, flags = bounded_value(value or "", context=kind) if value is not None else (None, [])
        fact_id = _id("reference", case_id=self.case_id, path=self.relative_path, entity=entity,
                      callsite=callsite, relation=relation, kind=kind, value_kind=value_kind, value=normalized)
        if any(row["reference_fact_id"] == fact_id for row in self.references):
            return
        self.references.append({"reference_fact_id": fact_id, **self.common(loc, ast_entity_id=entity,
            callsite_id=callsite, resolution=resolution, uncertainty=[*uncertainty, *flags]),
            "relation_type": relation, "reference_kind": kind, "value_kind": value_kind,
            "normalized_value": normalized})


def _py_loc(node: ast.AST) -> Location:
    start = int(getattr(node, "lineno", 1)); end = int(getattr(node, "end_lineno", start) or start)
    return Location(start, end, getattr(node, "col_offset", None), getattr(node, "end_col_offset", None))


def _py_dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr); node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id); return ".".join(reversed(parts))
    return None


def _py_value(node: ast.AST) -> tuple[str, str, str | None, list[str]]:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (str, int, float, bool)) or node.value is None:
            return "LITERAL", type(node.value).__name__, str(node.value) if node.value is not None else "null", []
        return "UNKNOWN", type(node.value).__name__, None, ["UNSUPPORTED_CONSTANT"]
    if isinstance(node, ast.Name): return "VARIABLE", "Name", node.id, ["BINDING_REQUIRES_JOIN"]
    if isinstance(node, ast.Attribute):
        dotted = _py_dotted(node)
        return ("VARIABLE", "Attribute", dotted, ["ATTRIBUTE_RUNTIME_VALUE_UNRESOLVED"]) if dotted else ("EXPRESSION", "Attribute", None, ["DYNAMIC_ATTRIBUTE"])
    if isinstance(node, ast.Starred):
        kind, typ, value, flags = _py_value(node.value)
        return kind, f"Starred[{typ}]", value, [*flags, "STARRED_ARGUMENT"]
    if isinstance(node, ast.JoinedStr): return "EXPRESSION", "f-string", None, ["DYNAMIC_F_STRING"]
    if isinstance(node, (ast.List, ast.Tuple)):
        values = [_py_value(item) for item in node.elts]
        if all(item[0] == "LITERAL" for item in values):
            return "LITERAL", type(node).__name__, json.dumps([item[2] for item in values]), ["COMPOSITE_LITERAL"]
        return "EXPRESSION", type(node).__name__, None, ["DYNAMIC_COLLECTION"]
    if isinstance(node, ast.Call): return "EXPRESSION", "Call", _py_dotted(node.func), ["NESTED_CALL_RESULT"]
    return "EXPRESSION", type(node).__name__, None, ["DYNAMIC_EXPRESSION"]


def _py_bound_names(target: ast.AST) -> list[ast.Name]:
    """Return only names actually bound by an assignment target pattern."""
    if isinstance(target, ast.Name) and isinstance(target.ctx, ast.Store):
        return [target]
    if isinstance(target, ast.Starred):
        return _py_bound_names(target.value)
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for element in target.elts for name in _py_bound_names(element)]
    # Attribute and subscript stores mutate an object; calls nested inside those
    # targets (including keyword expressions) do not declare local variables.
    return []


def _extract_python(data: bytes, sink: FactSink) -> None:
    tree = ast.parse(data.decode("utf-8"), type_comments=True)
    imported: set[str] = set()
    for node in ast.walk(tree):
        loc = _py_loc(node); entity = sink.entity_id(loc, type(node).__name__)
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]; imported.add(local)
                sink.binding(loc, entity=entity, name=local, kind="IMPORTED_SYMBOL", origin="import", imported_from=alias.name)
                sink.reference(loc, entity=entity, callsite=None, relation="IMPORTS", kind="MODULE",
                               value_kind="LITERAL", value=alias.name, resolution="RESOLVED_LITERAL", uncertainty=())
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            sink.reference(loc, entity=entity, callsite=None, relation="IMPORTS", kind="MODULE",
                           value_kind="LITERAL", value=module, resolution="RESOLVED_LITERAL", uncertainty=())
            for alias in node.names:
                local = alias.asname or alias.name; imported.add(local)
                sink.binding(loc, entity=entity, name=local, kind="IMPORTED_SYMBOL", origin="from_import", imported_from=module)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
            if node.args.vararg: args.append(node.args.vararg)
            if node.args.kwarg: args.append(node.args.kwarg)
            for arg in args:
                sink.binding(_py_loc(arg), entity=sink.entity_id(_py_loc(arg), "arg"), name=arg.arg,
                             kind="FUNCTION_PARAMETER", origin="parameter", shadowed=arg.arg in imported)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for name_node in _py_bound_names(target):
                    name_loc = _py_loc(name_node)
                    sink.binding(name_loc, entity=sink.entity_id(name_loc, type(name_node).__name__),
                                 name=name_node.id, kind="LOCAL_VARIABLE", origin="assignment",
                                 shadowed=name_node.id in imported)
        elif isinstance(node, ast.Call):
            callee = _py_dotted(node.func) or ""
            callsite = sink.callsite_id(loc, callee or None, "Call")
            for index, arg in enumerate(node.args):
                kind, typ, value, flags = _py_value(arg)
                sink.argument(_py_loc(arg), entity=entity, callsite=callsite, index=index, name=None,
                              role="POSITIONAL", occurrence=f"positional[{index}]",
                              value_kind=kind, value_type=typ, value=value,
                              resolution="RESOLVED_LITERAL" if kind == "LITERAL" else "UNRESOLVED",
                              uncertainty=flags, callee=callee)
            for keyword_index, kw in enumerate(node.keywords):
                kind, typ, value, flags = _py_value(kw.value)
                name = kw.arg
                if name is None: flags.append("DOUBLE_STARRED_ARGUMENT")
                sink.argument(_py_loc(kw.value), entity=entity, callsite=callsite, index=None, name=name,
                              role="KEYWORD" if name else "KEYWORD_EXPANSION",
                              occurrence=f"keyword[{keyword_index}]", value_kind=kind,
                              value_type=typ, value=value, resolution="RESOLVED_LITERAL" if kind == "LITERAL" else "UNRESOLVED",
                              uncertainty=flags, callee=callee)


def _ts_parser(language_id: str):
    from tree_sitter import Language, Parser
    if language_id == "shell":
        import tree_sitter_bash as grammar
        return Parser(Language(grammar.language()))
    if language_id == "javascript":
        import tree_sitter_javascript as grammar
        return Parser(Language(grammar.language()))
    import tree_sitter_typescript as grammar
    factory = grammar.language_tsx if language_id == "tsx" else grammar.language_typescript
    return Parser(Language(factory()))


def _node_loc(node: Any) -> Location:
    sr, sc = node.start_point; er, ec = node.end_point
    return Location(sr + 1, max(sr + 1, er + (0 if ec == 0 and er > sr else 1)), sc, ec)


def _text(node: Any | None, data: bytes, limit: int = 512) -> str | None:
    if node is None or node.end_byte - node.start_byte > limit: return None
    try: return data[node.start_byte:node.end_byte].decode("utf-8")
    except UnicodeDecodeError: return None


def _literal_node(node: Any, data: bytes) -> tuple[str, str, str | None, list[str]]:
    raw = _text(node, data)
    if node.type in {"string", "string_fragment"} and raw is not None:
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {'"', "'", "`"}: raw = raw[1:-1]
        return "LITERAL", "string", raw, []
    if node.type in {"number", "true", "false", "null", "undefined"}: return "LITERAL", node.type, raw, []
    if node.type in {"identifier", "shorthand_property_identifier"}: return "VARIABLE", node.type, raw, ["BINDING_REQUIRES_JOIN"]
    if node.type == "template_string": return "EXPRESSION", node.type, None, ["DYNAMIC_TEMPLATE"]
    if node.type in {"array", "object"}: return "EXPRESSION", node.type, None, ["COMPOSITE_EXPRESSION"]
    return "EXPRESSION", node.type, None, ["DYNAMIC_EXPRESSION"]


def _js_callee(node: Any, data: bytes) -> str | None:
    target = node.child_by_field_name("function") or node.child_by_field_name("constructor")
    raw = _text(target, data, 256)
    return raw if raw and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$.\[\]'\"]*", raw) else None


def _extract_js(data: bytes, sink: FactSink) -> None:
    tree = _ts_parser(sink.language_id).parse(data)
    if tree.root_node.has_error: raise SyntaxError("TreeSitterSyntaxError")
    imported: set[str] = set(); locals_seen: set[str] = set()
    stack = [tree.root_node]
    nodes: list[Any] = []
    while stack:
        node = stack.pop(); nodes.append(node); stack.extend(reversed(node.named_children))
    for node in nodes:
        loc = _node_loc(node); entity = sink.entity_id(loc, node.type)
        if node.type == "import_statement":
            source = _text(node.child_by_field_name("source"), data)
            if source and source[:1] in {'"', "'"}: source = source[1:-1]
            if source:
                sink.reference(loc, entity=entity, callsite=None, relation="IMPORTS", kind="MODULE",
                               value_kind="LITERAL", value=source, resolution="RESOLVED_LITERAL", uncertainty=())
            import_stack = list(reversed(node.named_children))
            while import_stack:
                candidate = import_stack.pop(); import_stack.extend(reversed(candidate.named_children))
                if candidate.type == "identifier":
                    name = _text(candidate, data, 256)
                    if name and name not in {"from", "type"}:
                        imported.add(name); sink.binding(_node_loc(candidate), entity=sink.entity_id(_node_loc(candidate), candidate.type),
                            name=name, kind="IMPORTED_SYMBOL", origin="import", imported_from=source)
        elif node.type in {"function_declaration", "function_expression", "arrow_function", "method_definition"}:
            params = node.child_by_field_name("parameters")
            if params:
                for candidate in params.named_children:
                    for ident in [candidate, *candidate.named_children]:
                        if ident.type == "identifier":
                            name = _text(ident, data, 256)
                            if name: locals_seen.add(name); sink.binding(_node_loc(ident), entity=sink.entity_id(_node_loc(ident), ident.type),
                                name=name, kind="FUNCTION_PARAMETER", origin="parameter", shadowed=name in imported)
        elif node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            for ident in ([name_node] if name_node is not None else []) + (list(name_node.named_children) if name_node is not None else []):
                if ident.type == "identifier":
                    name = _text(ident, data, 256)
                    if name: locals_seen.add(name); sink.binding(_node_loc(ident), entity=sink.entity_id(_node_loc(ident), ident.type),
                        name=name, kind="LOCAL_VARIABLE", origin="declaration", shadowed=name in imported)
        elif node.type in {"call_expression", "new_expression"}:
            callee = _js_callee(node, data) or ""
            callsite = sink.callsite_id(loc, callee or None, node.type)
            target_node = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            if target_node is not None and target_node.type in {"member_expression", "optional_member_expression"}:
                receiver = target_node.child_by_field_name("object")
                if receiver is not None:
                    kind, typ, value, flags = _literal_node(receiver, data)
                    sink.argument(_node_loc(receiver), entity=entity, callsite=callsite, index=None,
                                  name=None, role="RECEIVER", occurrence="receiver",
                                  value_kind=kind, value_type=typ,
                                  value=value, resolution="RESOLVED_LITERAL" if kind == "LITERAL" else "UNRESOLVED",
                                  uncertainty=flags, callee=callee)
            arguments = node.child_by_field_name("arguments")
            if arguments:
                for index, arg in enumerate(arguments.named_children):
                    kind, typ, value, flags = _literal_node(arg, data)
                    sink.argument(_node_loc(arg), entity=entity, callsite=callsite, index=index, name=None,
                                  role="POSITIONAL", occurrence=f"argument[{index}]",
                                  value_kind=kind, value_type=typ, value=value,
                                  resolution="RESOLVED_LITERAL" if kind == "LITERAL" else "UNRESOLVED",
                                  uncertainty=flags, callee=callee)


def _extract_shell(data: bytes, sink: FactSink) -> None:
    tree = _ts_parser("shell").parse(data)
    if tree.root_node.has_error: raise SyntaxError("TreeSitterSyntaxError")
    stack = [tree.root_node]
    while stack:
        node = stack.pop(); stack.extend(reversed(node.named_children))
        loc = _node_loc(node); entity = sink.entity_id(loc, node.type)
        if node.type in {"variable_assignment", "environment_variable_assignment"}:
            name_node = node.child_by_field_name("name"); name = _text(name_node, data, 256)
            if name:
                origin = "environment_assignment" if node.type == "environment_variable_assignment" else "local_assignment"
                sink.binding(loc, entity=entity, name=name, kind="ENVIRONMENT_VARIABLE" if "environment" in node.type else "LOCAL_VARIABLE", origin=origin)
        elif node.type in {"simple_expansion", "expansion"}:
            name = _text(node.child_by_field_name("name"), data, 256)
            if name:
                sink.target(loc, entity=entity, callsite=None, target_type="VARIABLE_REFERENCE", value_kind="VARIABLE",
                            value=name, source_argument=None, resolution="UNRESOLVED", uncertainty=["SHELL_SCOPE_UNKNOWN"])
        elif node.type == "command":
            children = list(node.named_children)
            if not children: continue
            name_node = node.child_by_field_name("name") or children[0]
            if name_node.type == "command_name" and name_node.named_children: name_node = name_node.named_children[0]
            command = _text(name_node, data, 256)
            callsite = sink.callsite_id(loc, command, "command")
            arg_index = 0; wrapper_seen = False; pending_option_value = False
            for child in children:
                if child.start_byte == name_node.start_byte and child.end_byte == name_node.end_byte: continue
                raw = _text(child, data)
                if raw is None: continue
                kind = "VARIABLE" if child.type in {"simple_expansion", "expansion"} or raw.startswith("$") else "EXPRESSION" if child.type in {"command_substitution", "process_substitution"} else "LITERAL"
                flags = ["COMMAND_SUBSTITUTION"] if child.type == "command_substitution" else []
                role = "OPTION_FLAG" if raw.startswith("-") else "OPTION_VALUE" if pending_option_value else "POSITIONAL"
                sink.argument(_node_loc(child), entity=entity, callsite=callsite, index=arg_index, name=None,
                              role=role, occurrence=f"token[{arg_index}]", value_kind=kind,
                              value_type=child.type, value=raw if kind != "EXPRESSION" else None,
                              resolution="RESOLVED_LITERAL" if kind == "LITERAL" else "UNRESOLVED", uncertainty=flags, callee=command or "")
                if command in {"command", "env", "nohup"} and not raw.startswith("-") and not wrapper_seen:
                    wrapper_seen = True
                    sink.reference(_node_loc(child), entity=entity, callsite=callsite, relation="WRAPS_COMMAND",
                                   kind="EXECUTABLE", value_kind=kind, value=raw,
                                   resolution="RESOLVED_LITERAL" if kind == "LITERAL" else "UNRESOLVED", uncertainty=flags)
                pending_option_value = raw.startswith("-") and "=" not in raw
                arg_index += 1
        elif node.type in {"file_redirect", "heredoc_redirect"}:
            operator = next((child.type for child in node.children if child.type in {">", ">>", "<", "<<", "<<<", "<>"}), None)
            target_node = next((child for child in reversed(node.named_children) if child.type not in {"file_descriptor"}), None)
            if target_node is not None and operator not in {"<<", "<<<"}:
                raw = _text(target_node, data); kind = "VARIABLE" if raw and raw.startswith("$") else "LITERAL" if raw else "UNKNOWN"
                callsite = sink.callsite_id(loc, operator, node.type)
                sink.argument(_node_loc(target_node), entity=entity, callsite=callsite, index=0, name=None,
                              role="REDIRECTION_TARGET", occurrence="redirection_target[0]",
                              value_kind=kind, value_type=target_node.type, value=raw,
                              resolution="RESOLVED_LITERAL" if kind == "LITERAL" else "UNRESOLVED",
                              uncertainty=["REDIRECTION_DIRECTION_ONLY"], callee=operator or "")
        elif node.type == "pipeline":
            commands = [child for child in node.named_children if child.type in {"command", "redirected_statement", "command_substitution"}]
            if len(commands) >= 2:
                value = "|".join((_text(item, data, 128) or item.type) for item in commands[:8])
                sink.reference(loc, entity=entity, callsite=None, relation="PIPELINE_RELATION",
                               kind="SHELL_PIPELINE", value_kind="EXPRESSION", value=value,
                               resolution="PARTIAL", uncertainty=["PIPELINE_RUNTIME_UNRESOLVED"])


def _config_walk(value: Any, sink: FactSink, prefix: tuple[str, ...] = (),
                 locations: dict[str, list[Location]] | None = None) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            path = (*prefix, str(key)); name = ".".join(path)[:512]
            candidates = (locations or {}).get(name, [])
            loc = candidates.pop(0) if candidates else Location(1, 1, None, None)
            uncertainty = [] if loc.column_start is not None else ["FILE_LEVEL_SPAN_ONLY"]
            resolution = "RESOLVED_BINDING" if not uncertainty else "PARTIAL"
            entity = sink.entity_id(loc, f"config:{name}")
            sink.binding(loc, entity=entity, name=name, kind="CONFIG_KEY", origin=type(child).__name__,
                         resolution=resolution, uncertainty=uncertainty)
            _config_walk(child, sink, path, locations)
    elif isinstance(value, list):
        for index, child in enumerate(value): _config_walk(child, sink, (*prefix, f"[{index}]"), locations)


def _offset_location(text: str, start: int, end: int) -> Location:
    before = text[:start]; line = before.count("\n") + 1
    line_start = before.rfind("\n") + 1
    return Location(line, line, start - line_start, end - line_start)


def _json_locations(text: str, value: Any) -> dict[str, list[Location]]:
    output: dict[str, list[Location]] = {}
    cursor = 0
    def walk(item: Any, prefix: tuple[str, ...] = ()) -> None:
        nonlocal cursor
        if isinstance(item, dict):
            for key, child in item.items():
                name = ".".join((*prefix, str(key)))
                patterns = [json.dumps(str(key), ensure_ascii=False), json.dumps(str(key), ensure_ascii=True)]
                matches = [text.find(pattern, cursor) for pattern in patterns]
                matches = [position for position in matches if position >= 0]
                if matches:
                    position = min(matches); raw = next(pattern for pattern in patterns if text.startswith(pattern, position))
                    output.setdefault(name, []).append(_offset_location(text, position + 1, position + len(raw) - 1)); cursor = position + len(raw)
                walk(child, (*prefix, str(key)))
        elif isinstance(item, list):
            for index, child in enumerate(item): walk(child, (*prefix, f"[{index}]"))
    walk(value); return output


def _toml_locations(text: str) -> dict[str, list[Location]]:
    output: dict[str, list[Location]] = {}; table = ""
    table_re = re.compile(r"^\s*\[\[?([^\]]+)\]\]?\s*(?:#.*)?$")
    key_re = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=")
    for line_number, line in enumerate(text.splitlines(), 1):
        match = table_re.match(line)
        if match: table = match.group(1).strip(); continue
        match = key_re.match(line)
        if match:
            name = f"{table}.{match.group(1)}" if table else match.group(1)
            output.setdefault(name, []).append(Location(line_number, line_number, match.start(1), match.end(1)))
    return output


def _extract_yaml_config(text: str, sink: FactSink) -> None:
    import yaml
    from yaml.nodes import MappingNode, ScalarNode, SequenceNode
    documents = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    stack: list[tuple[Any, tuple[str, ...]]] = [(document, ()) for document in reversed(documents) if document is not None]
    while stack:
        node, prefix = stack.pop()
        if isinstance(node, MappingNode):
            for key_node, value_node in reversed(node.value):
                if not isinstance(key_node, ScalarNode): continue
                path = (*prefix, str(key_node.value)); name = ".".join(path)[:512]
                loc = Location(key_node.start_mark.line + 1, key_node.end_mark.line + 1,
                               key_node.start_mark.column, key_node.end_mark.column)
                entity = sink.entity_id(loc, f"config:{name}")
                sink.binding(loc, entity=entity, name=name, kind="CONFIG_KEY", origin=type(value_node).__name__,
                             resolution="RESOLVED_BINDING")
                stack.append((value_node, path))
        elif isinstance(node, SequenceNode):
            for index, child in reversed(list(enumerate(node.value))): stack.append((child, (*prefix, f"[{index}]")))


def _extract_config(data: bytes, sink: FactSink) -> None:
    text = data.decode("utf-8")
    if sink.language_id == "json":
        value = json.loads(text); _config_walk(value, sink, locations=_json_locations(text, value))
    elif sink.language_id == "toml":
        value = tomllib.loads(text); _config_walk(value, sink, locations=_toml_locations(text))
    else: _extract_yaml_config(text, sink)


def extract_security_structure(*, data: bytes, case_id: str, relative_path: str,
                               language_id: str, file_sha256: str,
                               structural_lookup: dict[tuple[Any, ...], tuple[str, str | None]] | None = None,
                               ) -> dict[str, list[dict[str, Any]]]:
    """Extract structural facts from trusted bytes without executing their content."""
    sink = FactSink(case_id, relative_path, language_id, file_sha256, structural_lookup)
    if language_id == "python": _extract_python(data, sink)
    elif language_id == "shell": _extract_shell(data, sink)
    elif language_id in {"javascript", "typescript", "tsx"}: _extract_js(data, sink)
    elif language_id in {"json", "yaml", "toml"}: _extract_config(data, sink)
    return {"arguments": sink.arguments, "targets": sink.targets,
            "bindings": sink.bindings, "references": sink.references}
