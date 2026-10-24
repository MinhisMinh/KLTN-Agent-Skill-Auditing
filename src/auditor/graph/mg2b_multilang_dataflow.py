"""Conservative, inert Shell/JavaScript/TypeScript intraprocedural dataflow.

Only Tree-sitter syntax and MG2A operation endpoints are consumed.  No input
program is imported, evaluated, compiled, or executed.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable

from .contracts import canonical_json, versioned_stable_id
from .mg2_dataflow import SINK_TYPES, SOURCE_TYPES
from .mg2b_multilang_contracts import (
    MG2B_MULTILANG_RULE_VERSION,
    MG2B_MULTILANG_SCHEMA_VERSION,
)


class MultilangAnalysisBudgetExceeded(RuntimeError):
    """Raised when a declared per-file analysis budget is exhausted."""


def _point(value: Any) -> tuple[int, int]:
    try:
        return int(value.row), int(value.column)
    except AttributeError:
        return int(value[0]), int(value[1])


def node_span(node: Any) -> tuple[int, int, int, int]:
    start_row, start_col = _point(node.start_point)
    end_row, end_col = _point(node.end_point)
    line_end = end_row if end_col == 0 and end_row > start_row else end_row + 1
    return start_row + 1, max(start_row + 1, line_end), start_col, end_col


def _text(node: Any | None, data: bytes, limit: int = 512) -> str | None:
    if node is None or node.end_byte - node.start_byte > limit:
        return None
    try:
        return data[node.start_byte : node.end_byte].decode("utf-8")
    except UnicodeDecodeError:
        return None


def _children(node: Any | None) -> list[Any]:
    return list(node.named_children) if node is not None else []


def _shell_variable_name(node: Any, data: bytes) -> str | None:
    direct = node.child_by_field_name("name")
    if direct is not None:
        return _text(direct, data, 128)
    stack = list(node.named_children)
    while stack:
        child = stack.pop(0)
        if child.type == "variable_name":
            return _text(child, data, 128)
        stack[0:0] = list(child.named_children)
    return None


@dataclass
class TaintValue:
    source_ids: set[str] = field(default_factory=set)
    steps: list[dict[str, Any]] = field(default_factory=list)
    evidence_refs: set[str] = field(default_factory=set)
    uncertain: bool = False
    limitations: set[str] = field(default_factory=set)

    def copy(self) -> "TaintValue":
        return TaintValue(
            set(self.source_ids), [dict(step) for step in self.steps],
            set(self.evidence_refs), self.uncertain, set(self.limitations),
        )

    @classmethod
    def combine(cls, values: Iterable["TaintValue"]) -> "TaintValue":
        result = cls()
        seen_steps: set[str] = set()
        for value in values:
            result.source_ids.update(value.source_ids)
            result.evidence_refs.update(value.evidence_refs)
            result.uncertain = result.uncertain or value.uncertain
            result.limitations.update(value.limitations)
            for step in value.steps:
                key = canonical_json(step)
                if key not in seen_steps:
                    result.steps.append(dict(step))
                    seen_steps.add(key)
        return result

    def signature(self) -> tuple[Any, ...]:
        return (
            tuple(sorted(self.source_ids)), self.uncertain,
            tuple(sorted(self.limitations)),
        )


def _step(
    node: Any, kind: str, data: bytes, symbol: str | None = None,
    uncertain: bool = False, source_ids: Iterable[str] = (),
) -> dict[str, Any]:
    line_start, line_end, column_start, column_end = node_span(node)
    return {
        "step_kind": kind,
        "symbol": symbol,
        "line_start": line_start,
        "line_end": line_end,
        "column_start": column_start,
        "column_end": column_end,
        "uncertain": uncertain,
        "source_operation_ids": sorted(set(source_ids)),
    }


class _BaseAnalyzer:
    analysis_method = "tree_sitter_intraprocedural_v2"

    def __init__(
        self, *, case_id: str, relative_path: str, language_id: str,
        file_sha256: str, data: bytes, operations: list[dict[str, Any]],
        max_statements: int, max_ast_nodes: int, max_propagation_depth: int,
        max_candidate_pairs: int,
    ) -> None:
        self.case_id = case_id
        self.relative_path = relative_path
        self.language_id = language_id
        self.file_sha256 = file_sha256
        self.data = data
        self.operations = operations
        self.operation_by_id = {str(row["operation_id"]): row for row in operations}
        self.operations_by_span: dict[tuple[int, int, int, int], list[dict[str, Any]]] = {}
        for row in operations:
            key = (
                int(row["line_start"]), int(row["line_end"]),
                int(row["column_start"] or 0), int(row["column_end"] or 0),
            )
            self.operations_by_span.setdefault(key, []).append(row)
        self.max_statements = max_statements
        self.max_ast_nodes = max_ast_nodes
        self.max_propagation_depth = max_propagation_depth
        self.max_candidate_pairs = max_candidate_pairs
        self.statement_count = 0
        self.ast_node_count = 0
        self.unsupported_construct_count = 0
        self.flows: dict[tuple[str, str, str], dict[str, Any]] = {}

    def tick_node(self, depth: int) -> None:
        self.ast_node_count += 1
        if self.ast_node_count > self.max_ast_nodes:
            raise MultilangAnalysisBudgetExceeded("max_ast_nodes")
        if depth > self.max_propagation_depth:
            raise MultilangAnalysisBudgetExceeded("max_propagation_depth")

    def tick_statement(self) -> None:
        self.statement_count += 1
        if self.statement_count > self.max_statements:
            raise MultilangAnalysisBudgetExceeded("max_statements_per_file")

    def ops(self, node: Any, types: set[str] | frozenset[str] | None = None) -> list[dict[str, Any]]:
        rows = self.operations_by_span.get(node_span(node), [])
        return rows if types is None else [row for row in rows if row["operation_type"] in types]

    def source_value(self, node: Any, operations: list[dict[str, Any]]) -> TaintValue:
        result = TaintValue()
        for operation in operations:
            operation_id = str(operation["operation_id"])
            result.source_ids.add(operation_id)
            result.evidence_refs.add(str(operation["evidence_ref"]))
            result.steps.append(_step(node, "SOURCE_OPERATION", self.data, operation["operation_type"], source_ids=(operation_id,)))
            if operation["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED":
                result.uncertain = True
                result.limitations.add("source_operation_unresolved")
        return result

    def evidence_ref(self, step: dict[str, Any]) -> str:
        return (
            f"mg2b-v2:file-sha256:{self.file_sha256}:"
            f"{step['step_kind']}:L{step['line_start']}-L{step['line_end']}"
        )

    def record(self, value: TaintValue, sink: dict[str, Any], kind: str, sink_node: Any) -> None:
        for source_id in sorted(value.source_ids):
            source = self.operation_by_id.get(source_id)
            if source is None:
                continue
            if not (
                source["case_id"] == sink["case_id"] == self.case_id
                and source["relative_path"] == sink["relative_path"] == self.relative_path
                and source["language_id"] == sink["language_id"] == self.language_id
            ):
                continue
            key = (source_id, str(sink["operation_id"]), kind)
            limitations = set(value.limitations)
            unresolved = value.uncertain
            for prefix, operation in (("source", source), ("sink", sink)):
                if operation["analysis_status"] == "POSSIBLE_BUT_UNRESOLVED":
                    unresolved = True
                    limitations.add(f"{prefix}_operation_unresolved")
                if operation["analysis_status"] == "APPROXIMATE_CATEGORY":
                    limitations.add(f"{prefix}_operation_category_approximate")
            if sink["operation_type"] == "DYNAMIC_EXEC":
                unresolved = True
                limitations.add("dynamic_execution_runtime_semantics")
            steps = []
            for item in value.steps:
                if source_id not in item.get("source_operation_ids", ()):
                    continue
                narrowed = dict(item)
                narrowed["source_operation_ids"] = [source_id]
                steps.append(narrowed)
            steps.append(_step(sink_node, "SINK_OPERATION", self.data, sink["operation_type"], unresolved, (source_id,)))
            for item in steps:
                value.evidence_refs.add(self.evidence_ref(item))
            status = "POSSIBLE_BUT_UNRESOLVED" if unresolved else "STATICALLY_SUPPORTED"
            flow_id = versioned_stable_id(
                MG2B_MULTILANG_SCHEMA_VERSION, "flow", case_id=self.case_id,
                relative_path=self.relative_path, language_id=self.language_id,
                source_operation_id=source_id, sink_operation_id=sink["operation_id"],
                flow_kind=kind,
            )
            row = {
                "flow_id": flow_id, "case_id": self.case_id,
                "relative_path": self.relative_path, "language_id": self.language_id,
                "source_operation_id": source_id,
                "sink_operation_id": str(sink["operation_id"]),
                "source_ast_entity_id": str(source["ast_entity_id"]),
                "sink_ast_entity_id": str(sink["ast_entity_id"]),
                "source_operation_type": str(source["operation_type"]),
                "sink_operation_type": str(sink["operation_type"]),
                "source_analysis_status": str(source["analysis_status"]),
                "sink_analysis_status": str(sink["analysis_status"]),
                "source_resolution_status": str(source["resolution_status"]),
                "sink_resolution_status": str(sink["resolution_status"]),
                "flow_status": status, "flow_kind": kind,
                "source_span": canonical_json(_operation_span(source)),
                "sink_span": canonical_json(_operation_span(sink)),
                "propagation_steps": canonical_json(steps),
                "evidence_refs": canonical_json(sorted(value.evidence_refs | {str(source["evidence_ref"]), str(sink["evidence_ref"])})),
                "limitations": canonical_json(sorted(limitations)),
                "analysis_method": self.analysis_method,
                "rule_version": MG2B_MULTILANG_RULE_VERSION,
                "schema_version": MG2B_MULTILANG_SCHEMA_VERSION,
            }
            existing = self.flows.get(key)
            if existing is None:
                if len(self.flows) >= self.max_candidate_pairs:
                    raise MultilangAnalysisBudgetExceeded("max_candidate_pairs_per_file")
                self.flows[key] = row
            elif existing["flow_status"] != "POSSIBLE_BUT_UNRESOLVED" and status == "POSSIBLE_BUT_UNRESOLVED":
                self.flows[key] = row

    @staticmethod
    def merge_envs(environments: Iterable[dict[str, TaintValue]], reason: str) -> dict[str, TaintValue]:
        items = list(environments)
        names = set().union(*(set(item) for item in items)) if items else set()
        merged: dict[str, TaintValue] = {}
        for name in names:
            values = [item[name] for item in items if name in item]
            result = TaintValue.combine(values)
            signatures = {item[name].signature() if name in item else None for item in items}
            if result.source_ids and len(signatures) > 1:
                result.uncertain = True
                result.limitations.add(reason)
            merged[name] = result
        return merged

    def result(self) -> tuple[list[dict[str, Any]], dict[str, int]]:
        return sorted(self.flows.values(), key=lambda row: row["flow_id"]), {
            "statement_count": self.statement_count,
            "ast_node_count": self.ast_node_count,
            "unsupported_construct_count": self.unsupported_construct_count,
        }


def _operation_span(operation: dict[str, Any]) -> dict[str, Any]:
    return {
        "relative_path": operation["relative_path"],
        "line_start": operation["line_start"], "line_end": operation["line_end"],
        "column_start": operation["column_start"], "column_end": operation["column_end"],
    }


class JavaScriptAnalyzer(_BaseAnalyzer):
    analysis_method = "tree_sitter_javascript_typescript_intraprocedural_v2"

    def analyze(self, root: Any) -> tuple[list[dict[str, Any]], dict[str, int]]:
        self.block(_children(root), {})
        return self.result()

    def block(self, statements: list[Any], env: dict[str, TaintValue]) -> dict[str, TaintValue]:
        for node in statements:
            self.tick_statement()
            self.tick_node(0)
            kind = node.type
            if kind in {"lexical_declaration", "variable_declaration"}:
                for declarator in [item for item in node.named_children if item.type == "variable_declarator"]:
                    name_node = declarator.child_by_field_name("name")
                    value_node = declarator.child_by_field_name("value")
                    name = _text(name_node, self.data, 128)
                    value = self.expr(value_node, env, 1) if value_node is not None else TaintValue()
                    if name_node is not None and name_node.type == "identifier" and name:
                        if value.source_ids:
                            value.steps.append(_step(node, "ASSIGNMENT", self.data, name, value.uncertain, value.source_ids))
                        env[name] = value
                    else:
                        self.unsupported_construct_count += 1
            elif kind == "expression_statement":
                for child in node.named_children:
                    self.expr(child, env, 1)
            elif kind in {"return_statement", "throw_statement"}:
                for child in node.named_children:
                    self.expr(child, env, 1)
            elif kind == "if_statement":
                condition = node.child_by_field_name("condition")
                self.expr(condition, env, 1)
                before = {name: value.copy() for name, value in env.items()}
                consequence = node.child_by_field_name("consequence")
                alternative = node.child_by_field_name("alternative")
                left = self.statement_or_block(consequence, {name: value.copy() for name, value in before.items()})
                right = self.statement_or_block(alternative, {name: value.copy() for name, value in before.items()}) if alternative is not None else before
                env.clear(); env.update(self.merge_envs((left, right), "branch_merge"))
            elif kind in {"for_statement", "for_in_statement", "while_statement", "do_statement"}:
                before = {name: value.copy() for name, value in env.items()}
                body = node.child_by_field_name("body")
                loop_env = self.statement_or_block(body, {name: value.copy() for name, value in before.items()})
                env.clear(); env.update(self.merge_envs((before, loop_env), "loop_carried_or_may_not_execute"))
            elif kind in {"function_declaration", "generator_function_declaration", "method_definition"}:
                function_env: dict[str, TaintValue] = {}
                parameters = node.child_by_field_name("parameters")
                for parameter in _children(parameters):
                    if parameter.type == "identifier":
                        name = _text(parameter, self.data, 128)
                        if name:
                            function_env[name] = TaintValue(uncertain=True, limitations={"function_argument_origin_unresolved"})
                self.statement_or_block(node.child_by_field_name("body"), function_env)
            elif kind in {"import_statement", "empty_statement", "debugger_statement"}:
                continue
            elif kind == "statement_block":
                self.block(_children(node), env)
            elif kind == "try_statement":
                branches = [env]
                for child in node.named_children:
                    if child.type in {"statement_block", "catch_clause", "finally_clause"}:
                        branch_env = {name: value.copy() for name, value in env.items()}
                        self.statement_or_block(child, branch_env)
                        branches.append(branch_env)
                env.clear(); env.update(self.merge_envs(branches, "exception_path"))
            else:
                self.unsupported_construct_count += 1
                self.expr(node, env, 1)
        return env

    def statement_or_block(self, node: Any | None, env: dict[str, TaintValue]) -> dict[str, TaintValue]:
        if node is None:
            return env
        if node.type == "statement_block":
            return self.block(_children(node), env)
        return self.block([node], env)

    def expr(self, node: Any | None, env: dict[str, TaintValue], depth: int) -> TaintValue:
        if node is None:
            return TaintValue()
        self.tick_node(depth)
        kind = node.type
        if kind == "identifier":
            return env.get(_text(node, self.data, 128) or "", TaintValue()).copy()
        source_ops = self.ops(node, SOURCE_TYPES)
        if kind in {"member_expression", "optional_member_expression"} and source_ops:
            return self.source_value(node, source_ops)
        if kind in {"call_expression", "new_expression"}:
            arguments_node = node.child_by_field_name("arguments")
            arguments = TaintValue.combine(self.expr(child, env, depth + 1) for child in _children(arguments_node))
            for sink in self.ops(node, SINK_TYPES):
                self.record(arguments, sink, "LOCAL_DEF_USE", node)
            sources = self.ops(node, SOURCE_TYPES)
            if sources:
                return self.source_value(node, sources)
            if arguments.source_ids:
                target = node.child_by_field_name("function") or node.child_by_field_name("constructor")
                symbol = _text(target, self.data, 256) or ""
                if symbol not in {"JSON.stringify", "String", "Buffer.from", "encodeURIComponent"}:
                    arguments.uncertain = True
                    arguments.limitations.add("unknown_function_return")
                    arguments.steps.append(_step(node, "CALL_RESULT", self.data, symbol or None, arguments.uncertain, arguments.source_ids))
            return arguments
        if kind == "assignment_expression":
            right = self.expr(node.child_by_field_name("right"), env, depth + 1)
            left = node.child_by_field_name("left")
            name = _text(left, self.data, 128)
            if left is not None and left.type == "identifier" and name:
                if right.source_ids:
                    right.steps.append(_step(node, "REASSIGNMENT", self.data, name, right.uncertain, right.source_ids))
                env[name] = right.copy()
            else:
                self.unsupported_construct_count += 1
                root = left.child_by_field_name("object") if left is not None else None
                root_name = _text(root, self.data, 128)
                if root_name:
                    env[root_name] = TaintValue(uncertain=True, limitations={"object_or_property_mutation"})
            return right
        if kind in {"function_expression", "arrow_function", "generator_function"}:
            self.unsupported_construct_count += 1
            return TaintValue(uncertain=True, limitations={"closure_interprocedural_unsupported"})
        values: list[TaintValue] = []
        for child in node.named_children:
            if kind in {"member_expression", "optional_member_expression"} and child == node.child_by_field_name("property"):
                continue
            values.append(self.expr(child, env, depth + 1))
        result = TaintValue.combine(values)
        if result.source_ids and kind in {"object", "array", "pair", "subscript_expression"}:
            result.uncertain = True
            result.limitations.add("container_or_property_propagation")
        if result.source_ids and kind in {"ternary_expression", "logical_expression"}:
            result.uncertain = True
            result.limitations.add("conditional_expression")
        if result.source_ids and kind == "await_expression":
            result.steps.append(_step(node, "AWAIT", self.data, uncertain=result.uncertain, source_ids=result.source_ids))
        return result


class ShellAnalyzer(_BaseAnalyzer):
    analysis_method = "tree_sitter_bash_intraprocedural_v2"

    def analyze(self, root: Any) -> tuple[list[dict[str, Any]], dict[str, int]]:
        self.block(_children(root), {})
        return self.result()

    def block(self, statements: list[Any], env: dict[str, TaintValue]) -> dict[str, TaintValue]:
        for node in statements:
            self.tick_statement()
            self.tick_node(0)
            kind = node.type
            if kind in {"variable_assignment", "environment_variable_assignment"}:
                name = _shell_variable_name(node, self.data)
                value = self.expr(node.child_by_field_name("value"), env, 1)
                if name:
                    if value.source_ids:
                        value.steps.append(_step(node, "ASSIGNMENT", self.data, name, value.uncertain, value.source_ids))
                    env[name] = value
                else:
                    self.unsupported_construct_count += 1
            elif kind == "pipeline":
                self.pipeline(node, env)
            elif kind == "redirected_statement":
                self.redirected(node, env)
            elif kind == "command":
                self.command(node, env, 1)
            elif kind in {"if_statement", "case_statement"}:
                before = {name: value.copy() for name, value in env.items()}
                branch = self.block(_children(node), {name: value.copy() for name, value in before.items()})
                env.clear(); env.update(self.merge_envs((before, branch), "branch_merge"))
            elif kind in {"for_statement", "c_style_for_statement", "while_statement", "until_statement"}:
                before = {name: value.copy() for name, value in env.items()}
                loop = self.block(_children(node), {name: value.copy() for name, value in before.items()})
                env.clear(); env.update(self.merge_envs((before, loop), "loop_carried_or_may_not_execute"))
            elif kind == "function_definition":
                body = node.child_by_field_name("body")
                self.block(_children(body) if body is not None else _children(node), {})
            elif kind in {"comment"}:
                continue
            else:
                self.expr(node, env, 1)
        return env

    def expr(self, node: Any | None, env: dict[str, TaintValue], depth: int) -> TaintValue:
        if node is None:
            return TaintValue()
        self.tick_node(depth)
        kind = node.type
        if kind in {"simple_expansion", "expansion"}:
            name = _shell_variable_name(node, self.data)
            if name and name in env:
                return env[name].copy()
            sources = self.ops(node, SOURCE_TYPES)
            if sources:
                value = self.source_value(node, sources)
                if not name or name[:1].isdigit() or name in {"?", "$", "!", "#", "@", "*", "-"}:
                    value.uncertain = True
                    value.limitations.add("special_or_positional_parameter_origin")
                return value
            return TaintValue(uncertain=True, limitations={"unknown_variable_origin"}) if name else TaintValue()
        if kind == "command":
            return self.command(node, env, depth + 1)
        if kind == "pipeline":
            return self.pipeline(node, env)
        if kind == "redirected_statement":
            return self.redirected(node, env)
        values = [self.expr(child, env, depth + 1) for child in node.named_children]
        result = TaintValue.combine(values)
        if result.source_ids and kind in {"process_substitution", "arithmetic_expansion", "concatenation"}:
            result.uncertain = True
            result.limitations.add(f"unsupported_shell_expansion:{kind}")
        return result

    def command(self, node: Any, env: dict[str, TaintValue], depth: int, stdin: TaintValue | None = None) -> TaintValue:
        self.tick_node(depth)
        name_node = node.child_by_field_name("name")
        argument_values = []
        for child in node.named_children:
            if child == name_node or child.type == "command_name":
                continue
            argument_values.append(self.expr(child, env, depth + 1))
        arguments = TaintValue.combine(argument_values)
        sinks = self.ops(node, SINK_TYPES)
        for sink in sinks:
            self.record(arguments, sink, "LOCAL_DEF_USE", node)
            if stdin is not None and stdin.source_ids and self.accepts_stdin(node, sink):
                piped = stdin.copy()
                piped.steps.append(_step(node, "PIPELINE_CONSUMER", self.data, _text(name_node, self.data, 128), source_ids=piped.source_ids))
                self.record(piped, sink, "SHELL_PIPELINE", node)
        sources = self.ops(node, SOURCE_TYPES)
        if sources:
            return self.source_value(node, sources)
        if arguments.source_ids:
            arguments.uncertain = True
            arguments.limitations.add("shell_command_output_semantics_unresolved")
        return arguments

    def accepts_stdin(self, node: Any, sink: dict[str, Any]) -> bool:
        raw = (_text(node, self.data, 4096) or "").casefold()
        operation_type = str(sink["operation_type"])
        if operation_type == "NETWORK_SEND":
            return any(token in raw for token in ("@-", "--data-binary", "--data @-", "-d @-", "--upload-file -"))
        if operation_type in {"PROCESS_EXEC", "DYNAMIC_EXEC"}:
            command = raw.split(None, 1)[0] if raw else ""
            return command.rsplit("/", 1)[-1] in {"sh", "bash", "eval"}
        return False

    def pipeline(self, node: Any, env: dict[str, TaintValue]) -> TaintValue:
        current = TaintValue()
        for child in node.named_children:
            if child.type == "command":
                current = self.command(child, env, 1, current)
            else:
                current = self.expr(child, env, 1)
        return current

    def redirected(self, node: Any, env: dict[str, TaintValue]) -> TaintValue:
        reads: list[TaintValue] = []
        writes: list[tuple[dict[str, Any], Any]] = []
        body = node.child_by_field_name("body")
        for child in node.named_children:
            if child.type == "file_redirect":
                source_ops = self.ops(child, SOURCE_TYPES)
                if source_ops:
                    reads.append(self.source_value(child, source_ops))
                writes.extend((sink, child) for sink in self.ops(child, SINK_TYPES))
        stdin = TaintValue.combine(reads)
        output = self.command(body, env, 1, stdin) if body is not None and body.type == "command" else self.expr(body, env, 1)
        propagated = TaintValue.combine((stdin, output))
        if propagated.source_ids:
            propagated.steps.append(_step(node, "REDIRECTION", self.data, source_ids=propagated.source_ids))
        for sink, sink_node in writes:
            self.record(propagated, sink, "SHELL_REDIRECTION", sink_node)
        return output


def _parser(language_id: str, relative_path: str) -> Any:
    from tree_sitter import Language, Parser
    if language_id == "shell":
        import tree_sitter_bash
        language = Language(tree_sitter_bash.language())
    elif language_id == "javascript":
        import tree_sitter_javascript
        language = Language(tree_sitter_javascript.language())
    elif language_id == "typescript":
        import tree_sitter_typescript
        factory = (
            tree_sitter_typescript.language_tsx
            if relative_path.casefold().endswith(".tsx")
            else tree_sitter_typescript.language_typescript
        )
        language = Language(factory())
    else:
        raise ValueError(f"unsupported MG2B multilingual language: {language_id}")
    return Parser(language)


def analyze_multilang_dataflow(
    *, case_id: str, relative_path: str, language_id: str, file_sha256: str,
    data: bytes, operations: list[dict[str, Any]], max_statements: int = 10_000,
    max_ast_nodes: int = 100_000, max_propagation_depth: int = 256,
    max_candidate_pairs: int = 10_000,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    parser = _parser(language_id, relative_path)
    tree = parser.parse(data)
    if tree.root_node.has_error:
        raise ValueError("tree_sitter_parse_error")
    analyzer_type = ShellAnalyzer if language_id == "shell" else JavaScriptAnalyzer
    analyzer = analyzer_type(
        case_id=case_id, relative_path=relative_path, language_id=language_id,
        file_sha256=file_sha256, data=data, operations=operations,
        max_statements=max_statements, max_ast_nodes=max_ast_nodes,
        max_propagation_depth=max_propagation_depth,
        max_candidate_pairs=max_candidate_pairs,
    )
    return analyzer.analyze(tree.root_node)

