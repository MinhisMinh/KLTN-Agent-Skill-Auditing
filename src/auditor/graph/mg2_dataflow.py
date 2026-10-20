"""Conservative intraprocedural def-use analysis for MG2B.

The analyzer consumes inert Python ASTs and MG2A operation rows. It never
executes analyzed code and never creates a flow from mere operation
co-occurrence.
"""
from __future__ import annotations

import ast
import json
from dataclasses import dataclass, field
from typing import Any, Iterable

from .contracts import canonical_json, versioned_stable_id
from .mg2_contracts import OperationType
from .mg2b_contracts import FlowKind, FlowStatus, MG2B_SCHEMA_VERSION


SOURCE_TYPES = frozenset(
    {
        OperationType.FILE_READ.value,
        OperationType.ENV_READ.value,
        OperationType.NETWORK_RECEIVE.value,
    }
)
SINK_TYPES = frozenset(
    {
        OperationType.FILE_WRITE.value,
        OperationType.PROCESS_EXEC.value,
        OperationType.NETWORK_SEND.value,
        OperationType.DYNAMIC_EXEC.value,
    }
)
ANALYSIS_METHOD = "python_intraprocedural_def_use_v1"


class AnalysisBudgetExceeded(RuntimeError):
    pass


@dataclass
class DataValue:
    source_ids: set[str] = field(default_factory=set)
    ast_ids: set[str] = field(default_factory=set)
    evidence_refs: set[str] = field(default_factory=set)
    uncertain: bool = False
    limitations: set[str] = field(default_factory=set)

    def copy(self) -> "DataValue":
        return DataValue(set(self.source_ids), set(self.ast_ids), set(self.evidence_refs), self.uncertain, set(self.limitations))

    @classmethod
    def combine(cls, values: Iterable["DataValue"]) -> "DataValue":
        result = cls()
        for value in values:
            result.source_ids.update(value.source_ids)
            result.ast_ids.update(value.ast_ids)
            result.evidence_refs.update(value.evidence_refs)
            result.uncertain = result.uncertain or value.uncertain
            result.limitations.update(value.limitations)
        return result

    def signature(self) -> tuple[Any, ...]:
        return (
            tuple(sorted(self.source_ids)),
            tuple(sorted(self.ast_ids)),
            tuple(sorted(self.evidence_refs)),
            self.uncertain,
            tuple(sorted(self.limitations)),
        )


def _span(node: ast.AST) -> tuple[int, int, int | None, int | None]:
    return (
        int(getattr(node, "lineno", 1)),
        int(getattr(node, "end_lineno", getattr(node, "lineno", 1)) or getattr(node, "lineno", 1)),
        int(node.col_offset) if getattr(node, "col_offset", None) is not None else None,
        int(node.end_col_offset) if getattr(node, "end_col_offset", None) is not None else None,
    )


def _span_json(operation: dict[str, Any]) -> str:
    return canonical_json(
        {
            "relative_path": operation["relative_path"],
            "line_start": operation["line_start"],
            "line_end": operation["line_end"],
            "column_start": operation["column_start"],
            "column_end": operation["column_end"],
        }
    )


class IntraproceduralAnalyzer:
    def __init__(
        self,
        *,
        case_id: str,
        relative_path: str,
        file_sha256: str,
        operations: list[dict[str, Any]],
        max_statements_per_scope: int,
        max_flows_per_file: int,
    ) -> None:
        self.case_id = case_id
        self.relative_path = relative_path
        self.file_sha256 = file_sha256
        self.max_statements_per_scope = max_statements_per_scope
        self.max_flows_per_file = max_flows_per_file
        self.operation_by_id = {str(row["operation_id"]): row for row in operations}
        self.operations_by_span: dict[tuple[int, int, int | None, int | None], list[dict[str, Any]]] = {}
        for row in operations:
            key = (int(row["line_start"]), int(row["line_end"]), row["column_start"], row["column_end"])
            self.operations_by_span.setdefault(key, []).append(row)
        self.flows: dict[tuple[str, str], dict[str, Any]] = {}
        self.unsupported_construct_count = 0
        self.scope_count = 0
        self.scope_with_flow_count = 0
        self._scope_hits: list[bool] = []
        self._scope_statement_count = 0

    def evidence_ref(self, node: ast.AST, kind: str) -> str:
        start, end, _, _ = _span(node)
        return f"p1:file-sha256:{self.file_sha256}:{kind}:L{start}-L{end}"

    def _check_statement_budget(self) -> None:
        self._scope_statement_count += 1
        if self._scope_statement_count > self.max_statements_per_scope:
            raise AnalysisBudgetExceeded("max_statements_per_scope")

    def analyze(self, tree: ast.Module) -> tuple[list[dict[str, Any]], dict[str, int]]:
        self._analyze_scope(tree.body, {})
        return sorted(self.flows.values(), key=lambda row: row["flow_id"]), {
            "unsupported_construct_count": self.unsupported_construct_count,
            "scope_count": self.scope_count,
            "scope_with_flow_count": self.scope_with_flow_count,
        }

    def _analyze_scope(self, statements: list[ast.stmt], initial_env: dict[str, DataValue]) -> None:
        old_count = self._scope_statement_count
        self._scope_statement_count = 0
        self._scope_hits.append(False)
        self.scope_count += 1
        self._block(statements, {name: value.copy() for name, value in initial_env.items()})
        if self._scope_hits.pop():
            self.scope_with_flow_count += 1
        self._scope_statement_count = old_count

    def _block(self, statements: list[ast.stmt], env: dict[str, DataValue]) -> dict[str, DataValue]:
        for statement in statements:
            self._check_statement_budget()
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._function_definition(statement, env)
            elif isinstance(statement, ast.ClassDef):
                for expression in (*statement.decorator_list, *statement.bases, *(item.value for item in statement.keywords)):
                    self._expr(expression, env)
                self._analyze_scope(statement.body, {})
            elif isinstance(statement, ast.Assign):
                value = self._expr(statement.value, env)
                for target in statement.targets:
                    self._assign(target, value, statement, env)
            elif isinstance(statement, ast.AnnAssign):
                value = self._expr(statement.value, env) if statement.value else DataValue()
                self._assign(statement.target, value, statement, env)
            elif isinstance(statement, ast.AugAssign):
                self.unsupported_construct_count += 1
                value = DataValue.combine((self._expr(statement.target, env), self._expr(statement.value, env)))
                value.uncertain = True
                value.limitations.add("augmented_assignment")
                self._assign(statement.target, value, statement, env)
            elif isinstance(statement, ast.Expr):
                self._expr(statement.value, env)
            elif isinstance(statement, ast.Return):
                if statement.value:
                    self._expr(statement.value, env)
            elif isinstance(statement, ast.If):
                self._expr(statement.test, env)
                before = {name: value.copy() for name, value in env.items()}
                left = self._block(statement.body, {name: value.copy() for name, value in before.items()})
                right = self._block(statement.orelse, {name: value.copy() for name, value in before.items()})
                env.clear(); env.update(self._merge_envs((left, right), "branch_merge"))
            elif isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
                if isinstance(statement, (ast.For, ast.AsyncFor)):
                    self._expr(statement.iter, env)
                    self._assign(statement.target, DataValue(uncertain=True, limitations={"loop_iteration_value"}), statement, env)
                else:
                    self._expr(statement.test, env)
                before = {name: value.copy() for name, value in env.items()}
                body = self._block(statement.body, {name: value.copy() for name, value in env.items()})
                merged = self._merge_envs((before, body), "loop_may_not_execute")
                if statement.orelse:
                    merged = self._block(statement.orelse, merged)
                env.clear(); env.update(merged)
            elif isinstance(statement, (ast.With, ast.AsyncWith)):
                for item in statement.items:
                    value = self._expr(item.context_expr, env)
                    if item.optional_vars:
                        self._assign(item.optional_vars, value, statement, env)
                self._block(statement.body, env)
            elif isinstance(statement, (ast.Import, ast.ImportFrom, ast.Pass, ast.Break, ast.Continue)):
                continue
            elif isinstance(statement, ast.Try) or (hasattr(ast, "TryStar") and isinstance(statement, ast.TryStar)):
                self.unsupported_construct_count += 1
                before = {name: value.copy() for name, value in env.items()}
                branches = [self._block(statement.body, {name: value.copy() for name, value in before.items()})]
                branches.extend(self._block(handler.body, {name: value.copy() for name, value in before.items()}) for handler in statement.handlers)
                branches.append(before)
                merged = self._merge_envs(branches, "exception_path")
                merged = self._block(statement.orelse, merged)
                merged = self._block(statement.finalbody, merged)
                env.clear(); env.update(merged)
            else:
                self.unsupported_construct_count += 1
                for child in ast.iter_child_nodes(statement):
                    if isinstance(child, ast.expr):
                        self._expr(child, env)
        return env

    def _function_definition(self, node: ast.FunctionDef | ast.AsyncFunctionDef, env: dict[str, DataValue]) -> None:
        for expression in node.decorator_list:
            self._expr(expression, env)
        for expression in (*node.args.defaults, *(item for item in node.args.kw_defaults if item is not None)):
            self._expr(expression, env)
        # Parameters deliberately start without source provenance. Following
        # call arguments into this scope would be interprocedural analysis.
        function_env = {
            argument.arg: DataValue(uncertain=True, limitations={"function_argument_origin_unresolved"})
            for argument in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
        }
        if node.args.vararg:
            function_env[node.args.vararg.arg] = DataValue(uncertain=True, limitations={"function_argument_origin_unresolved"})
        if node.args.kwarg:
            function_env[node.args.kwarg.arg] = DataValue(uncertain=True, limitations={"function_argument_origin_unresolved"})
        self._analyze_scope(node.body, function_env)
        env[node.name] = DataValue(uncertain=True, limitations={"function_return_interprocedural_unsupported"})

    def _assign(self, target: ast.AST, value: DataValue, statement: ast.AST, env: dict[str, DataValue]) -> None:
        if isinstance(target, ast.Name):
            assigned = value.copy()
            if assigned.source_ids:
                assigned.evidence_refs.add(self.evidence_ref(statement, type(statement).__name__))
            env[target.id] = assigned
            return
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, DataValue) and not value.source_ids:
            for item in target.elts:
                self._assign(item, DataValue(uncertain=True, limitations={"destructuring_assignment"}), statement, env)
            self.unsupported_construct_count += 1
            return
        self.unsupported_construct_count += 1
        # Mutation of a named container invalidates any precise prior value.
        root = target.value if isinstance(target, (ast.Attribute, ast.Subscript)) else None
        if isinstance(root, ast.Name):
            env[root.id] = DataValue(uncertain=True, limitations={"container_or_attribute_mutation"})

    def _expr(self, node: ast.AST | None, env: dict[str, DataValue]) -> DataValue:
        if node is None or isinstance(node, ast.Constant):
            return DataValue()
        if isinstance(node, ast.Name):
            return env.get(node.id, DataValue()).copy()
        if isinstance(node, ast.Call):
            callee_value = self._expr(node.func, env) if not isinstance(node.func, ast.Name) else DataValue()
            argument_values = [self._expr(item, env) for item in node.args]
            argument_values.extend(self._expr(item.value, env) for item in node.keywords)
            arguments = DataValue.combine((callee_value, *argument_values))
            operations = self.operations_by_span.get(_span(node), [])
            sinks = [row for row in operations if row["operation_type"] in SINK_TYPES]
            for sink in sinks:
                for source_id in sorted(arguments.source_ids):
                    self._record_flow(source_id, sink, arguments)
            sources = [row for row in operations if row["operation_type"] in SOURCE_TYPES]
            if sources:
                result = DataValue()
                for source in sources:
                    result.source_ids.add(str(source["operation_id"]))
                    result.ast_ids.add(str(source["ast_entity_id"]))
                    result.evidence_refs.add(str(source["evidence_ref"]))
                return result
            if arguments.source_ids:
                arguments.uncertain = True
                arguments.limitations.add("call_return_semantics_unresolved")
                arguments.evidence_refs.add(self.evidence_ref(node, "Call"))
            return arguments
        if isinstance(node, ast.NamedExpr):
            value = self._expr(node.value, env)
            self._assign(node.target, value, node, env)
            return value
        if isinstance(node, ast.Attribute):
            value = self._expr(node.value, env)
            if value.source_ids:
                value.uncertain = True
                value.limitations.add("attribute_projection")
            return value
        if isinstance(node, ast.Subscript):
            value = DataValue.combine((self._expr(node.value, env), self._expr(node.slice, env)))
            if value.source_ids:
                value.uncertain = True
                value.limitations.add("subscript_projection")
            return value
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return DataValue.combine(self._expr(item, env) for item in node.elts)
        if isinstance(node, ast.Dict):
            return DataValue.combine(
                [self._expr(item, env) for item in node.keys if item is not None]
                + [self._expr(item, env) for item in node.values]
            )
        if isinstance(node, ast.BinOp):
            return DataValue.combine((self._expr(node.left, env), self._expr(node.right, env)))
        if isinstance(node, ast.BoolOp):
            value = DataValue.combine(self._expr(item, env) for item in node.values)
            if value.source_ids:
                value.uncertain = True; value.limitations.add("short_circuit_expression")
            return value
        if isinstance(node, ast.IfExp):
            self._expr(node.test, env)
            value = DataValue.combine((self._expr(node.body, env), self._expr(node.orelse, env)))
            if value.source_ids:
                value.uncertain = True; value.limitations.add("conditional_expression")
            return value
        if isinstance(node, ast.JoinedStr):
            return DataValue.combine(self._expr(item.value, env) for item in node.values if isinstance(item, ast.FormattedValue))
        if isinstance(node, (ast.UnaryOp, ast.Await, ast.Yield, ast.YieldFrom)):
            operand = getattr(node, "operand", None) or getattr(node, "value", None)
            return self._expr(operand, env)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            self.unsupported_construct_count += 1
            values = [self._expr(child, env) for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
            result = DataValue.combine(values)
            if result.source_ids:
                result.uncertain = True; result.limitations.add("comprehension_scope_unsupported")
            return result
        values = [self._expr(child, env) for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
        result = DataValue.combine(values)
        if result.source_ids:
            result.uncertain = True; result.limitations.add(f"unsupported_expression:{type(node).__name__}")
        self.unsupported_construct_count += 1
        return result

    def _merge_envs(self, environments: Iterable[dict[str, DataValue]], reason: str) -> dict[str, DataValue]:
        items = list(environments)
        names = set().union(*(set(item) for item in items)) if items else set()
        result: dict[str, DataValue] = {}
        for name in names:
            present = [item[name] for item in items if name in item]
            combined = DataValue.combine(present)
            signatures = {item[name].signature() if name in item else None for item in items}
            if len(signatures) > 1 and combined.source_ids:
                combined.uncertain = True
                combined.limitations.add(reason)
            result[name] = combined
        return result

    def _record_flow(self, source_id: str, sink: dict[str, Any], value: DataValue) -> None:
        source = self.operation_by_id.get(source_id)
        if source is None or source["case_id"] != sink["case_id"] or source["relative_path"] != sink["relative_path"]:
            return
        key = (source_id, str(sink["operation_id"]))
        status = FlowStatus.POSSIBLE_BUT_UNRESOLVED if value.uncertain else FlowStatus.STATICALLY_SUPPORTED
        limitations = set(value.limitations)
        for operation in (source, sink):
            if operation.get("analysis_status") == "APPROXIMATE_CATEGORY":
                limitations.add("operation_category_approximate")
            elif operation.get("analysis_status") == "POSSIBLE_BUT_UNRESOLVED":
                limitations.add("operation_resolution_uncertain")
                status = FlowStatus.POSSIBLE_BUT_UNRESOLVED
        ast_ids = set(value.ast_ids) | {str(source["ast_entity_id"]), str(sink["ast_entity_id"])}
        refs = set(value.evidence_refs) | {str(source["evidence_ref"]), str(sink["evidence_ref"])}
        if key in self.flows:
            existing = self.flows[key]
            existing_ast = set(json.loads(existing["supporting_ast_entity_ids"])) | ast_ids
            existing_refs = set(json.loads(existing["supporting_evidence_refs"])) | refs
            existing_limits = set(json.loads(existing["limitations"])) | limitations
            existing["supporting_ast_entity_ids"] = canonical_json(sorted(existing_ast))
            existing["supporting_evidence_refs"] = canonical_json(sorted(existing_refs))
            existing["limitations"] = canonical_json(sorted(existing_limits))
            if status == FlowStatus.POSSIBLE_BUT_UNRESOLVED:
                existing["flow_status"] = status.value
            if self._scope_hits:
                self._scope_hits[-1] = True
            return
        if len(self.flows) >= self.max_flows_per_file:
            raise AnalysisBudgetExceeded("max_flows_per_file")
        flow_id = versioned_stable_id(MG2B_SCHEMA_VERSION, "flow", case_id=self.case_id, source_operation_id=source_id, sink_operation_id=sink["operation_id"], flow_kind=FlowKind.LOCAL_DEF_USE.value)
        self.flows[key] = {
            "flow_id": flow_id,
            "case_id": self.case_id,
            "source_operation_id": source_id,
            "sink_operation_id": sink["operation_id"],
            "flow_status": status.value,
            "flow_kind": FlowKind.LOCAL_DEF_USE.value,
            "supporting_ast_entity_ids": canonical_json(sorted(ast_ids)),
            "supporting_evidence_refs": canonical_json(sorted(refs)),
            "source_span": _span_json(source),
            "sink_span": _span_json(sink),
            "analysis_method": ANALYSIS_METHOD,
            "limitations": canonical_json(sorted(limitations)),
            "schema_version": MG2B_SCHEMA_VERSION,
        }
        if self._scope_hits:
            self._scope_hits[-1] = True


def analyze_source_dataflow(
    *,
    case_id: str,
    relative_path: str,
    file_sha256: str,
    text: str,
    operations: list[dict[str, Any]],
    max_statements_per_scope: int = 10_000,
    max_flows_per_file: int = 10_000,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    tree = ast.parse(text, filename=relative_path, type_comments=True)
    analyzer = IntraproceduralAnalyzer(
        case_id=case_id,
        relative_path=relative_path,
        file_sha256=file_sha256,
        operations=operations,
        max_statements_per_scope=max_statements_per_scope,
        max_flows_per_file=max_flows_per_file,
    )
    return analyzer.analyze(tree)
