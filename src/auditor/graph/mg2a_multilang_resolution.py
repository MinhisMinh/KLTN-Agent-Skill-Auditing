"""Conservative lexical binding resolution for JavaScript and TypeScript."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from .mg2a_multilang_contracts import MultilangResolutionStatus


@dataclass(frozen=True)
class Binding:
    kind: str
    module_specifier: str | None = None
    imported: str | None = None


@dataclass(frozen=True)
class ResolvedSymbol:
    raw_symbol: str | None
    canonical_symbol: str | None
    status: MultilangResolutionStatus
    uncertainty_flags: tuple[str, ...] = ()


def normalize_module_specifier(value: str | None) -> str | None:
    aliases = {
        "fs": "node:fs",
        "fs/promises": "node:fs/promises",
        "child_process": "node:child_process",
        "http": "node:http",
        "https": "node:https",
    }
    return aliases.get(value or "", value)


class JavaScriptBindingIndex:
    def __init__(
        self,
        attributes_by_id: dict[str, dict[str, Any]],
        parent_by_id: dict[str, str],
    ) -> None:
        self.attributes_by_id = attributes_by_id
        self.parent_by_id = parent_by_id
        self.scope_nodes = {
            node_id
            for node_id, attributes in attributes_by_id.items()
            if attributes.get("normalized_kind") in {"MODULE", "FUNCTION", "CLASS"}
        }
        self.parent_scope: dict[str, str | None] = {
            scope: self._nearest_scope(parent_by_id.get(scope)) for scope in self.scope_nodes
        }
        self.bindings: dict[str, dict[str, set[Binding]]] = defaultdict(lambda: defaultdict(set))
        self._collect_bindings()

    def _nearest_scope(self, node_id: str | None) -> str | None:
        visited: set[str] = set()
        while node_id is not None and node_id not in visited:
            if node_id in self.scope_nodes:
                return node_id
            visited.add(node_id)
            node_id = self.parent_by_id.get(node_id)
        return None

    def scope_for(self, node_id: str) -> str | None:
        return self._nearest_scope(node_id)

    def _collect_bindings(self) -> None:
        for node_id, attributes in self.attributes_by_id.items():
            normalized = attributes.get("normalized_kind")
            if normalized in {"FUNCTION", "CLASS"}:
                name = attributes.get("syntactic_symbol")
                parent_scope = self.parent_scope.get(node_id)
                if parent_scope and isinstance(name, str) and name:
                    self.bindings[parent_scope][name].add(Binding("local_declaration"))
            if normalized == "FUNCTION":
                for name in attributes.get("parameter_names") or []:
                    if isinstance(name, str) and name:
                        self.bindings[node_id][name].add(Binding("parameter"))
            if normalized not in {"IMPORT", "ASSIGNMENT"}:
                continue
            scope = self._nearest_scope(self.parent_by_id.get(node_id))
            if scope is None:
                continue
            entries = attributes.get("bindings") or []
            imported_locals: set[str] = set()
            for item in entries:
                if not isinstance(item, dict) or item.get("type_only") is True:
                    continue
                local = item.get("local")
                if not isinstance(local, str) or not local:
                    continue
                module = normalize_module_specifier(item.get("module_specifier"))
                if module:
                    self.bindings[scope][local].add(
                        Binding("module_import", module, str(item.get("imported") or "*"))
                    )
                    imported_locals.add(local)
                else:
                    self.bindings[scope][local].add(Binding(str(item.get("binding_kind") or "local")))
            for name in attributes.get("declared_names") or []:
                if isinstance(name, str) and name and name not in imported_locals:
                    self.bindings[scope][name].add(Binding("local"))

    def resolve(self, entity_id: str, raw_symbol: str | None) -> ResolvedSymbol:
        if not raw_symbol:
            return ResolvedSymbol(raw_symbol, None, MultilangResolutionStatus.UNRESOLVED_DYNAMIC)
        root, *suffix = raw_symbol.split(".")
        scope = self._nearest_scope(self.parent_by_id.get(entity_id))
        current = scope
        while current is not None:
            candidates = self.bindings.get(current, {}).get(root)
            if candidates:
                imports = [binding for binding in candidates if binding.kind == "module_import"]
                if len(candidates) == 1 and len(imports) == 1:
                    binding = imports[0]
                    canonical_parts = [str(binding.module_specifier)]
                    if binding.imported not in {None, "*", "default"}:
                        canonical_parts.append(str(binding.imported))
                    canonical_parts.extend(suffix)
                    return ResolvedSymbol(
                        raw_symbol,
                        ".".join(canonical_parts),
                        MultilangResolutionStatus.RESOLVED_IMPORT,
                    )
                return ResolvedSymbol(
                    raw_symbol,
                    None,
                    MultilangResolutionStatus.SHADOWED,
                    ("LEXICAL_BINDING_SHADOWS_SECURITY_API_SPELLING",),
                )
            current = self.parent_scope.get(current)
        if root in {"fetch", "eval", "Function", "XMLHttpRequest", "process", "global", "globalThis"}:
            return ResolvedSymbol(
                raw_symbol,
                raw_symbol,
                MultilangResolutionStatus.RESOLVED_GLOBAL,
            )
        return ResolvedSymbol(raw_symbol, None, MultilangResolutionStatus.UNBOUND_NAME)
