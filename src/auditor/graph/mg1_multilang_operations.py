"""Minimal multilingual syntactic operation catalog and MG2A-v2 interface.

Catalog matches are candidates only.  The module deliberately does not perform
runtime name resolution and it exports no arguments or source snippets.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from .contracts import versioned_stable_id
from .mg1_multilang_contracts import (
    MG1_MULTILANG_CALLSITE_SCHEMA_VERSION,
    MG1_MULTILANG_OPERATION_CATALOG_VERSION,
)
from .mg1_normalization import NormalizedEntityKind, StructuralEntity


@dataclass(frozen=True)
class OperationCandidate:
    operation_type: str | None
    catalog_symbol: str | None
    analysis_status: str


_SHELL_NETWORK_SEND = frozenset({"curl", "wget", "nc", "ncat", "socat", "ftp", "sftp", "scp", "ssh", "telnet"})
_SHELL_FILE_READ = frozenset({"cat", "head", "tail", "less", "more", "od", "xxd"})
_SHELL_FILE_WRITE = frozenset({"cp", "mv", "dd", "tee", "touch", "truncate"})
_SHELL_DYNAMIC = frozenset({"eval", "source", "."})
_SHELL_BUILTINS = frozenset(
    {
        "alias", "bg", "break", "cd", "command", "continue", "declare", "dirs",
        "disown", "echo", "enable", "export", "false", "fc", "fg", "getopts",
        "hash", "help", "history", "jobs", "kill", "let", "local", "logout",
        "mapfile", "popd", "printf", "pushd", "pwd", "read", "readonly", "return",
        "set", "shift", "shopt", "test", "times", "trap", "true", "type", "typeset",
        "ulimit", "umask", "unalias", "unset", "wait", "[",
    }
)


def _basename(symbol: str) -> str:
    return PurePosixPath(symbol.replace("\\", "/")).name.casefold()


def _shell_candidate(entity: StructuralEntity) -> OperationCandidate:
    if entity.native_kind in {"simple_expansion", "expansion"}:
        return OperationCandidate("ENV_READ", "shell.variable_expansion", "STATIC_SYNTAX_CANDIDATE")
    if entity.native_kind in {"file_redirect", "heredoc_redirect"}:
        operator = str(entity.details.get("redirection_operator") or "")
        operation = "FILE_READ" if operator.startswith("<") else "FILE_WRITE"
        return OperationCandidate(operation, f"shell.redirection:{operator or 'unknown'}", "POSSIBLE_BUT_UNRESOLVED")
    if entity.normalized_kind != NormalizedEntityKind.COMMAND:
        return OperationCandidate(None, None, "NOT_CATALOGUED")
    if not entity.syntactic_symbol:
        return OperationCandidate(None, None, "POSSIBLE_BUT_UNRESOLVED")
    command = _basename(entity.syntactic_symbol)
    if command in _SHELL_DYNAMIC:
        return OperationCandidate("DYNAMIC_EXEC", f"shell.command:{command}", "STATIC_SYNTAX_CANDIDATE")
    if command in _SHELL_NETWORK_SEND:
        return OperationCandidate("NETWORK_SEND", f"shell.command:{command}", "POSSIBLE_BUT_UNRESOLVED")
    if command in _SHELL_FILE_READ:
        return OperationCandidate("FILE_READ", f"shell.command:{command}", "POSSIBLE_BUT_UNRESOLVED")
    if command in _SHELL_FILE_WRITE:
        return OperationCandidate("FILE_WRITE", f"shell.command:{command}", "POSSIBLE_BUT_UNRESOLVED")
    if command in {"env", "printenv"}:
        return OperationCandidate("ENV_READ", f"shell.command:{command}", "POSSIBLE_BUT_UNRESOLVED")
    if command in _SHELL_BUILTINS:
        return OperationCandidate(None, None, "NOT_CATALOGUED")
    return OperationCandidate("PROCESS_EXEC", f"shell.external_command:{command}", "POSSIBLE_BUT_UNRESOLVED")


_PYTHON_SUFFIXES = {
    "open": "FILE_READ",
    "read_text": "FILE_READ",
    "read_bytes": "FILE_READ",
    "write_text": "FILE_WRITE",
    "write_bytes": "FILE_WRITE",
    "run": "PROCESS_EXEC",
    "Popen": "PROCESS_EXEC",
    "system": "PROCESS_EXEC",
    "post": "NETWORK_SEND",
    "get": "NETWORK_RECEIVE",
    "urlopen": "NETWORK_RECEIVE",
    "getenv": "ENV_READ",
    "eval": "DYNAMIC_EXEC",
    "exec": "DYNAMIC_EXEC",
    "compile": "DYNAMIC_EXEC",
}


def _python_candidate(entity: StructuralEntity) -> OperationCandidate:
    if entity.normalized_kind != NormalizedEntityKind.CALL or not entity.syntactic_symbol:
        return OperationCandidate(None, None, "NOT_CATALOGUED")
    suffix = entity.syntactic_symbol.rsplit(".", 1)[-1]
    operation = _PYTHON_SUFFIXES.get(suffix)
    return (
        OperationCandidate(operation, f"python.syntactic:{entity.syntactic_symbol}", "POSSIBLE_BUT_UNRESOLVED")
        if operation
        else OperationCandidate(None, None, "NOT_CATALOGUED")
    )


def _javascript_candidate(entity: StructuralEntity) -> OperationCandidate:
    symbol = entity.syntactic_symbol
    if not symbol:
        return OperationCandidate(None, None, "POSSIBLE_BUT_UNRESOLVED")
    lower = symbol.casefold()
    if lower == "process.env" or lower.startswith("process.env."):
        return OperationCandidate("ENV_READ", "javascript.process.env", "POSSIBLE_BUT_UNRESOLVED")
    if entity.normalized_kind != NormalizedEntityKind.CALL:
        return OperationCandidate(None, None, "NOT_CATALOGUED")
    suffix = lower.rsplit(".", 1)[-1]
    if suffix in {"readfile", "readfilesync", "readfileutf8"}:
        operation = "FILE_READ"
    elif suffix in {"writefile", "writefilesync", "appendfile", "appendfilesync"}:
        operation = "FILE_WRITE"
    elif suffix in {"exec", "execsync", "spawn", "spawnsync", "fork"}:
        operation = "PROCESS_EXEC"
    elif lower in {"eval", "function", "global.eval"} or suffix in {"eval"}:
        operation = "DYNAMIC_EXEC"
    elif lower in {"fetch", "axios", "axios.request", "http.request", "https.request"} or suffix in {"post", "put", "patch"}:
        operation = "NETWORK_SEND"
    elif lower in {"http.get", "https.get"} or suffix == "get":
        operation = "NETWORK_RECEIVE"
    else:
        return OperationCandidate(None, None, "NOT_CATALOGUED")
    return OperationCandidate(operation, f"javascript.syntactic:{symbol}", "POSSIBLE_BUT_UNRESOLVED")


def classify_operation(language_id: str, entity: StructuralEntity) -> OperationCandidate:
    if language_id == "shell":
        return _shell_candidate(entity)
    if language_id == "python":
        return _python_candidate(entity)
    if language_id in {"javascript", "typescript"}:
        return _javascript_candidate(entity)
    return OperationCandidate(None, None, "NOT_CATALOGUED")


def callsite_row(
    *,
    case_id: str,
    relative_path: str,
    ast_entity_id: str,
    language_id: str,
    entity: StructuralEntity,
    evidence_ref: str,
) -> dict[str, Any] | None:
    candidate = classify_operation(language_id, entity)
    is_callsite = entity.normalized_kind in {
        NormalizedEntityKind.CALL,
        NormalizedEntityKind.COMMAND,
    }
    if candidate.operation_type is None and not is_callsite:
        return None
    flow_status = "EXTERNAL_PYTHON_MG2B_V1" if language_id == "python" else "NOT_SUPPORTED"
    callsite_id = versioned_stable_id(
        MG1_MULTILANG_CALLSITE_SCHEMA_VERSION,
        "callsite",
        case_id=case_id,
        relative_path=relative_path,
        ast_entity_id=ast_entity_id,
        operation_type=candidate.operation_type,
    )
    span = entity.span
    return {
        "callsite_id": callsite_id,
        "case_id": case_id,
        "relative_path": relative_path,
        "ast_entity_id": ast_entity_id,
        "language_id": language_id,
        "native_ast_kind": entity.native_kind,
        "normalized_entity_kind": entity.normalized_kind.value,
        "syntactic_symbol": entity.syntactic_symbol,
        "resolution_status": entity.resolution_status,
        "line_start": span.line_start,
        "line_end": span.line_end,
        "column_start": span.column_start,
        "column_end": span.column_end,
        "evidence_ref": evidence_ref,
        "operation_type": candidate.operation_type,
        "catalog_symbol": candidate.catalog_symbol,
        "operation_analysis_status": candidate.analysis_status,
        "flow_analysis_status": flow_status,
        "catalog_version": MG1_MULTILANG_OPERATION_CATALOG_VERSION,
    }
