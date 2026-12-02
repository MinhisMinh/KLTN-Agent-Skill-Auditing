"""Conservative versioned Shell and JavaScript/TypeScript operation catalog."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from .mg2a_multilang_contracts import (
    MG2A_MULTILANG_CATALOG_VERSION,
    MultilangAnalysisStatus,
    MultilangResolutionStatus,
)
from .mg2a_multilang_resolution import JavaScriptBindingIndex


@dataclass(frozen=True)
class CatalogDecision:
    operation_type: str
    rule_id: str
    resolved_api_symbol: str | None
    resolution_status: MultilangResolutionStatus
    analysis_status: MultilangAnalysisStatus
    uncertainty_flags: tuple[str, ...] = ()


SHELL_BUILTINS = frozenset(
    {
        "alias", "bg", "break", "cd", "command", "continue", "declare", "dirs", "disown",
        "echo", "enable", "export", "false", "fc", "fg", "getopts", "hash", "help",
        "history", "jobs", "kill", "let", "local", "logout", "mapfile", "popd", "printf",
        "pushd", "pwd", "read", "readonly", "return", "set", "shift", "shopt", "test",
        "times", "trap", "true", "type", "typeset", "ulimit", "umask", "unalias", "unset",
        "wait", "[",
    }
)
SHELL_FILE_READ = frozenset({"cat", "head", "tail", "less", "more"})
SHELL_FILE_WRITE = frozenset({"cp", "mv", "dd", "tee", "touch", "truncate"})
SHELL_DYNAMIC = frozenset({"eval", "source", "."})
SHELL_INTERPRETERS = frozenset({"sh", "bash", "dash", "ksh", "zsh"})
SHELL_AMBIGUOUS_NETWORK = frozenset({"nc", "ncat", "socat", "scp", "sftp"})


def _shell_name(symbol: str) -> str:
    return PurePosixPath(symbol.replace("\\", "/")).name.casefold()


def _decision(
    operation_type: str,
    rule_id: str,
    resolved: str | None,
    resolution: MultilangResolutionStatus,
    analysis: MultilangAnalysisStatus,
    *flags: str,
) -> CatalogDecision:
    return CatalogDecision(operation_type, rule_id, resolved, resolution, analysis, tuple(sorted(set(flags))))


def classify_shell(
    callsite: dict[str, Any],
    ast_attributes: dict[str, Any],
    function_names: set[str],
) -> list[CatalogDecision]:
    native = str(callsite["native_ast_kind"])
    symbol = callsite.get("syntactic_symbol")
    if native in {"simple_expansion", "expansion"}:
        return [
            _decision(
                "ENV_READ", "SHELL_VARIABLE_EXPANSION", None,
                MultilangResolutionStatus.UNSUPPORTED_RESOLUTION,
                MultilangAnalysisStatus.POSSIBLE_BUT_UNRESOLVED,
                "SHELL_VARIABLE_SCOPE_UNKNOWN", "SENSITIVITY_NOT_INFERRED",
            )
        ]
    if native == "command_substitution":
        return [
            _decision(
                "DYNAMIC_EXEC", "SHELL_COMMAND_SUBSTITUTION", None,
                MultilangResolutionStatus.UNRESOLVED_DYNAMIC,
                MultilangAnalysisStatus.POSSIBLE_BUT_UNRESOLVED,
                "INNER_COMMAND_REPRESENTED_SEPARATELY", "EXECUTION_NOT_OBSERVED",
            )
        ]
    if native in {"file_redirect", "heredoc_redirect"}:
        operator = str(ast_attributes.get("redirection_operator") or "")
        if native == "heredoc_redirect" or operator in {"<<", "<<<"}:
            return []
        operations = ["FILE_READ"] if operator.startswith("<") else ["FILE_WRITE"]
        if operator == "<>":
            operations = ["FILE_READ", "FILE_WRITE"]
        return [
            _decision(
                operation, "SHELL_FILE_REDIRECTION", f"shell.redirection:{operator or 'unknown'}",
                MultilangResolutionStatus.SYNTACTIC_LITERAL,
                MultilangAnalysisStatus.APPROXIMATE_CATEGORY,
                "TARGET_PATH_NOT_EXPORTED", "REDIRECTION_DIRECTION_FROM_SYNTAX",
            )
            for operation in operations
        ]
    if native != "command":
        return []
    if not isinstance(symbol, str) or not symbol:
        return [
            _decision(
                "PROCESS_EXEC", "SHELL_DYNAMIC_COMMAND_NAME", None,
                MultilangResolutionStatus.UNRESOLVED_DYNAMIC,
                MultilangAnalysisStatus.POSSIBLE_BUT_UNRESOLVED,
                "DYNAMIC_COMMAND_NAME", "BUILTIN_FUNCTION_EXTERNAL_IDENTITY_UNKNOWN",
            )
        ]
    command = _shell_name(symbol)
    flags = set(ast_attributes.get("option_flags") or [])
    if command in {"command", "env", "nohup"}:
        target = ast_attributes.get("wrapper_target_symbol")
        if command == "command" and flags & {"-v", "-V"}:
            return []
        if isinstance(target, str) and target:
            nested = dict(callsite)
            nested["syntactic_symbol"] = target
            nested_attributes = dict(ast_attributes)
            nested_attributes.pop("wrapper_target_symbol", None)
            decisions = classify_shell(
                nested,
                nested_attributes,
                set() if command == "command" else function_names,
            )
            return [
                _decision(
                    item.operation_type,
                    f"SHELL_{command.upper()}_WRAPPER__{item.rule_id}",
                    item.resolved_api_symbol,
                    item.resolution_status,
                    item.analysis_status,
                    *item.uncertainty_flags,
                    f"INVOKED_VIA_{command.upper()}_WRAPPER",
                )
                for item in decisions
            ]
        if command == "env":
            return [_decision("ENV_READ", "SHELL_ENV_COMMAND", "shell.command:env", MultilangResolutionStatus.SYNTACTIC_LITERAL, MultilangAnalysisStatus.APPROXIMATE_CATEGORY, "SENSITIVITY_NOT_INFERRED")]
        if command == "nohup":
            return [_decision("PROCESS_EXEC", "SHELL_NOHUP_TARGET_UNRESOLVED", "shell.command:nohup", MultilangResolutionStatus.UNRESOLVED_DYNAMIC, MultilangAnalysisStatus.POSSIBLE_BUT_UNRESOLVED, "WRAPPED_COMMAND_UNRESOLVED")]
        return []
    if command in SHELL_BUILTINS:
        return []
    if command in function_names:
        sensitive = command in SHELL_FILE_READ | SHELL_FILE_WRITE | SHELL_DYNAMIC | SHELL_AMBIGUOUS_NETWORK | {"curl", "wget", "ssh"}
        if not sensitive:
            return []
        operation = (
            "FILE_READ" if command in SHELL_FILE_READ else
            "FILE_WRITE" if command in SHELL_FILE_WRITE else
            "DYNAMIC_EXEC" if command in SHELL_DYNAMIC else
            "PROCESS_EXEC"
        )
        return [
            _decision(
                operation, "SHELL_SHADOWED_COMMAND_SPELLING", None,
                MultilangResolutionStatus.SHADOWED,
                MultilangAnalysisStatus.POSSIBLE_BUT_UNRESOLVED,
                "SHELL_FUNCTION_SHADOWS_EXTERNAL_COMMAND",
            )
        ]
    if command in SHELL_DYNAMIC or (command in SHELL_INTERPRETERS and "-c" in flags):
        return [
            _decision(
                "DYNAMIC_EXEC", "SHELL_DYNAMIC_EVALUATION", f"shell.command:{command}",
                MultilangResolutionStatus.SYNTACTIC_LITERAL,
                MultilangAnalysisStatus.APPROXIMATE_CATEGORY,
                "DYNAMIC_PAYLOAD_NOT_EXPORTED", "EXECUTION_NOT_OBSERVED",
            )
        ]
    if command in SHELL_FILE_READ:
        return [_decision("FILE_READ", "SHELL_FILE_READ_COMMAND", f"shell.command:{command}", MultilangResolutionStatus.SYNTACTIC_LITERAL, MultilangAnalysisStatus.APPROXIMATE_CATEGORY, "TARGET_PATH_NOT_EXPORTED")]
    if command in SHELL_FILE_WRITE:
        return [_decision("FILE_WRITE", "SHELL_FILE_WRITE_COMMAND", f"shell.command:{command}", MultilangResolutionStatus.SYNTACTIC_LITERAL, MultilangAnalysisStatus.APPROXIMATE_CATEGORY, "TARGET_PATH_NOT_EXPORTED")]
    if command == "printenv":
        return [_decision("ENV_READ", "SHELL_ENV_COMMAND", f"shell.command:{command}", MultilangResolutionStatus.SYNTACTIC_LITERAL, MultilangAnalysisStatus.APPROXIMATE_CATEGORY, "SENSITIVITY_NOT_INFERRED")]
    if command == "wget":
        return [_decision("NETWORK_RECEIVE", "SHELL_WGET_RECEIVE", "shell.command:wget", MultilangResolutionStatus.SYNTACTIC_LITERAL, MultilangAnalysisStatus.APPROXIMATE_CATEGORY, "TRANSFER_SUCCESS_NOT_OBSERVED")]
    if command == "curl":
        upload = bool(flags & {"-T", "--upload-file", "-d", "--data", "--data-binary", "-F", "--form"})
        uncertain_method = "-X" in flags or "--request" in flags
        if upload and not uncertain_method:
            return [_decision("NETWORK_SEND", "SHELL_CURL_UPLOAD", "shell.command:curl", MultilangResolutionStatus.SYNTACTIC_LITERAL, MultilangAnalysisStatus.APPROXIMATE_CATEGORY, "TRANSFER_SUCCESS_NOT_OBSERVED")]
        if not upload and not uncertain_method:
            return [_decision("NETWORK_RECEIVE", "SHELL_CURL_DEFAULT_RECEIVE", "shell.command:curl", MultilangResolutionStatus.SYNTACTIC_LITERAL, MultilangAnalysisStatus.APPROXIMATE_CATEGORY, "HTTP_METHOD_INFERRED_FROM_DEFAULT", "TRANSFER_SUCCESS_NOT_OBSERVED")]
        return [
            _decision(operation, "SHELL_CURL_DIRECTION_UNRESOLVED", "shell.command:curl", MultilangResolutionStatus.SYNTACTIC_LITERAL, MultilangAnalysisStatus.POSSIBLE_BUT_UNRESOLVED, "NETWORK_DIRECTION_UNRESOLVED", "TRANSFER_SUCCESS_NOT_OBSERVED")
            for operation in ("NETWORK_SEND", "NETWORK_RECEIVE")
        ]
    if command in SHELL_AMBIGUOUS_NETWORK:
        return [
            _decision(operation, "SHELL_NETWORK_DIRECTION_UNRESOLVED", f"shell.command:{command}", MultilangResolutionStatus.SYNTACTIC_LITERAL, MultilangAnalysisStatus.POSSIBLE_BUT_UNRESOLVED, "NETWORK_DIRECTION_UNRESOLVED", "TRANSFER_SUCCESS_NOT_OBSERVED")
            for operation in ("NETWORK_SEND", "NETWORK_RECEIVE")
        ]
    if command == "ssh":
        return [_decision("PROCESS_EXEC", "SHELL_REMOTE_SESSION", "shell.command:ssh", MultilangResolutionStatus.SYNTACTIC_LITERAL, MultilangAnalysisStatus.APPROXIMATE_CATEGORY, "NETWORK_CAPABLE_REMOTE_SESSION", "DATA_TRANSFER_NOT_INFERRED")]
    return [
        _decision(
            "PROCESS_EXEC", "SHELL_LITERAL_EXTERNAL_COMMAND", f"shell.command:{command}",
            MultilangResolutionStatus.SYNTACTIC_LITERAL,
            MultilangAnalysisStatus.POSSIBLE_BUT_UNRESOLVED,
            "SHELL_ALIAS_RESOLUTION_UNSUPPORTED", "EXECUTION_NOT_OBSERVED",
        )
    ]


_JS_CANONICAL: dict[str, tuple[str, str, tuple[str, ...]]] = {}
for method in ("readFile", "readFileSync", "createReadStream"):
    _JS_CANONICAL[f"node:fs.{method}"] = ("FILE_READ", f"JS_FS_{method.upper()}", ("TARGET_PATH_NOT_EXPORTED",))
for method in ("readFile",):
    _JS_CANONICAL[f"node:fs/promises.{method}"] = ("FILE_READ", f"JS_FS_PROMISES_{method.upper()}", ("TARGET_PATH_NOT_EXPORTED",))
    _JS_CANONICAL[f"node:fs.promises.{method}"] = ("FILE_READ", f"JS_FS_PROMISES_{method.upper()}", ("TARGET_PATH_NOT_EXPORTED",))
for method in ("writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream"):
    _JS_CANONICAL[f"node:fs.{method}"] = ("FILE_WRITE", f"JS_FS_{method.upper()}", ("TARGET_PATH_NOT_EXPORTED",))
for method in ("exec", "execSync", "spawn", "spawnSync", "fork", "execFile", "execFileSync"):
    _JS_CANONICAL[f"node:child_process.{method}"] = ("PROCESS_EXEC", f"JS_CHILD_PROCESS_{method.upper()}", ("COMMAND_ARGUMENTS_NOT_EXPORTED",))
for module in ("node:http", "node:https"):
    _JS_CANONICAL[f"{module}.request"] = ("NETWORK_SEND", "JS_HTTP_REQUEST", ("RESPONSE_NOT_MODELED",))
    _JS_CANONICAL[f"{module}.get"] = ("NETWORK_RECEIVE", "JS_HTTP_GET", ("REQUEST_RESPONSE_DIRECTION_APPROXIMATE",))
for method, operation in (("get", "NETWORK_RECEIVE"), ("post", "NETWORK_SEND"), ("put", "NETWORK_SEND"), ("patch", "NETWORK_SEND"), ("delete", "NETWORK_SEND"), ("request", "NETWORK_SEND")):
    _JS_CANONICAL[f"axios.{method}"] = (operation, f"JS_AXIOS_{method.upper()}", ("REQUEST_RESPONSE_DIRECTION_APPROXIMATE",))


def classify_javascript(
    callsite: dict[str, Any],
    binding_index: JavaScriptBindingIndex,
) -> list[CatalogDecision]:
    raw = callsite.get("syntactic_symbol")
    entity_id = str(callsite["ast_entity_id"])
    resolution = binding_index.resolve(entity_id, str(raw) if raw else None)
    canonical = resolution.canonical_symbol
    flags = list(resolution.uncertainty_flags)
    if canonical in _JS_CANONICAL:
        operation, rule, extra = _JS_CANONICAL[canonical]
        return [_decision(operation, rule, canonical, resolution.status, MultilangAnalysisStatus.STATICALLY_RESOLVED, *flags, *extra)]
    if canonical == "fetch":
        return [_decision("NETWORK_SEND", "JS_GLOBAL_FETCH", "global.fetch", resolution.status, MultilangAnalysisStatus.APPROXIMATE_CATEGORY, "HTTP_METHOD_UNRESOLVED", "RESPONSE_NOT_MODELED")]
    if canonical in {"eval", "Function", "global.eval", "global.Function", "globalThis.eval", "globalThis.Function"}:
        api_name = canonical.rsplit(".", 1)[-1]
        return [_decision("DYNAMIC_EXEC", f"JS_GLOBAL_{api_name.upper()}", f"global.{api_name}", resolution.status, MultilangAnalysisStatus.STATICALLY_RESOLVED, "DYNAMIC_PAYLOAD_NOT_EXPORTED")]
    if canonical == "XMLHttpRequest":
        return [_decision("NETWORK_SEND", "JS_XMLHTTPREQUEST_CONSTRUCTOR", "global.XMLHttpRequest", resolution.status, MultilangAnalysisStatus.APPROXIMATE_CATEGORY, "REQUEST_NOT_PROVEN_INITIATED", "RESPONSE_NOT_MODELED")]
    if canonical == "process.env" or (canonical and canonical.startswith("process.env.")):
        return [_decision("ENV_READ", "JS_PROCESS_ENV_ACCESS", "global.process.env", resolution.status, MultilangAnalysisStatus.STATICALLY_RESOLVED, "SENSITIVITY_NOT_INFERRED")]
    if resolution.status == MultilangResolutionStatus.SHADOWED and isinstance(raw, str):
        if raw.startswith("fs.") and raw.rsplit(".", 1)[-1] in {"readFile", "readFileSync", "writeFile", "writeFileSync", "appendFile", "appendFileSync", "createReadStream", "createWriteStream"}:
            suffix = raw.rsplit(".", 1)[-1]
            operation = "FILE_READ" if suffix.startswith("read") or suffix == "createReadStream" else "FILE_WRITE"
            return [_decision(operation, "JS_SHADOWED_FS_SPELLING", None, resolution.status, MultilangAnalysisStatus.POSSIBLE_BUT_UNRESOLVED, *flags)]
        if raw in {"eval", "Function"}:
            return [_decision("DYNAMIC_EXEC", "JS_SHADOWED_DYNAMIC_EXEC_SPELLING", None, resolution.status, MultilangAnalysisStatus.POSSIBLE_BUT_UNRESOLVED, *flags)]
    return []


def catalog_manifest() -> dict[str, Any]:
    return {
        "catalog_version": MG2A_MULTILANG_CATALOG_VERSION,
        "languages": ["shell", "javascript", "typescript"],
        "operation_types": sorted({value[0] for value in _JS_CANONICAL.values()} | {"ENV_READ", "DYNAMIC_EXEC", "PROCESS_EXEC", "NETWORK_SEND", "NETWORK_RECEIVE", "FILE_READ", "FILE_WRITE"}),
        "semantic_boundary": "catalog match is static operation-candidate evidence, not behavior, intent, policy violation, or risk",
        "generic_js_method_suffix_matching": False,
        "shell_unknown_literal_commands": "possible PROCESS_EXEC with alias/function/runtime uncertainty",
        "network_direction": "explicitly approximate or unresolved; successful transfer is never asserted",
    }
