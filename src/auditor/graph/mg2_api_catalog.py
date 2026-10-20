"""Reviewed, versioned syntactic API catalog for MG2A.

Catalog membership is evidence of a candidate operation only. It is not proof
that a call executed or that a network transfer succeeded.
"""
from __future__ import annotations

from dataclasses import dataclass

from .mg2_contracts import MG2A_CATALOG_VERSION, OperationType


@dataclass(frozen=True)
class APISpec:
    symbol: str
    operation_type: OperationType
    target_argument: int | None = None
    target_keyword: str | None = None
    approximate: bool = False


API_CATALOG: dict[str, APISpec] = {
    "builtins.open": APISpec("builtins.open", OperationType.FILE_READ, 0, "file"),
    "pathlib.Path.read_text": APISpec("pathlib.Path.read_text", OperationType.FILE_READ),
    "pathlib.Path.read_bytes": APISpec("pathlib.Path.read_bytes", OperationType.FILE_READ),
    "pathlib.Path.write_text": APISpec("pathlib.Path.write_text", OperationType.FILE_WRITE),
    "pathlib.Path.write_bytes": APISpec("pathlib.Path.write_bytes", OperationType.FILE_WRITE),
    "subprocess.run": APISpec("subprocess.run", OperationType.PROCESS_EXEC, 0, "args"),
    "subprocess.Popen": APISpec("subprocess.Popen", OperationType.PROCESS_EXEC, 0, "args"),
    "os.system": APISpec("os.system", OperationType.PROCESS_EXEC, 0, "command"),
    "requests.post": APISpec("requests.post", OperationType.NETWORK_SEND, 0, "url", True),
    "requests.get": APISpec("requests.get", OperationType.NETWORK_RECEIVE, 0, "url", True),
    "urllib.request.urlopen": APISpec("urllib.request.urlopen", OperationType.NETWORK_RECEIVE, 0, "url", True),
    "os.getenv": APISpec("os.getenv", OperationType.ENV_READ, 0, "key"),
    "os.environ.get": APISpec("os.environ.get", OperationType.ENV_READ, 0, "key"),
    "builtins.eval": APISpec("builtins.eval", OperationType.DYNAMIC_EXEC),
    "builtins.exec": APISpec("builtins.exec", OperationType.DYNAMIC_EXEC),
    "builtins.compile": APISpec("builtins.compile", OperationType.DYNAMIC_EXEC),
}

BUILTIN_CATALOG_NAMES = frozenset({"open", "eval", "exec", "compile"})


def catalog_symbols() -> tuple[str, ...]:
    return tuple(sorted(API_CATALOG))
