from __future__ import annotations

import ast
import hashlib
import math
import re
import sys
import warnings
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from .text_features import CODE_EXTENSIONS


RULESET_VERSION = "p1_static_v1"
PYTHON_AST_VERSION = f"python_ast_{sys.version_info.major}_{sys.version_info.minor}_v1"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    pattern: re.Pattern[str]
    symbol: str


LEXICAL_RULES = (
    Rule("API_PROCESS_EXEC", "process_execution", re.compile(r"\b(?:child_process\s*\.\s*(?:exec|spawn)|Runtime\s*\.\s*getRuntime|ProcessBuilder|system\s*\(|popen\s*\(|execFile\s*\()", re.I), "process execution API"),
    Rule("API_SHELL_TOOL", "process_execution", re.compile(r"(?:^|[;&|\s])(?:curl|wget|powershell|pwsh|cmd\.exe|bash|sh)\s+", re.I), "shell command tool"),
    Rule("API_NETWORK", "network_access", re.compile(r"\b(?:fetch|axios\s*\.|https?\s*\.|net\s*\.|WebClient|HttpClient|TCPSocket)\b", re.I), "network API"),
    Rule("API_FILE_DELETE", "filesystem_delete", re.compile(r"\b(?:unlinkSync|rmSync|rmdirSync|deleteFile|FileUtils\.rm_rf|Remove-Item)\b", re.I), "file deletion API"),
    Rule("API_FILE_WRITE", "filesystem_write", re.compile(r"\b(?:writeFileSync|appendFileSync|writeFile|File\.write|File\.open\s*\([^\n]*['\"](?:w|a))\b", re.I), "file write API"),
    Rule("API_PRIVILEGE", "privilege_change", re.compile(r"\b(?:sudo|chmod|chown|setuid|setgid|runas)\b", re.I), "privilege-related API"),
    Rule("API_DYNAMIC_CODE", "dynamic_execution", re.compile(r"\b(?:eval|Function)\s*\(", re.I), "dynamic code evaluation"),
    Rule("API_ENV_ACCESS", "environment_access", re.compile(r"\b(?:process\.env|ENV\[|GetEnvironmentVariable)\b", re.I), "environment access"),
    Rule("API_PACKAGE_INSTALL", "dependency_install", re.compile(r"\b(?:pip|pip3|npm|pnpm|yarn|gem|cargo|apt-get|apt)\s+(?:install|add)\b", re.I), "package installation command"),
    Rule("API_PERSISTENCE", "persistence", re.compile(r"\b(?:crontab|systemctl\s+enable|launchctl|schtasks|CurrentVersion\\Run)\b", re.I), "persistence-related API"),
)

PYTHON_CALL_RULES: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (("eval", "exec", "compile"), "API_DYNAMIC_CODE", "dynamic_execution"),
    (("subprocess", "os.system", "os.popen", "pty.spawn"), "API_PROCESS_EXEC", "process_execution"),
    (("requests", "urllib.request", "http.client", "socket"), "API_NETWORK", "network_access"),
    (("os.remove", "os.unlink", "shutil.rmtree", "pathlib.Path.unlink"), "API_FILE_DELETE", "filesystem_delete"),
    (("os.chmod", "os.chown", "os.setuid", "os.setgid"), "API_PRIVILEGE", "privilege_change"),
    (("pickle.load", "pickle.loads", "marshal.loads", "yaml.load"), "API_DESERIALIZE", "deserialization"),
    (("importlib.import_module", "__import__"), "API_DYNAMIC_IMPORT", "dynamic_import"),
    (("os.getenv",), "API_ENV_ACCESS", "environment_access"),
)


def dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def decision_points(node: ast.AST, skip_nested_functions: bool = False) -> int:
    def visit(current: ast.AST, is_root: bool = False) -> int:
        if skip_nested_functions and not is_root and isinstance(
            current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        ):
            return 0
        value = 0
        if isinstance(
            current,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.comprehension, ast.Match),
        ):
            value += 1
        elif isinstance(current, ast.BoolOp):
            value += max(0, len(current.values) - 1)
        return value + sum(visit(child) for child in ast.iter_child_nodes(current))

    return visit(node, is_root=True)


def ast_depth(node: ast.AST) -> int:
    children = list(ast.iter_child_nodes(node))
    return 1 + max((ast_depth(child) for child in children), default=0)


def matches_python_rule(symbol: str) -> tuple[str, str] | None:
    for prefixes, rule_id, category in PYTHON_CALL_RULES:
        if any(symbol == prefix or symbol.startswith(prefix + ".") for prefix in prefixes):
            return rule_id, category
    return None


def safe_string_constant(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((count / len(text)) * math.log2(count / len(text)) for count in counts.values())


class FindingCollector:
    def __init__(self, record: dict[str, Any], limit: int):
        self.record = record
        self.limit = limit
        self.findings: list[dict[str, Any]] = []
        self.counts: Counter[str] = Counter()
        self.truncated = 0

    def add(
        self,
        rule_id: str,
        category: str,
        matcher: str,
        symbol: str,
        line_start: int,
        line_end: int | None = None,
        col_start: int | None = None,
        col_end: int | None = None,
        metric_value: float | int | None = None,
    ) -> None:
        if self.counts[rule_id] >= self.limit:
            self.truncated += 1
            return
        self.counts[rule_id] += 1
        line_end = line_start if line_end is None else line_end
        identity = "\0".join(
            [self.record["case_id"], self.record["relative_path"], rule_id, str(line_start), str(col_start), symbol]
        )
        self.findings.append(
            {
                "finding_id": hashlib.sha256(identity.encode("utf-8")).hexdigest(),
                "case_id": self.record["case_id"],
                "archive_path": self.record["archive_path"],
                "relative_path": self.record["relative_path"],
                "line_start": line_start,
                "line_end": line_end,
                "column_start": col_start,
                "column_end": col_end,
                "rule_id": rule_id,
                "category": category,
                "matcher": matcher,
                "symbol": symbol,
                "metric_value": metric_value,
                "ruleset_version": RULESET_VERSION,
                "interpretation": "static_indicator_not_verified_vulnerability",
            }
        )


def analyze_python(record: dict[str, Any], text: str, collector: FindingCollector) -> dict[str, Any]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(text, filename=record["relative_path"], type_comments=True)
    except (SyntaxError, ValueError, MemoryError) as exc:
        return {
            "static_analysis_status": "python_ast_parse_error",
            "ast_parser": PYTHON_AST_VERSION,
            "ast_parse_ok": False,
            "ast_parse_error_type": type(exc).__name__,
            "ast_parse_error_line": getattr(exc, "lineno", None),
            "ast_nodes": None,
            "ast_max_depth": None,
            "function_count": None,
            "class_count": None,
            "import_count": None,
            "cyclomatic_complexity": None,
            "max_function_complexity": None,
        }
    nodes = list(ast.walk(tree))
    functions = [node for node in nodes if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    imports = [node for node in nodes if isinstance(node, (ast.Import, ast.ImportFrom))]
    for node in nodes:
        if isinstance(node, ast.Call):
            symbol = dotted_name(node.func)
            if symbol:
                matched = matches_python_rule(symbol)
                if matched:
                    collector.add(
                        matched[0], matched[1], "python_ast_call", symbol,
                        getattr(node, "lineno", 1), getattr(node, "end_lineno", None),
                        getattr(node, "col_offset", None), getattr(node, "end_col_offset", None),
                    )
            if symbol == "open" and len(node.args) >= 2:
                mode = safe_string_constant(node.args[1])
                if mode and any(character in mode for character in "wax+"):
                    collector.add(
                        "API_FILE_WRITE", "filesystem_write", "python_ast_call", "open(write_mode)",
                        getattr(node, "lineno", 1), getattr(node, "end_lineno", None),
                        getattr(node, "col_offset", None), getattr(node, "end_col_offset", None),
                    )
        elif isinstance(node, ast.Subscript) and dotted_name(node.value) == "os.environ":
            collector.add(
                "API_ENV_ACCESS", "environment_access", "python_ast_subscript", "os.environ",
                getattr(node, "lineno", 1), getattr(node, "end_lineno", None),
                getattr(node, "col_offset", None), getattr(node, "end_col_offset", None),
            )
    function_complexities = [1 + decision_points(function, skip_nested_functions=True) for function in functions]
    return {
        "static_analysis_status": "python_ast_parsed",
        "ast_parser": PYTHON_AST_VERSION,
        "ast_parse_ok": True,
        "ast_parse_error_type": None,
        "ast_parse_error_line": None,
        "ast_nodes": len(nodes),
        "ast_max_depth": ast_depth(tree),
        "function_count": len(functions),
        "class_count": sum(isinstance(node, ast.ClassDef) for node in nodes),
        "import_count": len(imports),
        "cyclomatic_complexity": 1 + decision_points(tree),
        "max_function_complexity": max(function_complexities, default=None),
    }


def analyze_lexical(record: dict[str, Any], text: str, collector: FindingCollector) -> None:
    for line_number, line in enumerate(text.splitlines(), start=1):
        for rule in LEXICAL_RULES:
            for match in rule.pattern.finditer(line):
                collector.add(
                    rule.rule_id, rule.category, "lexical_regex_v1", rule.symbol,
                    line_number, col_start=match.start(), col_end=match.end(),
                )


def analyze_obfuscation(text: str, collector: FindingCollector) -> None:
    base64_pattern = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])")
    for line_number, line in enumerate(text.splitlines(), start=1):
        for match in base64_pattern.finditer(line):
            collector.add("ENC_BASE64_LONG", "encoding_indicator", "lexical_encoding_v1", "base64_like_run", line_number, col_start=match.start(), col_end=match.end(), metric_value=len(match.group(0)))
        hex_count = len(re.findall(r"\\x[0-9A-Fa-f]{2}", line))
        if hex_count >= 8:
            collector.add("ENC_HEX_ESCAPE_DENSE", "encoding_indicator", "lexical_encoding_v1", "hex_escape_density", line_number, metric_value=hex_count)
        unicode_count = len(re.findall(r"\\u[0-9A-Fa-f]{4}", line))
        if unicode_count >= 8:
            collector.add("ENC_UNICODE_ESCAPE_DENSE", "encoding_indicator", "lexical_encoding_v1", "unicode_escape_density", line_number, metric_value=unicode_count)
        if len(line) >= 1000:
            collector.add("ENC_LONG_LINE", "encoding_indicator", "lexical_encoding_v1", "long_line", line_number, metric_value=len(line))
        if len(line) >= 200:
            value = entropy(line)
            if value >= 5.0:
                collector.add("ENC_HIGH_ENTROPY_LINE", "encoding_indicator", "lexical_encoding_v1", "line_entropy", line_number, metric_value=round(value, 6))


def analyze_records(records: list[dict[str, Any]], max_findings_per_rule_per_file: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    status_counts: Counter[str] = Counter()
    parse_by_extension: dict[str, Counter[str]] = defaultdict(Counter)
    for record in records:
        defaults = {
            "static_analysis_status": "not_applicable",
            "ast_parser": None,
            "ast_parse_ok": None,
            "ast_parse_error_type": None,
            "ast_parse_error_line": None,
            "ast_nodes": None,
            "ast_max_depth": None,
            "function_count": None,
            "class_count": None,
            "import_count": None,
            "cyclomatic_complexity": None,
            "max_function_complexity": None,
            "sensitive_api_hits": 0,
            "obfuscation_indicator_count": 0,
            "static_findings_truncated": 0,
        }
        record.update(defaults)
        text = record.get("normalized_text")
        extension = record["extension"]
        if text is None:
            record["static_analysis_status"] = "not_decoded"
        elif extension == ".py":
            collector = FindingCollector(record, max_findings_per_rule_per_file)
            record.update(analyze_python(record, text, collector))
            analyze_obfuscation(text, collector)
            findings.extend(collector.findings)
            record["sensitive_api_hits"] = sum(finding["category"] != "encoding_indicator" for finding in collector.findings)
            record["obfuscation_indicator_count"] = sum(finding["category"] == "encoding_indicator" for finding in collector.findings)
            record["static_findings_truncated"] = collector.truncated
        elif extension in CODE_EXTENSIONS:
            collector = FindingCollector(record, max_findings_per_rule_per_file)
            analyze_lexical(record, text, collector)
            analyze_obfuscation(text, collector)
            findings.extend(collector.findings)
            record["static_analysis_status"] = "lexical_only"
            record["sensitive_api_hits"] = sum(finding["category"] != "encoding_indicator" for finding in collector.findings)
            record["obfuscation_indicator_count"] = sum(finding["category"] == "encoding_indicator" for finding in collector.findings)
            record["static_findings_truncated"] = collector.truncated
        else:
            collector = FindingCollector(record, max_findings_per_rule_per_file)
            analyze_obfuscation(text, collector)
            findings.extend(collector.findings)
            record["static_analysis_status"] = "encoding_scan_only"
            record["obfuscation_indicator_count"] = len(collector.findings)
            record["static_findings_truncated"] = collector.truncated
        status_counts[record["static_analysis_status"]] += 1
        if extension:
            parse_by_extension[extension][record["static_analysis_status"]] += 1
    quality = {
        "ruleset_version": RULESET_VERSION,
        "python_ast_version": PYTHON_AST_VERSION,
        "finding_count": len(findings),
        "status_counts": dict(sorted(status_counts.items())),
        "finding_category_counts": dict(sorted(Counter(finding["category"] for finding in findings).items())),
        "rule_counts": dict(sorted(Counter(finding["rule_id"] for finding in findings).items())),
        "truncated_finding_count": sum(record["static_findings_truncated"] for record in records),
        "parse_status_by_extension": {
            extension: dict(sorted(counts.items())) for extension, counts in sorted(parse_by_extension.items())
        },
        "limitations": [
            "Only Python receives AST parsing in this version.",
            "Non-Python API findings use lexical rules and may match comments or strings.",
            "Findings are static indicators, not verified vulnerabilities or behavior.",
            "Cyclomatic complexity is decision-points-plus-one and is not a Radon score.",
        ],
    }
    return findings, quality
