from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any, Iterable

from .bias import contingency_statistics, wilson_interval


PYTHON_AST = "python_ast"
LEXICAL_CODE = "lexical_code"
DECODED_TEXT = "decoded_text"


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    category: str
    eligibility_modes: tuple[str, ...]
    method_limitation: str


_AST_LIMITATION = "AST call/name match indicates capability; it does not establish intent, data flow, or successful behavior."
_LEXICAL_LIMITATION = "Lexical matching can include comments, strings, examples, or unreachable code."
_MIXED_LIMITATION = "Python uses AST matching; other supported code uses lexical matching that can include comments or strings."
_ENCODING_LIMITATION = "Text-shape heuristics can flag minified, generated, compressed, or embedded data and are not proof of obfuscation."


RULE_SPECS: tuple[RuleSpec, ...] = (
    RuleSpec("API_DESERIALIZE", "deserialization", (PYTHON_AST,), _AST_LIMITATION),
    RuleSpec("API_DYNAMIC_CODE", "dynamic_execution", (PYTHON_AST, LEXICAL_CODE), _MIXED_LIMITATION),
    RuleSpec("API_DYNAMIC_IMPORT", "dynamic_import", (PYTHON_AST,), _AST_LIMITATION),
    RuleSpec("API_ENV_ACCESS", "environment_access", (PYTHON_AST, LEXICAL_CODE), _MIXED_LIMITATION),
    RuleSpec("API_FILE_DELETE", "filesystem_delete", (PYTHON_AST, LEXICAL_CODE), _MIXED_LIMITATION),
    RuleSpec("API_FILE_WRITE", "filesystem_write", (PYTHON_AST, LEXICAL_CODE), _MIXED_LIMITATION),
    RuleSpec("API_NETWORK", "network_access", (PYTHON_AST, LEXICAL_CODE), _MIXED_LIMITATION),
    RuleSpec("API_PACKAGE_INSTALL", "dependency_install", (LEXICAL_CODE,), _LEXICAL_LIMITATION),
    RuleSpec("API_PERSISTENCE", "persistence", (LEXICAL_CODE,), _LEXICAL_LIMITATION),
    RuleSpec("API_PRIVILEGE", "privilege_change", (PYTHON_AST, LEXICAL_CODE), _MIXED_LIMITATION),
    RuleSpec("API_PROCESS_EXEC", "process_execution", (PYTHON_AST, LEXICAL_CODE), _MIXED_LIMITATION),
    RuleSpec("API_SHELL_TOOL", "process_execution", (LEXICAL_CODE,), _LEXICAL_LIMITATION),
    RuleSpec("ENC_BASE64_LONG", "encoding_indicator", (DECODED_TEXT,), _ENCODING_LIMITATION),
    RuleSpec("ENC_HEX_ESCAPE_DENSE", "encoding_indicator", (DECODED_TEXT,), _ENCODING_LIMITATION),
    RuleSpec("ENC_HIGH_ENTROPY_LINE", "encoding_indicator", (DECODED_TEXT,), _ENCODING_LIMITATION),
    RuleSpec("ENC_LONG_LINE", "encoding_indicator", (DECODED_TEXT,), _ENCODING_LIMITATION),
    RuleSpec("ENC_UNICODE_ESCAPE_DENSE", "encoding_indicator", (DECODED_TEXT,), _ENCODING_LIMITATION),
)


def _category_specs(rule_specs: Iterable[RuleSpec]) -> tuple[RuleSpec, ...]:
    grouped: dict[str, list[RuleSpec]] = defaultdict(list)
    for spec in rule_specs:
        grouped[spec.category].append(spec)
    output = []
    for category, members in sorted(grouped.items()):
        modes = tuple(sorted({mode for member in members for mode in member.eligibility_modes}))
        limitations = sorted({member.method_limitation for member in members})
        output.append(RuleSpec(category, category, modes, " ".join(limitations)))
    return tuple(output)


def _file_is_eligible(row: dict[str, Any], modes: tuple[str, ...]) -> bool:
    status = row.get("static_analysis_status")
    return (
        (PYTHON_AST in modes and status == "python_ast_parsed")
        or (LEXICAL_CODE in modes and status == "lexical_only")
        or (DECODED_TEXT in modes and status != "not_decoded")
    )


def _signal_definitions(rule_specs: tuple[RuleSpec, ...]) -> list[tuple[str, RuleSpec]]:
    return [("rule", spec) for spec in rule_specs] + [
        ("category", spec) for spec in _category_specs(rule_specs)
    ]


def _signal_findings(
    findings: list[dict[str, Any]], signal_scope: str, signal_id: str
) -> list[dict[str, Any]]:
    field = "rule_id" if signal_scope == "rule" else "category"
    return [row for row in findings if row.get(field) == signal_id]


def _eligible_files(files: list[dict[str, Any]], spec: RuleSpec) -> list[dict[str, Any]]:
    return [row for row in files if _file_is_eligible(row, spec.eligibility_modes)]


def _loc_values(files: list[dict[str, Any]], spec: RuleSpec) -> tuple[int | None, int | None, str]:
    if DECODED_TEXT in spec.eligibility_modes:
        return None, None, "not_applicable_non_code_scanner"
    missing = sum(row.get("code_lines") is None for row in files)
    total = sum(int(row["code_lines"]) for row in files if row.get("code_lines") is not None)
    if total == 0:
        return 0, missing, "zero_denominator"
    return total, missing, "partial_missing" if missing else "complete"


def _presence_association(
    cases: list[dict[str, Any]], eligible_case_ids: set[str], positive_case_ids: set[str], labels: tuple[str, ...]
) -> dict[str, Any]:
    by_label = Counter(str(row["judgment"]) for row in cases if row["case_id"] in eligible_case_ids)
    positive = Counter(str(row["judgment"]) for row in cases if row["case_id"] in positive_case_ids)
    matrix = [[positive[label], by_label[label] - positive[label]] for label in labels]
    return contingency_statistics(matrix)


def _analysis_row(
    *,
    signal_scope: str,
    spec: RuleSpec,
    cases: list[dict[str, Any]],
    files: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    confidence: float,
    stratum_type: str,
    stratum_value: str,
    association: dict[str, Any] | None = None,
) -> dict[str, Any]:
    case_ids = {str(row["case_id"]) for row in cases}
    eligible_file_rows = [row for row in _eligible_files(files, spec) if row["case_id"] in case_ids]
    eligible_case_ids = {str(row["case_id"]) for row in eligible_file_rows}
    signal_rows = [row for row in findings if row["case_id"] in case_ids]
    positive_case_ids = {str(row["case_id"]) for row in signal_rows}
    unknown_positive = positive_case_ids - eligible_case_ids
    if unknown_positive:
        raise ValueError(
            f"{signal_scope} {spec.rule_id} has findings outside its eligible files: {sorted(unknown_positive)[0]}"
        )
    eligible_total = len(eligible_case_ids)
    positives = len(positive_case_ids)
    ci_low, ci_high = wilson_interval(positives, eligible_total, confidence)
    loc, loc_missing, loc_status = _loc_values(eligible_file_rows, spec)
    return {
        "signal_scope": signal_scope,
        "signal_id": spec.rule_id,
        "category": spec.category,
        "stratum_type": stratum_type,
        "stratum_value": stratum_value,
        "case_count": len(cases),
        "eligible_case_count": eligible_total,
        "ineligible_case_count": len(cases) - eligible_total,
        "cases_with_finding": positives,
        "finding_count": len(signal_rows),
        "case_prevalence_all": positives / len(cases) if cases else None,
        "case_prevalence_eligible": positives / eligible_total if eligible_total else None,
        "prevalence_ci_low": ci_low,
        "prevalence_ci_high": ci_high,
        "confidence_level": confidence,
        "findings_per_all_cases": len(signal_rows) / len(cases) if cases else None,
        "findings_per_eligible_case": len(signal_rows) / eligible_total if eligible_total else None,
        "eligible_code_lines": loc,
        "eligible_files_missing_code_lines": loc_missing,
        "loc_denominator_status": loc_status,
        "findings_per_1000_eligible_code_lines": (
            len(signal_rows) * 1000.0 / loc if loc is not None and loc > 0 else None
        ),
        "eligibility_modes": ";".join(spec.eligibility_modes),
        "method_limitation": spec.method_limitation,
        "judgment_presence_cramers_v": association.get("cramers_v") if association else None,
        "judgment_presence_chi_square": association.get("chi_square") if association else None,
        "judgment_presence_df": association.get("degrees_of_freedom") if association else None,
        "judgment_presence_expected_cells_below_5": association.get("expected_cells_below_5") if association else None,
    }


def analyze_security_signals(
    cases: list[dict[str, Any]],
    files: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    labels: tuple[str, ...],
    confidence: float,
    rule_specs: tuple[RuleSpec, ...] = RULE_SPECS,
) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for signal_scope, spec in _signal_definitions(rule_specs):
        signal_rows = _signal_findings(findings, signal_scope, spec.rule_id)
        eligible = _eligible_files(files, spec)
        eligible_ids = {str(row["case_id"]) for row in eligible}
        positive_ids = {str(row["case_id"]) for row in signal_rows}
        association = _presence_association(cases, eligible_ids, positive_ids, labels)
        output.append(
            _analysis_row(
                signal_scope=signal_scope, spec=spec, cases=cases, files=files,
                findings=signal_rows, confidence=confidence, stratum_type="overall",
                stratum_value="all", association=association,
            )
        )
        for label in labels:
            label_cases = [row for row in cases if row["judgment"] == label]
            label_ids = {str(row["case_id"]) for row in label_cases}
            output.append(
                _analysis_row(
                    signal_scope=signal_scope, spec=spec, cases=label_cases,
                    files=[row for row in files if row["case_id"] in label_ids],
                    findings=[row for row in signal_rows if row["case_id"] in label_ids],
                    confidence=confidence, stratum_type="judgment", stratum_value=label,
                    association=association,
                )
            )
    return output


def security_by_source(
    cases: list[dict[str, Any]],
    files: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    rule_specs: tuple[RuleSpec, ...] = RULE_SPECS,
    confidence: float = 0.95,
) -> list[dict[str, Any]]:
    output = []
    for source in sorted({str(row["source"]) for row in cases}):
        source_cases = [row for row in cases if row["source"] == source]
        ids = {str(row["case_id"]) for row in source_cases}
        source_files = [row for row in files if row["case_id"] in ids]
        source_findings = [row for row in findings if row["case_id"] in ids]
        for signal_scope, spec in _signal_definitions(rule_specs):
            signal_rows = _signal_findings(source_findings, signal_scope, spec.rule_id)
            row = _analysis_row(
                signal_scope=signal_scope, spec=spec, cases=source_cases, files=source_files,
                findings=signal_rows, confidence=confidence, stratum_type="source",
                stratum_value=source,
            )
            row["source"] = source
            output.append(row)
    return output


def security_by_source_judgment(
    cases: list[dict[str, Any]],
    files: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    labels: tuple[str, ...],
    rule_specs: tuple[RuleSpec, ...] = RULE_SPECS,
    confidence: float = 0.95,
) -> list[dict[str, Any]]:
    output = []
    sources = sorted({str(row["source"]) for row in cases})
    for source in sources:
        for label in labels:
            subset = [
                row for row in cases
                if row["source"] == source and row["judgment"] == label
            ]
            ids = {str(row["case_id"]) for row in subset}
            subset_files = [row for row in files if row["case_id"] in ids]
            subset_findings = [row for row in findings if row["case_id"] in ids]
            for signal_scope, spec in _signal_definitions(rule_specs):
                signal_rows = _signal_findings(subset_findings, signal_scope, spec.rule_id)
                row = _analysis_row(
                    signal_scope=signal_scope, spec=spec, cases=subset,
                    files=subset_files, findings=signal_rows, confidence=confidence,
                    stratum_type="source_judgment",
                    stratum_value=f"{source}|{label}",
                )
                row["source"] = source
                row["judgment"] = label
                output.append(row)
    return output


def _quantile(sorted_values: list[int], probability: float) -> int:
    if not sorted_values:
        return 0
    index = round((len(sorted_values) - 1) * probability)
    return sorted_values[index]


def security_by_size(
    cases: list[dict[str, Any]],
    files: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    rule_specs: tuple[RuleSpec, ...] = RULE_SPECS,
    confidence: float = 0.95,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    positive_values = sorted(
        int(row["total_code_lines"]) for row in cases
        if row.get("total_code_lines") is not None and int(row["total_code_lines"]) > 0
    )
    q1, q2, q3 = (_quantile(positive_values, p) for p in (0.25, 0.50, 0.75))

    def stratum(row: dict[str, Any]) -> str:
        value = row.get("total_code_lines")
        if value is None:
            return "missing_code_lines"
        value = int(value)
        if value <= 0:
            return "no_code"
        if value <= q1:
            return "positive_q1"
        if value <= q2:
            return "positive_q2"
        if value <= q3:
            return "positive_q3"
        return "positive_q4"

    strata = ("missing_code_lines", "no_code", "positive_q1", "positive_q2", "positive_q3", "positive_q4")
    output = []
    for name in strata:
        stratum_cases = [row for row in cases if stratum(row) == name]
        ids = {str(row["case_id"]) for row in stratum_cases}
        stratum_files = [row for row in files if row["case_id"] in ids]
        stratum_findings = [row for row in findings if row["case_id"] in ids]
        for signal_scope, spec in _signal_definitions(rule_specs):
            signal_rows = _signal_findings(stratum_findings, signal_scope, spec.rule_id)
            row = _analysis_row(
                signal_scope=signal_scope, spec=spec, cases=stratum_cases, files=stratum_files,
                findings=signal_rows, confidence=confidence, stratum_type="code_size",
                stratum_value=name,
            )
            row["code_size_stratum"] = name
            output.append(row)
    thresholds = {
        "definition": "quartiles_among_cases_with_positive_total_code_lines",
        "positive_case_count": len(positive_values),
        "q1_max_code_lines": q1,
        "q2_max_code_lines": q2,
        "q3_max_code_lines": q3,
    }
    return output, thresholds


def validate_rule_registry(findings: list[dict[str, Any]], rule_specs: tuple[RuleSpec, ...] = RULE_SPECS) -> None:
    known = {spec.rule_id: spec.category for spec in rule_specs}
    for row in findings:
        rule_id = str(row["rule_id"])
        if rule_id not in known:
            raise ValueError(f"Finding uses an unregistered P1 rule: {rule_id}")
        if str(row["category"]) != known[rule_id]:
            raise ValueError(f"Finding category disagrees with rule registry: {rule_id}")
