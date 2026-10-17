from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterable


def _case_groups(
    cases: list[dict[str, Any]], labels: tuple[str, ...]
) -> Iterable[tuple[str, str, list[dict[str, Any]]]]:
    yield "overall", "all", cases
    for label in labels:
        yield "judgment", label, [row for row in cases if row.get("judgment") == label]
    for source in sorted({str(row["source"]) for row in cases}):
        yield "source", source, [row for row in cases if str(row.get("source")) == source]


def _blank_row(analysis_type: str, group_type: str, group_value: str) -> dict[str, Any]:
    return {
        "analysis_type": analysis_type,
        "group_type": group_type,
        "group_value": group_value,
        "extension": None,
        "status": None,
        "error_type": None,
        "case_count": None,
        "eligible_file_count": None,
        "success_file_count": None,
        "error_file_count": None,
        "success_rate": None,
        "status_file_count": None,
        "cases_with_python_files": None,
        "cases_without_python_files": None,
        "cases_with_successful_ast": None,
        "cases_without_successful_ast": None,
        "cases_with_parse_error": None,
        "denominator_definition": None,
    }


def parser_coverage_rows(
    cases: list[dict[str, Any]], files: list[dict[str, Any]], labels: tuple[str, ...]
) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    files_by_case: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in files:
        files_by_case[str(row["case_id"])].append(row)

    for group_type, group_value, subset in _case_groups(cases, labels):
        ids = {str(row["case_id"]) for row in subset}
        py_files = [
            row for row in files
            if row["case_id"] in ids and row.get("extension") == ".py"
        ]
        successes = sum(row.get("static_analysis_status") == "python_ast_parsed" for row in py_files)
        errors = sum(row.get("static_analysis_status") == "python_ast_parse_error" for row in py_files)
        summary = _blank_row("python_ast_summary", group_type, group_value)
        summary.update(
            case_count=len(subset), eligible_file_count=len(py_files),
            success_file_count=successes, error_file_count=errors,
            success_rate=successes / len(py_files) if py_files else None,
            denominator_definition="files_with_extension_py",
        )
        output.append(summary)

        with_python = 0
        with_success = 0
        with_error = 0
        for case_id in ids:
            owned = files_by_case.get(case_id, [])
            with_python += any(row.get("extension") == ".py" for row in owned)
            with_success += any(row.get("static_analysis_status") == "python_ast_parsed" for row in owned)
            with_error += any(row.get("static_analysis_status") == "python_ast_parse_error" for row in owned)
        case_row = _blank_row("case_ast_coverage", group_type, group_value)
        case_row.update(
            case_count=len(subset), cases_with_python_files=with_python,
            cases_without_python_files=len(subset) - with_python,
            cases_with_successful_ast=with_success,
            cases_without_successful_ast=len(subset) - with_success,
            cases_with_parse_error=with_error,
            denominator_definition="cases_in_group",
        )
        output.append(case_row)

    for extension in sorted({str(row.get("extension") or "[no_extension]") for row in files}):
        subset = [row for row in files if str(row.get("extension") or "[no_extension]") == extension]
        statuses = Counter(str(row.get("static_analysis_status")) for row in subset)
        for status in sorted(statuses):
            row = _blank_row("extension_status", "extension", extension)
            row.update(
                extension=extension, status=status, eligible_file_count=len(subset),
                status_file_count=statuses[status],
                denominator_definition="files_with_extension",
            )
            output.append(row)

    statuses = Counter(str(row.get("static_analysis_status")) for row in files)
    for status in sorted(statuses):
        row = _blank_row("analysis_mode_summary", "overall", "all")
        row.update(
            status=status, eligible_file_count=len(files), status_file_count=statuses[status],
            denominator_definition="all_canonical_files",
        )
        output.append(row)

    errors = Counter(
        str(row.get("ast_parse_error_type") or "[unknown]")
        for row in files if row.get("static_analysis_status") == "python_ast_parse_error"
    )
    for error_type in sorted(errors):
        row = _blank_row("python_error_type", "overall", "all")
        row.update(
            error_type=error_type,
            eligible_file_count=sum(errors.values()), status_file_count=errors[error_type],
            denominator_definition="python_ast_parse_error_files",
        )
        output.append(row)
    return output
