from __future__ import annotations

import csv
import json
import shutil
from pathlib import Path
from typing import Any

from .io import sha256_file


def verified_copy(source: Path, destination: Path, expected_hash: str) -> dict[str, Any]:
    if not source.is_file():
        raise ValueError(f"Integration source artifact does not exist: {source}")
    actual = sha256_file(source)
    if actual != expected_hash:
        raise ValueError(f"Integration source hash mismatch: {source}")
    if destination.exists():
        raise ValueError(f"Refusing to overwrite integrated artifact: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    copied_hash = sha256_file(destination)
    if copied_hash != expected_hash:
        raise RuntimeError(f"Integrated artifact copy hash mismatch: {destination}")
    return {
        "source": str(source),
        "destination": str(destination),
        "sha256": copied_hash,
        "size_bytes": destination.stat().st_size,
    }


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _find(rows: list[dict[str, str]], **values: str) -> dict[str, str]:
    return next(row for row in rows if all(row.get(key) == value for key, value in values.items()))


def build_eda_insights(
    checkpoint2: Path, checkpoint3: Path, checkpoint4: Path
) -> str:
    source_stats = read_csv(checkpoint2 / "tables" / "source_association_statistics.csv")[0]
    split = read_json(checkpoint2 / "split_validation.json")
    clusters = read_csv(checkpoint2 / "tables" / "duplicate_cluster_summary.csv")
    security = read_csv(checkpoint3 / "tables" / "security_signal_analysis.csv")
    budgets = read_csv(checkpoint4 / "tables" / "context_budget_analysis.csv")
    parser = read_csv(checkpoint4 / "tables" / "parser_coverage.csv")
    quality = read_csv(checkpoint4 / "tables" / "label_quality.csv")

    non_singletons = [row for row in clusters if int(row["cluster_size"]) > 1]
    cases_non_singleton = sum(int(row["cluster_size"]) for row in non_singletons)
    dynamic = _find(security, signal_scope="rule", signal_id="API_DYNAMIC_CODE", stratum_type="overall")
    network = _find(security, signal_scope="rule", signal_id="API_NETWORK", stratum_type="overall")
    budget_8192 = _find(budgets, metric="total_tokens", group_type="overall", budget_tokens="8192")
    budget_65536 = _find(budgets, metric="total_tokens", group_type="overall", budget_tokens="65536")
    py = _find(parser, analysis_type="python_ast_summary", group_type="overall")
    ast_cases = _find(parser, analysis_type="case_ast_coverage", group_type="overall")
    manual = _find(quality, analysis_type="field_availability", field="manual_review_required", group_type="overall")
    rationale = _find(quality, analysis_type="field_availability", field="label_rationale", group_type="overall")

    insights = [
        (
            "RQ-EDA3: Can source identify benchmark judgments?",
            f"Source × judgment Cramér's V is {float(source_stats['cramers_v']):.6f} across {source_stats['n']} cases; {source_stats['zero_cell_count']} cells are zero.",
            "`tables/source_label_analysis.csv` and `tables/source_association_statistics.csv`; case-level contingency analysis.",
            "Source carries substantial benchmark-label information and can support shortcut learning.",
            "Association is not causation and may reflect collection or generation policy; sparse cells affect asymptotic inference.",
            "Exclude source from deployable detection features and report source-stratified evaluation.",
            "OBSERVED",
        ),
        (
            "RQ-EDA3: Would case-level random splitting leak related samples?",
            f"{len(non_singletons)} non-singleton connected components contain {cases_non_singleton} cases. The random split crosses {split['random_stratified']['cluster_leakage']['crossing_cluster_count']} components; the grouped split crosses {split['cluster_grouped']['cluster_leakage']['crossing_cluster_count']}.",
            "`tables/duplicate_cluster_summary.csv`, `tables/split_manifest.csv`, and `split_validation.json`.",
            "Known duplicate/family/near-duplicate relationships can cross a naive random split.",
            "Components include transitive weak near-duplicate links and do not prove all-pairs equivalence.",
            "Use cluster-grouped evaluation as the proposed primary protocol and source holdout as a stress test.",
            "OBSERVED / PROPOSED",
        ),
        (
            "RQ-EDA2: How prevalent are P1 static API indicators?",
            f"`API_DYNAMIC_CODE` appears in {dynamic['cases_with_finding']} of {dynamic['eligible_case_count']} eligible cases ({100 * float(dynamic['case_prevalence_eligible']):.3f}%); `API_NETWORK` appears in {network['cases_with_finding']} of {network['eligible_case_count']} ({100 * float(network['case_prevalence_eligible']):.3f}%).",
            "`tables/security_signal_analysis.csv`; matcher-eligible case denominators and eligible code-line rates.",
            "Static indicators are common enough to support API/Privilege View experiments.",
            "AST name matching lacks data flow and intent; lexical rules can match comments and strings; prevalence is not vulnerability prevalence.",
            "Retain evidence spans and matcher type, then validate with ablation and reviewed false-positive samples.",
            "OBSERVED",
        ),
        (
            "RQ-EDA2/RQ-EDA4: How much case context exceeds hypothetical budgets?",
            f"Using `unicode_wordpunct_v1`, {budget_8192['overflow_case_count']} of {budget_8192['eligible_case_count']} cases ({100 * float(budget_8192['overflow_proportion']):.3f}%) exceed 8,192 proxy tokens; {budget_65536['overflow_case_count']} ({100 * float(budget_65536['overflow_proportion']):.3f}%) exceed 65,536.",
            "`tables/context_budget_analysis.csv`; strict token-count-greater-than-budget computation.",
            "Full-context processing may require selection or chunking for a nontrivial subset.",
            "The tokenizer is an offline lexical proxy and cannot establish model context-window overflow.",
            "Compare root manifest, selected evidence, and full-case context under an explicitly chosen model tokenizer before model experiments.",
            "OBSERVED / PROPOSED",
        ),
        (
            "RQ-EDA2: What is the usable Code AST View coverage?",
            f"Python AST parsing succeeds for {py['success_file_count']} of {py['eligible_file_count']} `.py` files ({100 * float(py['success_rate']):.3f}%). {ast_cases['cases_without_successful_ast']} cases have no successfully parsed Python file.",
            "`tables/parser_coverage.csv`; `.py` file denominator and case ownership joins.",
            "Python AST coverage is high among eligible files but does not cover every case or other languages structurally.",
            "Cases without Python AST coverage can still contain non-Python code analyzed only lexically.",
            "Treat Code AST View availability explicitly and add language parsers based on extension prevalence and error impact.",
            "OBSERVED",
        ),
        (
            "RQ-EDA1: Are review and rationale fields uniformly available?",
            f"`manual_review_required` is available for {manual['available_case_count']} of {manual['denominator_case_count']} cases; `label_rationale` for {rationale['available_case_count']}.",
            "`tables/label_quality.csv`; hash-verified ground-truth case metadata.",
            "Review metadata is conditional and reflects parts of the annotation process.",
            "Availability is not assumed missing at random and the fields may encode post-hoc label information.",
            "Exclude review metadata from predictor inputs; use it for audit sampling and annotation-quality analysis only.",
            "OBSERVED",
        ),
    ]
    lines = [
        "# SkillTrustBench P1.5 EDA Insights",
        "",
        "> Integrated evidence from Checkpoints 2–4. Dataset labels are benchmark annotations; static findings are not verified behavior.",
        "",
    ]
    fields = (
        "Research question", "Observation", "Evidence artifact and computation",
        "Interpretation", "Limitations/confounders", "Architecture implication", "Confidence/status",
    )
    for index, values in enumerate(insights, start=1):
        lines.append(f"## Insight {index}")
        lines.append("")
        for field, value in zip(fields, values):
            lines.append(f"- **{field}:** {value}")
        lines.append("")
    lines.extend([
        "## Boundary",
        "",
        "No OWASP ASI01/ASI02 mapping, semantic-capability alignment, source-to-sink analysis, detector performance, runtime behavior, or causal effect is claimed by P1.5.",
        "",
    ])
    return "\n".join(lines)


def build_readiness_report(
    checkpoint2: Path, checkpoint3: Path, checkpoint4: Path, p1_manifest: dict[str, Any]
) -> str:
    split = read_json(checkpoint2 / "split_validation.json")
    security_validation = read_json(checkpoint3 / "security_validation.json")
    context_validation = read_json(checkpoint4 / "context_label_validation.json")
    license_status = p1_manifest["inputs"].get("license_status", "unverified")
    rows = [
        ("Dataset identity and integrity", "CONDITIONAL", f"Archive and ground-truth hashes are frozen; license status is `{license_status}` and exact upstream revision semantics remain unresolved."),
        ("Leakage-controlled splitting", "READY WITH PROPOSED POLICY", f"Cluster-grouped split has {split['cluster_grouped']['cluster_leakage']['crossing_cluster_count']} known crossing clusters; source coverage differs by partition."),
        ("Static rule baseline", "READY FOR RESEARCH BASELINE", f"{security_validation['finding_count']} findings reconcile, with matcher-specific denominators and zero truncation; false-positive rates are not validated."),
        ("Code AST View", "PARTIAL", f"Python parses {context_validation['python_parse_success_count']} of {context_validation['python_file_count']} eligible files; other languages lack structural parsers."),
        ("API/Privilege View", "PARTIAL", "Static call/lexical indicators exist, but source-to-sink flow, reachability, privilege semantics and runtime confirmation are absent."),
        ("Semantic View", "NOT READY", "No declared-versus-inferred capability alignment or semantic evidence model has been implemented."),
        ("Context selection", "PARTIAL", "Proxy-budget analysis is reproducible, but no model tokenizer or reserved prompt/output budget has been approved."),
        ("Label-quality controls", "CONDITIONAL", "Core labels are complete; review/rationale/family metadata is conditional and must be excluded from predictor inputs."),
        ("Ablation and detector evaluation", "NOT READY", "No detector, calibrated score, ablation, runtime/cost experiment, or held-out performance result has been produced."),
    ]
    lines = [
        "# SkillTrustBench Benchmark Readiness Report",
        "",
        "## Readiness conclusion",
        "",
        "**PROPOSED conclusion:** this frozen local revision is conditionally ready for leakage-aware static baseline experiments. It is not ready for final detector-performance, generalization, deployment, or behavioral-security claims.",
        "",
        "| Area | Status | Evidence-based assessment |",
        "|---|---|---|",
    ]
    lines.extend(f"| {area} | **{status}** | {assessment} |" for area, status, assessment in rows)
    lines.extend([
        "",
        "## Required protocol for subsequent experiments",
        "",
        "1. Freeze and cite the recorded archive and ground-truth hashes; resolve license terms before redistribution or remote processing.",
        "2. Use the proposed leakage-cluster-grouped split as the primary split, report source composition, and retain source holdout as a stress test.",
        "3. Preserve three benchmark judgments. Report class-wise metrics, macro-F1, FPR, denominators and confidence intervals.",
        "4. Compare rule-only, Semantic-only, Code-AST-only, API/Privilege-only and fused views on identical case assignments.",
        "5. Record unavailable views per case rather than treating them as negative evidence.",
        "6. Validate static-indicator false positives through reviewed samples before interpreting them as security findings.",
        "7. Select a model tokenizer and context construction policy before reporting model-context overflow or cost.",
        "",
        "## Unresolved blockers",
        "",
        "- Dataset license and exact upstream revision semantics.",
        "- Structural parsers for non-Python languages.",
        "- Semantic capability schema and evidence annotation protocol.",
        "- Source-to-sink and cross-file analysis.",
        "- Baseline detector definitions, calibration, ablations and reviewed error analysis.",
        "- Any dynamic validation requires a separately approved isolated lab.",
        "",
    ])
    return "\n".join(lines)
