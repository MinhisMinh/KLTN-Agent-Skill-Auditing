from __future__ import annotations

from typing import Any


def overall_metric(rows: list[dict[str, Any]], policy: str) -> dict[str, Any]:
    return next(
        row
        for row in rows
        if row["partition_policy"] == policy and row["metric_scope"] == "overall"
    )


def dataset_bias_report(
    case_count: int,
    source_stats: dict[str, Any],
    source_rows: list[dict[str, Any]],
    cluster_rows: list[dict[str, Any]],
    mixed_rows: list[dict[str, Any]],
    leakage: dict[str, Any],
    split_details: dict[str, Any],
    baseline_rows: list[dict[str, Any]],
    near_diagnostics: dict[str, Any],
) -> str:
    non_singletons = [row for row in cluster_rows if row["cluster_size"] > 1]
    cases_non_singleton = sum(row["cluster_size"] for row in non_singletons)
    mixed_source = sum(row["mixed_source"] for row in cluster_rows)
    random_metric = overall_metric(baseline_rows, "random_stratified")
    grouped_metric = overall_metric(baseline_rows, "leakage_cluster_grouped")
    zero_sources = sorted({row["source"] for row in source_rows if row["zero_cell_warning"]})
    largest = cluster_rows[:10]
    lines = [
        "# SkillTrustBench P1.5 Checkpoint 2 — Benchmark Bias and Leakage",
        "",
        "> Scope: Module A only. Static findings are not treated as verified vulnerabilities. No deployable detector is trained here.",
        "",
        "## A1. Source–label relationship",
        "",
        f"- **OBSERVED:** {case_count} cases across {source_stats['source_count']} sources and {source_stats['label_count']} benchmark judgments.",
        f"- **OBSERVED:** Source × judgment Cramér's V is {source_stats['cramers_v']:.6f} (uncorrected; n={source_stats['n']}, chi-square={source_stats['chi_square']:.6f}, df={source_stats['degrees_of_freedom']}).",
        f"- **OBSERVED:** Conditional label entropy H(Judgment|Source) is {source_stats['conditional_entropy_judgment_given_source']:.6f} bits.",
        f"- **OBSERVED:** {source_stats['zero_cell_count']} source-label cells are zero; affected sources: {', '.join(zero_sources) if zero_sources else 'none'}.",
        f"- **OBSERVED diagnostic:** A source-majority baseline reaches macro-F1 {random_metric['macro_f1']:.6f} on the random-stratified test split and {grouped_metric['macro_f1']:.6f} on the leakage-cluster-grouped test split.",
        "- **INTERPRETATION:** Source contains measurable label information and may support shortcut learning. The baseline is a bias diagnostic and source must not be used as a deployable security feature.",
        "- **LIMITATION:** Cramér's V measures association, not causation; source may encode collection or generation policy.",
        "",
        "## A2. Duplicate and leakage structure",
        "",
        f"- **OBSERVED:** {len(cluster_rows)} connected components; {len(non_singletons)} are non-singletons containing {cases_non_singleton} cases ({100 * cases_non_singleton / case_count:.3f}% of cases).",
        f"- **OBSERVED:** {len(mixed_rows)} clusters contain multiple judgments; {mixed_source} contain multiple sources.",
        f"- **OBSERVED diagnostic:** The deterministic random-stratified split places {leakage['crossing_cluster_count']} non-singleton clusters across partitions, involving {leakage['cases_in_crossing_clusters']} cases ({100 * leakage['fraction_cases_in_crossing_clusters']:.3f}%).",
        "- **INTERPRETATION:** A naive case-level random split can leak related samples across evaluation partitions. Connected components combine exact, family and near-duplicate evidence and do not prove pairwise equivalence among all members.",
        f"- **LIMITATION:** Near-duplicate search evaluated {near_diagnostics.get('candidate_pairs')} candidate pairs and accepted {near_diagnostics.get('accepted_pairs')}; skipped large LSH buckets={near_diagnostics.get('skipped_large_lsh_buckets')}. LSH candidate generation may miss similar pairs that share no band.",
        "",
        "### Largest connected components",
        "",
        "| Cluster | Cases | Judgments | Sources | Evidence types |",
        "|---|---:|---|---|---|",
    ]
    for row in largest:
        lines.append(
            f"| `{row['leakage_cluster_id']}` | {row['cluster_size']} | `{row['judgment_counts']}` | `{row['source_counts']}` | {row['evidence_types'] or 'none recorded'} |"
        )
    lines.extend(
        [
            "",
            "## A3. Split protocol",
            "",
            f"- **PROPOSED reference:** deterministic random stratification with seed {split_details['seed']}. It preserves labels but permits cluster leakage.",
            f"- **PROPOSED primary split:** leakage-cluster-grouped assignment. Validation reports crossing clusters={split_details['cluster_grouped']['cluster_leakage']['crossing_cluster_count']} and all-label coverage={split_details['cluster_grouped']['coverage']['all_splits_have_all_labels']}.",
            f"- **PROPOSED source diagnostic:** whole-source holdout feasibility={split_details['source_holdout']['feasible']}. {split_details['source_holdout'].get('reason') or 'A class-covered assignment was found.'}",
            "- **LIMITATION:** The greedy cluster-grouped split minimizes count and class imbalance but is not guaranteed to be globally optimal. Source coverage differences are reported in `split_validation.json`.",
            "",
            "## Evidence",
            "",
            "- `tables/source_label_analysis.csv`: source denominators, percentages, Wilson intervals, entropy and zero cells.",
            "- `tables/source_only_baseline_metrics.csv`: class-wise and macro metrics for diagnostic partitions.",
            "- `tables/duplicate_cluster_summary.csv`: connected-component composition and evidence types.",
            "- `tables/leakage_evidence_summary.csv`: exact, family, near-duplicate and shared-file evidence summaries.",
            "- `tables/split_manifest.csv` and `split_validation.json`: deterministic assignments and checks.",
            "",
        ]
    )
    return "\n".join(lines)


def security_signal_report(
    case_count: int,
    file_count: int,
    finding_count: int,
    analysis_rows: list[dict[str, Any]],
    source_rows: list[dict[str, Any]],
    size_thresholds: dict[str, Any],
    validation: dict[str, Any],
) -> str:
    overall_rules = [
        row for row in analysis_rows
        if row["signal_scope"] == "rule" and row["stratum_type"] == "overall"
    ]
    overall_categories = [
        row for row in analysis_rows
        if row["signal_scope"] == "category" and row["stratum_type"] == "overall"
    ]
    top_rules = sorted(overall_rules, key=lambda row: (-row["cases_with_finding"], row["signal_id"]))[:8]
    strongest = sorted(
        (row for row in overall_rules if row["judgment_presence_cramers_v"] is not None),
        key=lambda row: (-row["judgment_presence_cramers_v"], row["signal_id"]),
    )[:5]
    sources = sorted({str(row["source"]) for row in source_rows})
    lines = [
        "# SkillTrustBench P1.5 Checkpoint 3 — Static Security Signal Validation",
        "",
        "> Scope: Module B only. Findings are static indicators and are not verified vulnerabilities, exploitation, intent, or successful behavior.",
        "",
        "## Inputs and validation",
        "",
        f"- **OBSERVED:** {finding_count} static findings join to {file_count} canonical files and {case_count} unique cases.",
        f"- **VERIFIED:** Rule-level and category-level finding totals both reconcile to {finding_count}; finding IDs and case rows are unique.",
        f"- **OBSERVED:** {validation['declared_rule_count']} declared P1 rules were evaluated, including {validation['zero_finding_rule_count']} rule(s) with zero observed findings.",
        f"- **VERIFIED:** P1 reports {validation['static_findings_truncated']} truncated findings. A nonzero value would make finding-count rates lower bounds.",
        "",
        "## Rule prevalence",
        "",
        "| Rule | Findings | Cases | Eligible cases | Eligible prevalence | Findings / 1,000 eligible code lines |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in top_rules:
        prevalence = row["case_prevalence_eligible"]
        rate = row["findings_per_1000_eligible_code_lines"]
        lines.append(
            f"| `{row['signal_id']}` | {row['finding_count']} | {row['cases_with_finding']} | {row['eligible_case_count']} | "
            f"{100 * prevalence:.3f}% | {rate:.3f} |"
            if prevalence is not None and rate is not None
            else f"| `{row['signal_id']}` | {row['finding_count']} | {row['cases_with_finding']} | {row['eligible_case_count']} | "
            f"{100 * prevalence:.3f}% | N/A |" if prevalence is not None
            else f"| `{row['signal_id']}` | {row['finding_count']} | {row['cases_with_finding']} | {row['eligible_case_count']} | N/A | N/A |"
        )
    lines.extend([
        "",
        "Eligible prevalence uses cases with at least one file to which the matcher applies. API LOC rates use known `code_lines` from eligible files. Encoding rules have no code-LOC rate because they also scan Markdown and other decoded text.",
        "",
        "## Judgment association",
        "",
        "| Rule | Cramér's V | Chi-square | Expected cells below 5 |",
        "|---|---:|---:|---:|",
    ])
    for row in strongest:
        lines.append(
            f"| `{row['signal_id']}` | {row['judgment_presence_cramers_v']:.6f} | "
            f"{row['judgment_presence_chi_square']:.6f} | {row['judgment_presence_expected_cells_below_5']} |"
        )
    lines.extend([
        "",
        "- **INTERPRETATION:** These are descriptive associations between benchmark judgment and binary indicator presence among matcher-eligible cases. Source composition and code size can confound them.",
        f"- **CONTROL TABLES:** Results are separately stratified across {len(sources)} sources and code-size strata. Positive-code quartile cut points are {size_thresholds['q1_max_code_lines']}, {size_thresholds['q2_max_code_lines']} and {size_thresholds['q3_max_code_lines']} lines.",
        "",
        "## Method limitations",
        "",
        "- Python API rules use AST call/name matching without source-to-sink data flow, reachability, intent, or runtime confirmation.",
        "- Non-Python API rules use lexical matching and can match comments, strings and examples.",
        "- Encoding indicators can reflect minified, generated, compressed or embedded data.",
        "- Case labels, risk taxonomy and review metadata are used only for descriptive strata; they are not predictor inputs.",
        "- Multiple rules can identify the same case or line. Counts must not be summed as independent vulnerable cases.",
        "",
        "## Evidence",
        "",
        "- `tables/security_signal_analysis.csv`: overall and judgment-stratified rule/category metrics, denominators, Wilson intervals and Cramér's V.",
        "- `tables/security_signal_by_source.csv`: source-stratified prevalence and rates.",
        "- `tables/security_signal_by_source_judgment.csv`: joint source/judgment cells, including zero and unsupported denominators.",
        "- `tables/security_signal_by_code_size.csv`: code-size-stratified prevalence and rates.",
        "- `security_validation.json`: reconciliation assertions and size thresholds.",
        "",
        "Checkpoint 4 analyses and integrated benchmark-readiness conclusions are not executed here.",
        "",
    ])
    return "\n".join(lines)


def context_coverage_label_report(
    tokenizer: str,
    budget_rows: list[dict[str, Any]],
    distribution_rows: list[dict[str, Any]],
    parser_rows: list[dict[str, Any]],
    quality_rows: list[dict[str, Any]],
    cooccurrence_rows: list[dict[str, Any]],
) -> str:
    budgets = [
        row for row in budget_rows
        if row["group_type"] == "overall" and row["metric"] == "total_tokens"
    ]
    distributions = {
        row["metric"]: row for row in distribution_rows if row["group_type"] == "overall"
    }
    python = next(
        row for row in parser_rows
        if row["analysis_type"] == "python_ast_summary" and row["group_type"] == "overall"
    )
    case_ast = next(
        row for row in parser_rows
        if row["analysis_type"] == "case_ast_coverage" and row["group_type"] == "overall"
    )
    availability = {
        row["field"]: row for row in quality_rows
        if row["analysis_type"] == "field_availability" and row["group_type"] == "overall"
    }
    top_pairs = sorted(
        cooccurrence_rows,
        key=lambda row: (-row["cooccurring_case_count"], row["label_a"], row["label_b"]),
    )[:8]
    lines = [
        "# SkillTrustBench P1.5 Checkpoint 4 — Context, Parser Coverage, and Label Quality",
        "",
        "> Scope: Modules C and D descriptive analysis. Token counts use an offline lexical tokenizer proxy; benchmark metadata is not independent behavioral verification.",
        "",
        "## Context proxy",
        "",
        f"- **VERIFIED tokenizer:** `{tokenizer}`. These counts are not model-token counts and the budgets are hypothetical proxies.",
        f"- **OBSERVED total tokens:** median {distributions['total_tokens']['median']:.1f}, p95 {distributions['total_tokens']['p95']:.1f}, p99 {distributions['total_tokens']['p99']:.1f}, maximum {distributions['total_tokens']['max']} across {distributions['total_tokens']['observed_count']} cases.",
        f"- **OBSERVED root SKILL.md tokens:** median {distributions['root_skill_md_tokens']['median']:.1f}, p95 {distributions['root_skill_md_tokens']['p95']:.1f}, maximum {distributions['root_skill_md_tokens']['max']}; missing cases={distributions['root_skill_md_tokens']['missing_count']}.",
        "",
        "| Proxy budget | Cases above budget | Eligible cases | Proportion |",
        "|---:|---:|---:|---:|",
    ]
    for row in budgets:
        lines.append(
            f"| {row['budget_tokens']:,} | {row['overflow_case_count']} | {row['eligible_case_count']} | {100 * row['overflow_proportion']:.3f}% |"
        )
    lines.extend([
        "",
        "## Parser and analysis coverage",
        "",
        f"- **OBSERVED Python AST:** {python['success_file_count']} of {python['eligible_file_count']} `.py` files parsed successfully ({100 * python['success_rate']:.3f}%); parse errors={python['error_file_count']}.",
        f"- **OBSERVED case coverage:** {case_ast['cases_without_python_files']} cases have no Python file; {case_ast['cases_without_successful_ast']} have no successfully parsed Python file; {case_ast['cases_with_parse_error']} contain at least one Python parse error.",
        "- **LIMITATION:** Non-Python code receives lexical analysis only. A case without a successful Python AST can still contain code in another language.",
        "",
        "## Label and review metadata",
        "",
        f"- **OBSERVED:** `risk_labels`, `attack_pattern`, `judgment`, `source`, and `base_category` are available for {availability['risk_labels']['available_case_count']} of {availability['risk_labels']['denominator_case_count']} cases.",
        f"- **OBSERVED conditional fields:** `primary_pattern` is non-null for {availability['primary_pattern']['available_case_count']} cases; `manual_review_required` for {availability['manual_review_required']['available_case_count']}; `previous_judgment` for {availability['previous_judgment']['available_case_count']}; and `label_rationale` for {availability['label_rationale']['available_case_count']}.",
        "- **INTERPRETATION:** Optional review fields are conditionally populated and must not be treated as uniformly missing at random or as deployable predictor inputs.",
        "",
        "### Most frequent risk-label pairs",
        "",
        "| Label A | Label B | Co-occurring cases | Jaccard | Lift |",
        "|---|---|---:|---:|---:|",
    ])
    for row in top_pairs:
        lines.append(
            f"| `{row['label_a']}` | `{row['label_b']}` | {row['cooccurring_case_count']} | {row['jaccard']:.6f} | {row['lift']:.6f} |"
        )
    lines.extend([
        "",
        "## Evidence and limitations",
        "",
        "- `tables/context_budget_analysis.csv`: proxy-budget results by judgment, source and base category with Wilson intervals.",
        "- `tables/context_distribution.csv`: token summary statistics and missing counts.",
        "- `tables/parser_coverage.csv`: eligible-file and case-level parser/analysis coverage.",
        "- `tables/label_quality.csv`: field availability, review patterns, transitions and multi-label summaries.",
        "- `tables/risk_label_cooccurrence.csv`: case-level Jaccard and lift without duplicating multi-label cases.",
        "- No OWASP mapping, detector score, false-positive rate or causal claim is produced.",
        "",
    ])
    return "\n".join(lines)

