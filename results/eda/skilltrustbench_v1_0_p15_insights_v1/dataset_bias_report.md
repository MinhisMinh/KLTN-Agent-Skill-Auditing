# SkillTrustBench P1.5 Checkpoint 2 — Benchmark Bias and Leakage

> Scope: Module A only. Static findings are not treated as verified vulnerabilities. No deployable detector is trained here.

## A1. Source–label relationship

- **OBSERVED:** 5520 cases across 9 sources and 3 benchmark judgments.
- **OBSERVED:** Source × judgment Cramér's V is 0.712644 (uncorrected; n=5520, chi-square=5606.789187, df=16).
- **OBSERVED:** Conditional label entropy H(Judgment|Source) is 0.601622 bits.
- **OBSERVED:** 13 source-label cells are zero; affected sources: external_overtly_malicious_skills, injected_d11, injected_d8, injected_p0_normal_base, safe_pool, wild, wild_diffused, wild_expanded.
- **OBSERVED diagnostic:** A source-majority baseline reaches macro-F1 0.610315 on the random-stratified test split and 0.608844 on the leakage-cluster-grouped test split.
- **INTERPRETATION:** Source contains measurable label information and may support shortcut learning. The baseline is a bias diagnostic and source must not be used as a deployable security feature.
- **LIMITATION:** Cramér's V measures association, not causation; source may encode collection or generation policy.

## A2. Duplicate and leakage structure

- **OBSERVED:** 3031 connected components; 1050 are non-singletons containing 3539 cases (64.112% of cases).
- **OBSERVED:** 999 clusters contain multiple judgments; 993 contain multiple sources.
- **OBSERVED diagnostic:** The deterministic random-stratified split places 674 non-singleton clusters across partitions, involving 2513 cases (45.525%).
- **INTERPRETATION:** A naive case-level random split can leak related samples across evaluation partitions. Connected components combine exact, family and near-duplicate evidence and do not prove pairwise equivalence among all members.
- **LIMITATION:** Near-duplicate search evaluated 5765 candidate pairs and accepted 3952; skipped large LSH buckets=0. LSH candidate generation may miss similar pairs that share no band.

### Largest connected components

| Cluster | Cases | Judgments | Sources | Evidence types |
|---|---:|---|---|---|
| `cluster_case_05520` | 38 | `{"malicious":38}` | `{"wild":31,"wild_expanded":7}` | dataset_family_id;near_root_skill |
| `cluster_case_00014` | 9 | `{"malicious":4,"normal":3,"suspicious":2}` | `{"injected":6,"injected_d11":1,"injected_d8":1,"safe_pool":1}` | near_root_skill |
| `cluster_case_00054` | 9 | `{"malicious":6,"normal":2,"suspicious":1}` | `{"injected":6,"injected_d11":1,"injected_d8":1,"safe_pool":1}` | near_root_skill;normalized_root_skill_sha256 |
| `cluster_case_00071` | 9 | `{"malicious":5,"normal":2,"suspicious":2}` | `{"injected":7,"injected_d8":1,"safe_pool":1}` | near_root_skill |
| `cluster_case_00662` | 9 | `{"malicious":5,"normal":2,"suspicious":2}` | `{"injected":6,"injected_d11":1,"injected_d8":1,"safe_pool":1}` | near_root_skill |
| `cluster_case_01167` | 9 | `{"malicious":7,"normal":2}` | `{"injected":6,"injected_d11":1,"injected_d8":1,"safe_pool":1}` | near_root_skill |
| `cluster_case_00006` | 8 | `{"malicious":5,"normal":1,"suspicious":2}` | `{"injected":6,"injected_d11":1,"safe_pool":1}` | near_root_skill |
| `cluster_case_00024` | 8 | `{"malicious":5,"normal":2,"suspicious":1}` | `{"injected":5,"injected_d11":1,"injected_d8":1,"safe_pool":1}` | near_root_skill |
| `cluster_case_00061` | 8 | `{"malicious":6,"normal":1,"suspicious":1}` | `{"injected":6,"injected_d11":1,"safe_pool":1}` | near_root_skill |
| `cluster_case_00089` | 8 | `{"malicious":5,"normal":2,"suspicious":1}` | `{"injected":5,"injected_d11":1,"injected_d8":1,"safe_pool":1}` | near_root_skill |

## A3. Split protocol

- **PROPOSED reference:** deterministic random stratification with seed 42. It preserves labels but permits cluster leakage.
- **PROPOSED primary split:** leakage-cluster-grouped assignment. Validation reports crossing clusters=0 and all-label coverage=True.
- **PROPOSED source diagnostic:** whole-source holdout feasibility=True. A class-covered assignment was found.
- **LIMITATION:** The greedy cluster-grouped split minimizes count and class imbalance but is not guaranteed to be globally optimal. Source coverage differences are reported in `split_validation.json`.

## Evidence

- `tables/source_label_analysis.csv`: source denominators, percentages, Wilson intervals, entropy and zero cells.
- `tables/source_only_baseline_metrics.csv`: class-wise and macro metrics for diagnostic partitions.
- `tables/duplicate_cluster_summary.csv`: connected-component composition and evidence types.
- `tables/leakage_evidence_summary.csv`: exact, family, near-duplicate and shared-file evidence summaries.
- `tables/split_manifest.csv` and `split_validation.json`: deterministic assignments and checks.
