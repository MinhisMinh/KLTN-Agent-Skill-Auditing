# SkillTrustBench P1.5 Checkpoint 4 — Context, Parser Coverage, and Label Quality

> Scope: Modules C and D descriptive analysis. Token counts use an offline lexical tokenizer proxy; benchmark metadata is not independent behavioral verification.

## Context proxy

- **VERIFIED tokenizer:** `unicode_wordpunct_v1`. These counts are not model-token counts and the budgets are hypothetical proxies.
- **OBSERVED total tokens:** median 4647.5, p95 27415.6, p99 62681.7, maximum 3211537 across 5520 cases.
- **OBSERVED root SKILL.md tokens:** median 1080.0, p95 3721.2, maximum 19116; missing cases=1.

| Proxy budget | Cases above budget | Eligible cases | Proportion |
|---:|---:|---:|---:|
| 8,192 | 1438 | 5520 | 26.051% |
| 16,384 | 516 | 5520 | 9.348% |
| 32,768 | 183 | 5520 | 3.315% |
| 65,536 | 47 | 5520 | 0.851% |

## Parser and analysis coverage

- **OBSERVED Python AST:** 10483 of 10623 `.py` files parsed successfully (98.682%); parse errors=140.
- **OBSERVED case coverage:** 1106 cases have no Python file; 1150 have no successfully parsed Python file; 125 contain at least one Python parse error.
- **LIMITATION:** Non-Python code receives lexical analysis only. A case without a successful Python AST can still contain code in another language.

## Label and review metadata

- **OBSERVED:** `risk_labels`, `attack_pattern`, `judgment`, `source`, and `base_category` are available for 5520 of 5520 cases.
- **OBSERVED conditional fields:** `primary_pattern` is non-null for 4020 cases; `manual_review_required` for 899; `previous_judgment` for 310; and `label_rationale` for 1314.
- **INTERPRETATION:** Optional review fields are conditionally populated and must not be treated as uniformly missing at random or as deployable predictor inputs.

### Most frequent risk-label pairs

| Label A | Label B | Co-occurring cases | Jaccard | Lift |
|---|---|---:|---:|---:|
| `T01` | `T04` | 1146 | 0.365084 | 1.552183 |
| `T04` | `T05` | 799 | 0.254621 | 1.431872 |
| `T04` | `T09` | 644 | 0.193046 | 1.109790 |
| `T05` | `T09` | 513 | 0.304632 | 2.347593 |
| `T03` | `T04` | 482 | 0.151097 | 1.145682 |
| `T01` | `T09` | 342 | 0.155243 | 1.182857 |
| `T01` | `T05` | 255 | 0.113485 | 0.917168 |
| `T01` | `T03` | 147 | 0.070335 | 0.701270 |

## Evidence and limitations

- `tables/context_budget_analysis.csv`: proxy-budget results by judgment, source and base category with Wilson intervals.
- `tables/context_distribution.csv`: token summary statistics and missing counts.
- `tables/parser_coverage.csv`: eligible-file and case-level parser/analysis coverage.
- `tables/label_quality.csv`: field availability, review patterns, transitions and multi-label summaries.
- `tables/risk_label_cooccurrence.csv`: case-level Jaccard and lift without duplicating multi-label cases.
- No OWASP mapping, detector score, false-positive rate or causal claim is produced.
