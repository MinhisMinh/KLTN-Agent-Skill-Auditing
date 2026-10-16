# SkillTrustBench P1.5 Checkpoint 3 — Static Security Signal Validation

> Scope: Module B only. Findings are static indicators and are not verified vulnerabilities, exploitation, intent, or successful behavior.

## Inputs and validation

- **OBSERVED:** 25681 static findings join to 37720 canonical files and 5520 unique cases.
- **VERIFIED:** Rule-level and category-level finding totals both reconcile to 25681; finding IDs and case rows are unique.
- **OBSERVED:** 17 declared P1 rules were evaluated, including 1 rule(s) with zero observed findings.
- **VERIFIED:** P1 reports 0 truncated findings. A nonzero value would make finding-count rates lower bounds.

## Rule prevalence

| Rule | Findings | Cases | Eligible cases | Eligible prevalence | Findings / 1,000 eligible code lines |
|---|---:|---:|---:|---:|---:|
| `ENC_HIGH_ENTROPY_LINE` | 5115 | 1717 | 5520 | 31.105% | N/A |
| `API_FILE_WRITE` | 3165 | 1454 | 5137 | 28.304% | 1.572 |
| `API_DYNAMIC_CODE` | 2907 | 1416 | 5137 | 27.565% | 1.444 |
| `ENC_BASE64_LONG` | 5070 | 1351 | 5520 | 24.475% | N/A |
| `API_PROCESS_EXEC` | 1524 | 1051 | 5137 | 20.459% | 0.757 |
| `API_NETWORK` | 2314 | 1010 | 5137 | 19.661% | 1.149 |
| `API_SHELL_TOOL` | 1911 | 603 | 2497 | 24.149% | 3.171 |
| `API_PACKAGE_INSTALL` | 1326 | 456 | 2497 | 18.262% | 2.200 |

Eligible prevalence uses cases with at least one file to which the matcher applies. API LOC rates use known `code_lines` from eligible files. Encoding rules have no code-LOC rate because they also scan Markdown and other decoded text.

## Judgment association

| Rule | Cramér's V | Chi-square | Expected cells below 5 |
|---|---:|---:|---:|
| `API_DYNAMIC_CODE` | 0.579577 | 1725.565837 | 0 |
| `ENC_BASE64_LONG` | 0.518041 | 1481.381601 | 0 |
| `ENC_HIGH_ENTROPY_LINE` | 0.381791 | 804.619248 | 0 |
| `API_PROCESS_EXEC` | 0.326354 | 547.125352 | 0 |
| `API_PACKAGE_INSTALL` | 0.180352 | 81.219496 | 0 |

- **INTERPRETATION:** These are descriptive associations between benchmark judgment and binary indicator presence among matcher-eligible cases. Source composition and code size can confound them.
- **CONTROL TABLES:** Results are separately stratified across 9 sources and code-size strata. Positive-code quartile cut points are 99, 219 and 417 lines.

## Method limitations

- Python API rules use AST call/name matching without source-to-sink data flow, reachability, intent, or runtime confirmation.
- Non-Python API rules use lexical matching and can match comments, strings and examples.
- Encoding indicators can reflect minified, generated, compressed or embedded data.
- Case labels, risk taxonomy and review metadata are used only for descriptive strata; they are not predictor inputs.
- Multiple rules can identify the same case or line. Counts must not be summed as independent vulnerable cases.

## Evidence

- `tables/security_signal_analysis.csv`: overall and judgment-stratified rule/category metrics, denominators, Wilson intervals and Cramér's V.
- `tables/security_signal_by_source.csv`: source-stratified prevalence and rates.
- `tables/security_signal_by_source_judgment.csv`: joint source/judgment cells, including zero and unsupported denominators.
- `tables/security_signal_by_code_size.csv`: code-size-stratified prevalence and rates.
- `security_validation.json`: reconciliation assertions and size thresholds.

Checkpoint 4 analyses and integrated benchmark-readiness conclusions are not executed here.
