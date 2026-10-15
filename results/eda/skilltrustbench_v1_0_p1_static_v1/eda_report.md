# SkillTrustBench EDA Report

> Status: OBSERVED by the recorded pipeline run. Dataset labels are benchmark annotations, not independently proven behavior.

## Inputs

- Archive: `D:\UIT\KLTN\Project\Dataset\SkillTrustBench\skilltrustbench_data\benchmark_full_v1.0.zip`
- Archive SHA-256: `e1d8950ef01c3b24fa80e32101844abc8c5ab3a0a38525427e8b16f00a414ae4`
- Ground truth: `D:\UIT\KLTN\Project\Dataset\SkillTrustBench\skilltrustbench_data\benchmark_full_v1.0\benchmark_full_v1.0\ground_truth.json`
- Tokenizer: `unicode_wordpunct_v1`
- License status: unresolved; no local license file was supplied to this run.

## Integrity

- Canonical case files in ZIP: 37720
- Ground-truth cases: 5520
- Reconciliation status: {'exact': 37709, 'missing': 3, 'windows_normalized': 8}
- Decode status: {'binary_nul': 10, 'decoded': 37709, 'invalid_utf8': 1}
- Duplicate file-hash groups: 6547 (empty files remain separately marked).
- Duplicate archive names: 0
- Unsafe/path-sensitive entries: 8

## Dataset labels

Case counts by judgment: {'malicious': 2863, 'normal': 1643, 'suspicious': 1014}.

## Interpretation boundary

LOC and token values describe static archive contents. Security labels come from `ground_truth.json`. Near-duplicate edges are similarity candidates at the configured threshold and require review before being treated as provenance-equivalent families.

## P1 static analysis

- Ruleset: `p1_static_v1`
- Python parser: `python_ast_3_12_v1`
- Static findings: 25681
- Analysis status: {'encoding_scan_only': 21749, 'lexical_only': 5337, 'not_decoded': 11, 'python_ast_parse_error': 140, 'python_ast_parsed': 10483}
- Truncated findings: 0
- Findings are static indicators with evidence spans; they are not verified vulnerabilities or executed behavior.
