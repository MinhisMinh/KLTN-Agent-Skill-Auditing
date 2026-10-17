# SkillTrustBench Benchmark Readiness Report

## Readiness conclusion

**PROPOSED conclusion:** this frozen local revision is conditionally ready for leakage-aware static baseline experiments. It is not ready for final detector-performance, generalization, deployment, or behavioral-security claims.

| Area | Status | Evidence-based assessment |
|---|---|---|
| Dataset identity and integrity | **CONDITIONAL** | Archive and ground-truth hashes are frozen; license status is `unresolved_no_local_license_supplied` and exact upstream revision semantics remain unresolved. |
| Leakage-controlled splitting | **READY WITH PROPOSED POLICY** | Cluster-grouped split has 0 known crossing clusters; source coverage differs by partition. |
| Static rule baseline | **READY FOR RESEARCH BASELINE** | 25681 findings reconcile, with matcher-specific denominators and zero truncation; false-positive rates are not validated. |
| Code AST View | **PARTIAL** | Python parses 10483 of 10623 eligible files; other languages lack structural parsers. |
| API/Privilege View | **PARTIAL** | Static call/lexical indicators exist, but source-to-sink flow, reachability, privilege semantics and runtime confirmation are absent. |
| Semantic View | **NOT READY** | No declared-versus-inferred capability alignment or semantic evidence model has been implemented. |
| Context selection | **PARTIAL** | Proxy-budget analysis is reproducible, but no model tokenizer or reserved prompt/output budget has been approved. |
| Label-quality controls | **CONDITIONAL** | Core labels are complete; review/rationale/family metadata is conditional and must be excluded from predictor inputs. |
| Ablation and detector evaluation | **NOT READY** | No detector, calibrated score, ablation, runtime/cost experiment, or held-out performance result has been produced. |

## Required protocol for subsequent experiments

1. Freeze and cite the recorded archive and ground-truth hashes; resolve license terms before redistribution or remote processing.
2. Use the proposed leakage-cluster-grouped split as the primary split, report source composition, and retain source holdout as a stress test.
3. Preserve three benchmark judgments. Report class-wise metrics, macro-F1, FPR, denominators and confidence intervals.
4. Compare rule-only, Semantic-only, Code-AST-only, API/Privilege-only and fused views on identical case assignments.
5. Record unavailable views per case rather than treating them as negative evidence.
6. Validate static-indicator false positives through reviewed samples before interpreting them as security findings.
7. Select a model tokenizer and context construction policy before reporting model-context overflow or cost.

## Unresolved blockers

- Dataset license and exact upstream revision semantics.
- Structural parsers for non-Python languages.
- Semantic capability schema and evidence annotation protocol.
- Source-to-sink and cross-file analysis.
- Baseline detector definitions, calibration, ablations and reviewed error analysis.
- Any dynamic validation requires a separately approved isolated lab.
