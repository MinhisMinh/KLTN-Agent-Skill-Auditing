# Comprehensive RSA Full Static Results Summary and Evaluation

## 1. Scope and evidence boundary

This report evaluates immutable static artifacts only. Status vocabulary: VERIFIED (validator/provenance), OBSERVED (reproducible measurement), INFERRED (bounded interpretation from code/artifacts), NOT EVALUATED (no supporting experiment).

## 2. Dataset and provenance

Dataset SHA-256: `c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2`; skills=100, files=375, label balance=benign:50;malicious:50. Labels are descriptive-only.

## 3. MG1 structural results

Baseline=6,418, Extended=8,893, added anchors=2,475, removed Baseline IDs=0. Callsites=3,286; arguments=3,530, bindings=2,857, targets=1,099, references=253.

## 4. MG2A operation results

| operation_type | total_candidates | unique_file_count | unique_skill_count | unresolved_percentage |
|---|---|---|---|---|
| ENV_READ | 639 | 52 | 43 | 98.435055 |
| PROCESS_EXEC | 234 | 54 | 46 | 97.008547 |
| FILE_WRITE | 164 | 63 | 53 | 0.0 |
| DYNAMIC_EXEC | 112 | 41 | 33 | 100.0 |
| NETWORK_RECEIVE | 50 | 28 | 28 | 76.0 |
| FILE_READ | 48 | 43 | 43 | 0.0 |
| NETWORK_SEND | 38 | 23 | 23 | 100.0 |

The unresolved rate is 81.245136% and is dominated by conservative Shell variable/command/dynamic-resolution handling; this is an implementation/semantic-resolution limitation interacting with a Shell-heavy subset, not a runtime behavior result.

## 5. MG2B flow results

| flow_status | count | denominator | percentage |
|---|---|---|---|
| POSSIBLE_BUT_UNRESOLVED | 321 | 343 | 93.586006 |
| STATICALLY_SUPPORTED | 22 | 343 | 6.413994 |

| source_sink_pair | flow_count | statically_supported_count | unresolved_count |
|---|---|---|---|
| ENV_READ->FILE_WRITE | 34 | 0 | 34 |
| ENV_READ->NETWORK_SEND | 81 | 0 | 81 |
| ENV_READ->PROCESS_EXEC | 135 | 0 | 135 |
| FILE_READ->FILE_WRITE | 16 | 15 | 1 |
| FILE_READ->NETWORK_SEND | 1 | 0 | 1 |
| NETWORK_RECEIVE->DYNAMIC_EXEC | 0 | 0 | 0 |
| NETWORK_RECEIVE->FILE_WRITE | 75 | 7 | 68 |
| NETWORK_RECEIVE->NETWORK_SEND | 1 | 0 | 1 |
| NETWORK_RECEIVE->PROCESS_EXEC | 0 | 0 | 0 |

Supported propagation is concentrated in explicit local def-use/redirection patterns. All NETWORK_SEND-related emitted flows remain insufficient to establish destination trust, sensitivity, successful transfer or exfiltration.

## 6. Coverage

Parsed files=94; unsupported/excluded=279; parse errors=2. Files with operations=73; files with flows=50. Missing evidence and unsupported analysis are not safe negatives.

## 7. Priority review

`review_queue.csv` contains 373 deterministic evidence-review items, beginning with all 22 supported flows, then unresolved network/Shell evidence, propagation gaps, parser errors and label-balanced bias checks. Priority is not severity or maliciousness.

## 8. Scientific quality

Structural validity is VERIFIED by ID/FK/span/case/provenance validators and deterministic content hashes. Coverage and evidence certainty remain bounded: most operation and flow candidates are unresolved, and MG2B is same-file/intraprocedural. Independent annotations are required for accuracy estimates.

## 9. Eight-category readiness

`taxonomy_readiness_matrix.csv` records partial hypothesis support only. Semantic context is needed for intent/sensitivity/authorization; additional dataflow is needed for interprocedural/cross-file relations; future runtime verification requires separately approved isolation.

## 10. Research answers and recommendations

1. MG1 successfully retains multilingual syntax, callsites, and four fact families with deterministic provenance.
2. Extended MG1 grows because it materializes syntax anchors referenced by facts; the growth is representational.
3. ENV_READ, PROCESS_EXEC and FILE_WRITE are the most frequent operation types, but ENV_READ is largely unresolved Shell expansion evidence.
4. High unresolved rates arise from conservative identity/origin/direction handling and the corpus's Shell patterns.
5. 250 emitted flows contain unresolved ENV_READ-related endpoint evidence under the bounded test used here.
6. Genuine supported propagation is concentrated in FILE_READ→FILE_WRITE and a small NETWORK_RECEIVE→FILE_WRITE subset; inspect the normalized pair table for exact counts.
7. Flows are 22 supported versus 321 unresolved.
8. Review all supported flows first, then unresolved network/Shell flows, files with many unresolved execution candidates, propagation gaps and parser errors.
9. Major gaps are unsupported document/config semantics for behavior, Shell origin/direction, targets/sensitivity, alias/heap/callback, interprocedural and cross-file propagation.
10. Before MG3/Risk Auditor: complete independent review, improve MG2A Shell/target resolution, extend bounded MG2B coverage, and freeze a reviewed taxonomy/policy contract. Do not train or claim accuracy from case labels alone.

## 11. Threats to validity

RSA is small and balanced; file/language/template differences may create shortcuts. Static absence does not prove safety, candidate presence does not prove execution, and the present results do not generalize automatically to arbitrary third-party skills.
