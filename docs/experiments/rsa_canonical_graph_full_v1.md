# RSA Canonical Evidence Graph Full V1

**Date:** 2026-11-18  
**Status:** OBSERVED — full static fusion and independent validation complete  
**Scope:** topology, schema, provenance, and semantic-boundary validation; not detector accuracy

## Inputs verified

All inputs identify the same directory-backed RSA dataset tree,
`c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2`.

| View | Authoritative artifact | Cases | Validation |
|---|---|---:|---|
| Semantic | `results/semantic_archive/rsa_sem2_qwen32b_full_v4/final/` plus `results/semantic/current/` | 100 | PASS |
| MG1 | `results/graph/rsa_mg1_full_extended_v2/` | 100 | PASS |
| MG2A | `results/graph/rsa_mg2a_full_statistics_v1/` | 100 | PASS |
| MG2B | `results/graph/rsa_data/mg2b/full_v1/` | 100 | PASS |
| MG2C | no RSA artifact | N/A | ABSENT, not failed |
| IOC/VT | selected by `results/ioc/current_rsa_artifacts.json` | 100 | PASS |

SEM2 is the immutable completed 10/10-batch Full merge using model ID
`Qwen2.5-32B`, `mock=false`, with 490 claims. Its active provenance export verifies all
490 source mappings. IOC/VT was consumed offline; no provider calls were made.

## Coverage (unit: RSA case, n=100)

| Metric | Count |
|---|---:|
| Has semantic claims | 92 |
| Has code operations | 60 |
| Has static flows | 42 |
| Has IOC occurrences | 96 |
| Has threat-intelligence reports | 96 |
| Has all three views available | 63 |
| Missing evidence in at least one view | 37 |
| Ambiguous crosswalk mappings | 0 |

“Evidence not found” remains distinct from an unavailable or failed view. Code-view
availability includes valid MG1 structure even when MG2A yields no security operation.

## Graph statistics

| Metric | OBSERVED result |
|---|---:|
| Canonical nodes | 16,456 |
| Canonical edges | 20,572 |
| SourceEvidence records | 3,327 |
| Semantic claims | 490 |
| Operations | 1,285 |
| Static flows | 343 |
| IOC occurrences | 587 |
| Canonical IOC identities (case/type/value scoped) | 421 |
| ThreatIntelReport nodes | 395 |
| Semantic–operation candidates | 774 |
| Semantic–flow candidates | 243 |
| Code–IOC upstream-supported links | 134 (107 operation, 27 flow) |
| IOC–ThreatIntelReport links | 395 |
| Materialized build runtime | 2.053 seconds |
| Artifact directory size after validation | 4,008,935 bytes |

The graph is materialized rather than a zero-copy AST delta. Logical and materialized
counts are identical. Every materialized source ID retains its upstream artifact.

## Evidence quality and research insights

- Exact-source-grounded claims: 490/490.
- Flow statuses: 22 `STATICALLY_SUPPORTED`; 321 `POSSIBLE_BUT_UNRESOLVED`.
- Category-mapped semantic–operation links: `ENVIRONMENT_INTERACTION` 372,
  `DATA_HANDLING` 209, `FILE_ACCESS` 103, `PROCESS_EXECUTION` 80,
  `NETWORK_ACCESS` 10.
- Operations without a declared semantic candidate: 883/1,285. This is a retrieval
  observation, not suspiciousness or contradiction.
- Network operations with upstream IOC links: 3/88.
- IOC occurrences linked to an operation: 107/587; linked to a flow: 27/587.
- Flows with semantic context: 132/343; IOC context: 9/343; either: 138/343;
  both: 3/343.
- Potential declaration mismatches: 0. Negation alone did not create a mismatch.
- Missing provenance, cross-case links, orphan references, label leakage, secret leakage,
  and invented runtime evidence: 0.
- Policy availability: absent for RSA; no `PolicyAssessment` was invented.

OBSERVED: environment interaction creates the most semantic–operation candidates, while
only three of 88 network operations have an upstream-supported IOC link. Most IOC
occurrences are documentary/configuration evidence rather than code-linked behavior.
Semantic or IOC context reaches 138 of 343 flows, but only three receive both.

PROPOSED: prioritize runtime verification using combinations of statically supported
flow, explicit semantic context, and upstream code-linked IOC evidence. This remains an
evidence-coverage heuristic, not a maliciousness score.

Risk Auditor must inherit these limits: candidate retrieval is unadjudicated; static
support is not execution; IOC presence is not network behavior; `NOT_FOUND` is not benign;
VT reputation is time-scoped; absence of a declaration is not a contradiction; and no
accuracy metric is justified without reviewed ground truth.

## Reproduction and validation

```powershell
python -m auditor.graph build-canonical --semantic-dir results\semantic\current --semantic-run-dir results\semantic_archive\rsa_sem2_qwen32b_full_v4\final --inventory-dir results\graph\rsa_inventory_v1 --mg1-dir results\graph\rsa_mg1_full_extended_v2 --mg2a-dir results\graph\rsa_mg2a_full_statistics_v1 --mg2b-dir results\graph\rsa_data\mg2b\full_v1 --ioc-pointer results\ioc\current_rsa_artifacts.json --output-dir results\graph\canonical\rsa_full_v1
python -m auditor.graph validate-canonical --graph-dir results\graph\canonical\rsa_full_v1
python -m auditor.graph inspect-canonical --graph-dir results\graph\canonical\rsa_full_v1 --case-id <RSA_CASE_ID> --output <NEW_OUTPUT_JSON>
pytest -q tests\test_graph_canonical.py tests\test_ioc_graph_validation.py tests\test_ioc_vt.py tests\test_ioc_extraction.py tests\test_graph_mg1_security_structure.py tests\test_rsa_adapter.py tests\test_semantic_provenance_management.py
git diff --check
```

An independent second build produced byte-identical hashes for all nine manifest-bound
outputs. The targeted suite passed 51 tests and 3 subtests.
