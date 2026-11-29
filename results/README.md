# Canonical Result Map

This directory contains immutable derived research artifacts. A directory name alone does not establish canonicity; consult its manifest, validation report, exact source hashes, and `docs/canonical_artifact_inventory.csv`.

## SkillTrustBench canonical chain

| Stage | Artifact | Status |
|---|---|---|
| EDA P0 | `eda/skilltrustbench_v1_0_unicode_wordpunct_v1/` | VALIDATED provenance/inventory |
| EDA P1 | `eda/skilltrustbench_v1_0_p1_static_v1/` | VALIDATED static features |
| EDA P1.5 | `eda/skilltrustbench_v1_0_p15_complete_v1/` plus `p15_insights_v1`, `p15_security_v1`, `p15_context_labels_v2` | VALIDATED; original checkpoint paths remain required dependencies |
| MG0 | `graph/mg0_full_v1/` | VALIDATED |
| MG1 Python | `graph/mg1_full_v1/` | VALIDATED |
| MG1 multilingual | `graph/mg1_multilang_trial_v2/` | EXPERIMENTAL unique trial; Full v2.1 upstream absent on this branch |
| MG2A/B/C Python | `graph/mg2a_full_v1/`, `mg2b_full_v1/`, `mg2c_full_no_policy_v1/` | VALIDATED; MG2C has no trusted policy |
| MG2 integration v1 | `graph/mg2_integration_full_v1/` | VALIDATED and consumed by MG3 v1 |
| MG2 multilingual | `graph/mg2b_multilang_full_v2/`, `mg2_unified_multilang_full_v2/` | INCOMPLETE for fresh validation because MG1 v2.1 and MG2A multilingual Full inputs are absent |
| MG3 | `graph/mg3_full_v1/` | VALIDATED candidate generation; not ground truth |
| MG4 | `graph/mg4_full_v1/` | VALIDATED queue; zero real labels |
| MG4 review work | `graph/mg4_review_310_v1/` | Retained annotation work |
| MG5 features | `graph/mg5_features_full_v1/` | VALIDATED label-free features |
| MG5 baseline gate | `graph/mg5_baselines_full_v2/` | INSUFFICIENT_GROUND_TRUTH; no trained detector or performance result |

RSA, IOC, semantic, and archived artifacts are retained as separate research lines. Their current pointers and validation boundaries remain documented in their own manifests/readmes and `docs/pipeline_traceability.md`.

Do not modify result files in place. Rebuild into a new empty directory, record exact hashes and environment, validate independently, and update the inventory only after review.
