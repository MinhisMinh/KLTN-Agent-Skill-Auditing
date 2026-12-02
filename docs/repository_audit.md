# Repository Audit and Canonical Result Decision

**Audit date:** 2026-11-29 (Asia/Saigon)
**Status:** VERIFIED where supported by the commands and local bytes below; OBSERVED for measured counts; PROPOSED only for future restoration/storage work; TBD where provenance is unavailable.

## Scope and safety boundary

This audit inspected the repository history, source and tests, methodology documents, all artifact roots below `results/`, stored manifests/validation reports, and reverse path references. Benchmark packages were treated as inert data. No benchmark skill was imported, installed, invoked, or executed, and no network endpoint was contacted.

The worktree was already materially dirty before this audit: six documentation files and five semantic source files were modified; many tracked semantic result files were deleted; and additional source, tests, scripts, result pointers, and archives were untracked. Those changes are user work and were not attributed to this cleanup. They are retained as-is.

## Git and recovery state

- Starting commit: `5ea3f2625981fcf56c938b7b09fc7f59ec1b6ef7` on `feat/mg1-rsa-static`.
- Cleanup branch: `chore/repository-canonical-cleanup-20261129`.
- Recoverable annotated tag: `pre-cleanup-20261129` at the starting commit.
- Local `main`: `d5c79e8`; `origin/main`: `f0aae1e`. The remote HEAD symbolic reference is not configured locally, so the remote default branch is not VERIFIED from local metadata.
- The tag protects the committed baseline. It does not capture pre-existing uncommitted or untracked bytes; those bytes were therefore left untouched.
- History was not rewritten and the backup reference must not be deleted.

## Canonical decision rules

Directory names such as `full`, `latest`, or a larger version were never sufficient. A canonical result requires a present schema-bearing manifest, compatible upstream hashes, a passing independent validator or equivalent integrity evidence, stable downstream references, and a scientifically honest interpretation boundary.

Classifications:

- `VALIDATED`: local bytes and dependencies were independently checked in this audit.
- `INCOMPLETE`: output exists, but a required upstream artifact is absent or the artifact lacks the required manifest/provenance.
- `INSUFFICIENT_GROUND_TRUTH`: integrity gate passes, but eligible adjudicated labels do not exist.
- `EXPERIMENTAL`: useful pilot, trial, archived evidence, or work outside the canonical SkillTrustBench chain.
- `OBSOLETE`: a proven replacement exists, no required dependency is lost, and reverse-reference checks found no live consumer.

## Canonical SkillTrustBench artifact chain

| Stage | Canonical artifact(s) | Classification | Evidence and dependency decision |
|---|---|---|---|
| EDA P0 | `results/eda/skilltrustbench_v1_0_unicode_wordpunct_v1/` | VALIDATED | Preserved because P0 inventory/provenance is unique; archive SHA-256 `e1d895...14ae4`. |
| EDA P1 | `results/eda/skilltrustbench_v1_0_p1_static_v1/` | VALIDATED | 5,520 cases, 37,720 files, 25,681 static findings; required by MG0 and all later stages. |
| EDA P1.5 | `...p15_complete_v1/` plus `...p15_insights_v1/`, `...p15_security_v1/`, and `...p15_context_labels_v2/` | VALIDATED | Complete contains byte-identical provenance copies, but downstream manifests still bind the original split/checkpoint paths. All four paths are required. |
| MG0 | `results/graph/mg0_full_v1/` | VALIDATED | Independently revalidated: 77,340 nodes, 78,210 edges, no topology/integrity errors. |
| MG1 Python | `results/graph/mg1_full_v1/` | VALIDATED | Independently revalidated: 978,898 nodes, 979,768 edges, 10,483 parsed and 140 parse-error Python files. |
| MG1 multilingual | Historical `mg1_multilang_full_v2_1`; current `mg1_multilang_trial_v2` | INCOMPLETE / EXPERIMENTAL | Full upstream is absent from this branch. Exact historical bytes exist on local `main`/commit `28055ea`, but current Full downstream manifests cannot be directly revalidated. The 10-case v2 trial is independently valid and uniquely preserves multilingual parser/callsite evidence, so it is retained separately. |
| MG2A Python | `results/graph/mg2a_full_v1/` | VALIDATED | 13,564 operation candidates; independently revalidated against MG1. |
| MG2A multilingual | Historical `mg2a_multilang_full_v2` | INCOMPLETE | Required directory is absent from this branch; exact data-table hashes are recoverable from local Git history. Do not call the present multilingual chain fully reproducible until it is restored. |
| MG2B Python | `results/graph/mg2b_full_v1/` | VALIDATED | 110 flows: 3 supported and 107 unresolved. |
| MG2B multilingual | `results/graph/mg2b_multilang_full_v2/` | INCOMPLETE | Stored report is valid and contains 26,368 candidates, but direct validation is blocked by the two absent upstream directories above. Retain. |
| MG2C | `results/graph/mg2c_full_no_policy_v1/` | VALIDATED | 13,564 assessments, all `UNRESOLVED`/`NOT_EVALUATED`; no trusted benchmark policy exists. |
| MG2 integration v1 | `results/graph/mg2_integration_full_v1/` | VALIDATED | Python v1 interface independently passes and is the actual MG3 v1 dependency. |
| MG2 multilingual integration | `results/graph/mg2_unified_multilang_full_v2/` | INCOMPLETE | Stored 23-check validation is valid, but fresh source-chain validation is blocked by missing MG1/MG2A multilingual inputs. It is not a replacement for the v1 interface used by MG3–MG5. |
| MG3 | `results/graph/mg3_full_v1/` | VALIDATED | 6,858 unreviewed candidates and 13,826 evidence rows; these are review candidates, not malicious labels. |
| MG4 | `results/graph/mg4_full_v1/` and `mg4_review_310_v1/` | VALIDATED / EXPERIMENTAL annotation work | Full queue is canonical infrastructure. The 310-row queue is retained as annotation work. Both contain zero real/adjudicated labels. |
| MG5 features | `results/graph/mg5_features_full_v1/` | VALIDATED | 6,858 deterministic label-free rows, 33 allowed predictive features, zero forbidden features. |
| MG5 baseline gate | `results/graph/mg5_baselines_full_v2/` | INSUFFICIENT_GROUND_TRUTH | V2 adds complete source lineage and runtime/memory metadata over v1. It produced no models, predictions, accuracy, or ablation results. |

## Proven supersessions and retained evidence

- `skilltrustbench_v1_0_p15_context_labels_v1` is superseded by v2. It has no manifest, no reverse references, and v2 is incorporated byte-for-byte into P1.5 Complete provenance.
- `mg1_trial_001` has no reverse references and is superseded by the independently valid Full run. `mg1_trial_002` is retained because the methodology cites it.
- `mg5_baselines_full_v1` is superseded by v2. The substantive gate outcome is identical; v2 adds source artifact hashes and performance metadata, and no reverse reference targets v1.
- MG2/MG3/MG4 pilots remain recoverable and are retained when methodology, research decisions, or path-bound manifests cite them.
- Multilingual trial artifacts remain because they record unique language coverage or are cited research evidence. They are not silently promoted to Full.
- RSA, IOC, semantic, archived, thesis, paper, dataset, and annotation artifacts are outside this narrow canonical-selection decision. They were recursively inventoried and retained.

## Complete source-code preservation

`src/eda/`, `src/auditor/graph/`, the broader `src/auditor/` tree, `tests/`, `pyproject.toml`, EDA configuration, and all methodology documents remain present. `KLTN_Auditor_Starter/` is not a byte-for-byte duplicate: every source/document/test file has a distinct SHA-256 from the main tree. Its prefilter, static feature extractor, contracts, CLI, blueprint, and tests are unique, so the directory is retained. Only generated `__pycache__` files are ignored; no unique Starter content was removed.

## Validation outcome

See `docs/test_validation_report.md` for exact commands and exit statuses. In summary, the main suite passed `375 passed, 1 skipped, 20 subtests`; Starter passed 3 tests; CLI help entry points passed; EDA archive and ground-truth hashes matched; Python MG0–MG5 validators passed; MG3/MG4/MG5 counts and statuses were unchanged. Fresh multilingual Full validation remains blocked by missing upstream directories.

## Unresolved questions and limitations

1. Restore `mg1_multilang_full_v2_1/` and `mg2a_multilang_full_v2/` from the local `main` history in a storage strategy acceptable to GitHub (several individual files exceed normal GitHub blob limits), then rerun multilingual MG2 validation.
2. The SkillTrustBench license remains unresolved in the local P1 manifest.
3. The pre-existing semantic deletions and untracked archive/pointer work require their own review; this audit does not approve or reverse them.
4. MG4 needs independent dual review/adjudication and both classes in leakage-safe partitions before MG5 supervised evaluation can begin.

## Recommended next action

Review the three executed obsolete-artifact removals and the retained uncertainty list in `docs/cleanup_manifest.csv`. Then decide on Git LFS, release assets, or another versioned artifact store for the two missing multilingual Full upstream directories before claiming complete Full-chain reproducibility.
