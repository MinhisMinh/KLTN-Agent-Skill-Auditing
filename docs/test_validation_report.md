# Test and Validation Report

**Run date:** 2026-11-29 (Asia/Saigon)
**Input commit:** `5ea3f2625981fcf56c938b7b09fc7f59ec1b6ef7` plus pre-existing worktree changes.
**Safety:** read-only validation; benchmark skill code was not executed.

| Command | Exit | Result |
|---|---:|---|
| `python -m pytest -q` with `PYTHONPATH=src` | 0 | 375 passed, 1 skipped, 20 subtests passed; 172 Tree-sitter deprecation warnings. |
| `python -m pytest -q KLTN_Auditor_Starter/tests` with Starter `PYTHONPATH` | 0 | 3 passed. |
| `python -m eda --help` | 0 | CLI entry point available. |
| `python -m eda.p15 --help` | 0 | CLI entry point available. |
| `python -m auditor.graph --help` | 0 | MG0–MG5 and canonical CLI entry points available. |
| SHA-256 check of archive and ground truth | 0 | Both match recorded hashes; raw dataset is available locally. |
| Read P1 Parquet metadata | 0 | 37,720 file rows/44 columns; 5,520 case rows/43 columns; 25,681 finding rows/18 columns. |
| P1.5 provenance-copy hash comparison | 0 | Checkpoint 2, 3, and 4 manifests are byte-identical to Complete provenance copies. |
| `validate` MG0 Full | 0 | valid; 77,340 nodes, 78,210 edges; zero duplicate/orphan/cross-case/topology errors. |
| `validate` MG1 Full | 0 | valid; 978,898 nodes, 979,768 edges; 10,483 parsed and 140 parse errors. |
| `validate-mg1-multilang` trial v2 | 0 | valid; 10 cases, 4,094 nodes, 4,104 edges, 2,747 callsites. |
| `validate-mg2a` Full v1 | 0 | valid; 13,564 operations; zero invalid/duplicate/cross-case rows. |
| `validate-mg2b` Full v1 | 0 | valid; 110 flows (3 supported, 107 unresolved). |
| `validate-mg2c` Full no-policy v1 | 0 | valid; 13,564 unresolved/not-evaluated assessments. |
| `validate-mg2` integration Full v1 | 0 | valid; 13,564 operations, 110 flows, 13,564 assessments. |
| `validate-mg3` Full v1 | 0 | valid; 6,858 candidates, 13,826 evidence rows, all require review. |
| `validate-mg4` Full v1 | 0 | valid; queue 6,858, real annotations 0. |
| `validate-mg5` features Full v1 | 0 | valid; 6,858 label-free rows, 33 predictive features, 0 forbidden features. |
| `validate-mg5` baselines Full v2 | 0 | `valid_insufficient_ground_truth_gate`; eligible labels 0; no model/prediction artifacts. |
| Post-cleanup targeted EDA/MG1/MG5 tests | 0 | 37 passed, 1 skipped. |

## Not run / blocked

- A fresh P0/P1/P1.5 rebuild was not run because canonical result directories are non-overwrite outputs and a full rebuild would create redundant large artifacts. Dataset hashes, derived schemas/counts, provenance copies, and unit fixtures were checked instead.
- `validate-mg2b-multilang` Full and `validate-mg2-integration-multilang` Full cannot be run from this branch because `mg1_multilang_full_v2_1` and `mg2a_multilang_full_v2` are absent. Stored validation reports say `valid`, but current direct reproducibility is `INCOMPLETE`.
- No training command was run. MG4 has zero eligible adjudicated labels, so MG5 correctly stops before fitting.

## Count/status invariants

The audit preserved these OBSERVED invariants:

- MG3 candidates: 6,858.
- MG4 queue: 6,858; real/adjudicated labels: 0.
- MG5 feature rows: 6,858.
- MG5 training status: `insufficient_ground_truth`.
- Unexpected MG5 model artifacts: 0; unexpected prediction artifacts: 0.
