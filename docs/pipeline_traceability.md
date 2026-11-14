# Pipeline Traceability Register

**Cập nhật:** 2026-11-14. `VERIFIED` dựa trên source/artifact local; retrospective rows không phải event log lịch sử.

| ID | Responsibility | Input -> output | Entrypoint / validation | Latest local evidence | Status / downstream |
|---|---|---|---|---|---|
| EDA P0/P1/P1.5 | inventory, features, labels, bias/leakage | ZIP/ground truth -> `results/eda/*` | `python -m eda`, validation JSON | complete v1 artifacts | VERIFIED full; feeds MG0/strata |
| MG0 | canonical structural graph base | EDA -> graph | `auditor.graph` builders/validators | local graph results/docs | VERIFIED implemented/full per manifests |
| MG1 | Python AST | ZIP + P1 -> AST graph | graph CLI; `test_graph_mg1.py` | `mg1_full_v1` | VERIFIED full |
| MG1 ML v2.1 | multilang AST/callsites/bindings | ZIP -> graph | multilang validators | upstream directory currently absent | Source implemented; historical Full referenced by Unified manifest, direct revalidation unavailable |
| MG2A | operation candidates | MG1 -> operations | MG2 validators | `mg2a_full_v1` valid | VERIFIED Python full |
| MG2A ML | non-Python operations | MG1 v2.1 -> delta | ML validator | directory currently absent | Source implemented; historical Full referenced only |
| MG2B | static source-sink candidates | operations + bytes -> flows | MG2B validators | Python v1 and ML v2 artifacts | VERIFIED full artifacts present |
| MG2C | trusted-policy assessments | operations + policy -> assessments | MG2C validator | full no-policy | VERIFIED infrastructure; no trusted policy |
| MG2 Integration | zero-copy base + deltas | MG1/MG2 -> unified tables | integration validator | `mg2_unified_multilang_full_v2` valid | VERIFIED bundle; feeds SEM2/IOC/MG3 future |
| MG3 | candidate risk edges | MG2 -> candidates | MG3 validator | 6,858 v1 candidates | VERIFIED full candidate generation; not labels |
| MG4 | dual review/adjudication | MG3 -> review dataset | MG4 validator | pilot infrastructure | Implemented; eligible adjudicated labels currently zero |
| MG5 | label-free features/baselines gate | MG3/MG4 -> features/models | MG5 validator | full features | Implemented; real supervised training blocked |
| SEM0 | sanitized hosting template | synthetic config -> notebook | manual/static review | sanitized notebook | Implemented template |
| SEM1 | connectivity workflow | synthetic prompt -> metadata | semantic tests | one live connectivity artifact | VERIFIED connectivity, not accuracy |
| SEM2 | grounded semantic claims | docs + MG2 -> claims/candidates | semantic CLI/validators | synthetic/pilot artifacts; full blocked | Implemented; full corpus TBD |
| IOC | static endpoint evidence | ZIP + optional MG2 -> `ioc_records_v1` | `python -m auditor.ioc extract`; `validate-extraction` | offline pilot v4 | OBSERVED valid; feeds graph delta/VT |
| VT | existing report metadata | IOC -> `vt_enrichment_v1` | `enrich-vt`; `validate-enrichment` | v4 dry-run + mocked tests | Dry-run/mocks VERIFIED; live TBD |
| IOC Graph Delta | supplemental nodes/edges | IOC/VT/MG2 IDs -> delta | build/validate graph delta | pilot v4 | OBSERVED valid; canonical merge TBD |
| Canonical Evidence Graph | three-view fusion | SEM/MG/IOC delta | TBD | no fused v1 artifact | PROPOSED |
| Risk Auditor / Sandbox / Monitoring / Summary | risk reasoning, runtime verification, reporting | graph/runtime -> report | TBD | none | TBD |

IOC/VT trace là JSONL append-only với các action run/input/extract/normalize/link/skip, VT/cache/rate-limit/cooldown/failover/success/failure, persist, validation và completion. Events chỉ chứa metadata redacted; không dựng event giả cho các lần chạy lịch sử.

```powershell
python -m auditor.ioc extract --benchmark-zip <zip> --output-dir <new-run-dir> --case-id case_00075 --mg2-dir results/graph/mg2_unified_multilang_full_v2
python -m auditor.ioc validate-extraction --run-dir <run-dir> --mg2-dir results/graph/mg2_unified_multilang_full_v2
python -m auditor.ioc enrich-vt --ioc-records <run-dir>/ioc_records.parquet --output-dir <new-vt-dir>
python -m auditor.ioc build-graph-delta --ioc-records <run-dir>/ioc_records.parquet --vt-enrichment <vt-dir>/vt_enrichment.parquet --output-dir <new-delta-dir>
```

