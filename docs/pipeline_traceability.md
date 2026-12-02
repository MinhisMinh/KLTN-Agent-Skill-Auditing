# Pipeline Traceability Register

**Cập nhật:** 2026-11-18. `VERIFIED` dựa trên source/artifact local; retrospective rows không phải event log lịch sử.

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
| SEM2 | grounded semantic claims | docs + MG2 -> claims/candidates | semantic CLI/validators | RSA Full LIVE v4: 100 cases, 490 claims, independent validation PASS | OBSERVED; semantic accuracy/human review TBD |
| IOC | static endpoint evidence | ZIP/directory + dataset-matched MG2 -> `ioc_records_v1` | `extract`; `validate-extraction` | SkillTrustBench v4; RSA Full v3 | OBSERVED valid; RSA 100 case/375 file |
| VT | existing report metadata | IOC -> `vt_enrichment_v1` | `enrich-vt`; `validate-enrichment` | RSA live `rsa_vt_live_full_20261114T074114Z` | OBSERVED valid; 37 requests, 34 FOUND, 1 NOT_FOUND, 2 HTTP 400, 0 pending/429 |
| IOC Graph Delta | supplemental nodes/edges | IOC/validated VT/MG2 IDs -> delta | build/validate graph delta | RSA live delta `rsa_ioc_graph_delta_live_20261114T074114Z` | OBSERVED valid; 1,734 nodes/1,703 edges; canonical merge TBD |
| Canonical Evidence Graph | three-view fusion | SEM/MG/IOC delta | TBD | no fused v1 artifact | PROPOSED |
| Risk Auditor / Sandbox / Monitoring / Summary | risk reasoning, runtime verification, reporting | graph/runtime -> report | TBD | none | TBD |

IOC/VT trace là JSONL append-only với các action run/input/extract/normalize/link/skip, VT/cache/rate-limit/cooldown/failover/success/failure, persist, validation và completion. Events chỉ chứa metadata redacted; không dựng event giả cho các lần chạy lịch sử.

```powershell
python -m auditor.ioc extract --benchmark-zip <zip> --output-dir <new-run-dir> --case-id case_00075 --mg2-dir results/graph/mg2_unified_multilang_full_v2
python -m auditor.ioc validate-extraction --run-dir <run-dir> --mg2-dir results/graph/mg2_unified_multilang_full_v2
python -m auditor.ioc enrich-vt --ioc-records <run-dir>/ioc_records.parquet --output-dir <new-vt-dir>
python -m auditor.ioc build-graph-delta --ioc-records <run-dir>/ioc_records.parquet --vt-enrichment <vt-dir>/vt_enrichment.parquet --output-dir <new-delta-dir>
```

RSA dùng `--benchmark-dir Project/RSA_Data` cùng `--mg2a-dir results/graph/rsa_mg2a_full_statistics_v1` và `--mg2b-dir results/graph/rsa_data/mg2b/full_v1`.

## RSA VirusTotal Live Enrichment Experiment

**OBSERVED, 2026-11-14 07:41–07:55 UTC.** Branch `feat/mg1-rsa-static`, commit nền `6ab76776b4c51a36e344889a6fbae3e642062e79`; RSA tree SHA-256 `c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2`. Input là `rsa_ioc_full_20261114_v3/ioc_records.parquet` SHA-256 `1dca03b8...ba91`.

- Run `rsa_vt_live_full_20261114T074114Z` dùng cấu hình redacted: 2 key slots; per-key/shared 4 requests/phút; shared day 100; concurrency 1; independent quota false; URL lookup/submission và file upload false.
- Pilot 4 + 4 + 2 requests được independent validation trước Phase B. Phase B chạy các batch hữu hạn, cách nhau ít nhất 61 giây theo persistent ledger. Tổng 37 HTTP GET attempts; slot `key_01` 37, slot `key_02` 0; không failover, không 429.
- 37 unique lookup keys kết thúc với 34 `FOUND`, 1 `NOT_FOUND`, 2 terminal `HTTP_ERROR_400`; 0 pending. 399 eligible occurrences ánh xạ thành 393 FOUND rows, 2 NOT_FOUND rows và 4 HTTP 400 rows; 188 rows bị privacy/type gate loại. Resume ghi 157 cache/checkpoint hits.
- `quota_state.json` ghi day/month count 37 và không chứa key. Trace thực tế có HTTP status, slot ID, request count, cache/checkpoint, quota và validation events tại `results/ioc/rsa_vt_live_full_20261114T074114Z/pipeline_events.jsonl`.
- Enrichment validation pass (`errors=[]`, 587 records). Live graph delta chỉ tạo ThreatIntelReport cho response `FOUND`/`NOT_FOUND`; validation pass với 1.734 nodes/1.703 edges. Không có `RUNTIME_OBSERVED`, upload, URL submission, risk prediction hoặc thay đổi MG1/MG2.

`NOT_FOUND` không có nghĩa benign. Hai HTTP 400 là provider rejection của lookup report và được giữ như terminal errors, không phải safety evidence. Detection counts là time-scoped VT metadata, không phải benchmark ground truth.

## IOC artifact audit and current pointer

**OBSERVED, 2026-11-14:** 27 run directories/12.68 MiB được kiểm kê đệ quy bằng manifest, validation, primary SHA-256, path/hash dependency và exact reverse reference. Ba RSA artifacts hiện hành được xuất bản tại `results/ioc/CURRENT_RSA.md` và `current_rsa_artifacts.json`; validation trên bản sao tạm đều pass và tree hashes gốc không đổi. Sau phê duyệt Phase B, đúng 8 pre-live RSA directories (4.560.511 bytes) được move nguyên vẹn sang `results/ioc_archive/rsa_pre_live_20261114/`; pre/post SHA-256 khớp toàn bộ. Kết quả cuối: 3 KEEP_ACTIVE, 16 KEEP_RESEARCH_EVIDENCE, 8 ARCHIVED, 0 deleted/review-required. Bốn old relative VT input strings được giữ bất biến và ánh xạ qua archive manifest; không có unresolved current/runtime reference.

## RSA Canonical Evidence Graph V1 (2026-11-18)

| Input | Identity/provenance gate | Canonical output |
|---|---|---|
| SEM2 Full v4 + active provenance | completed 100-case merge, hashes, exact source SHA-256 | claims, evidence, candidate links |
| RSA inventory + MG1 v2 | shared tree hash, file/case identity | skills, files, AST entities |
| RSA MG2A/MG2B | manifests/hashes, preserved status | operations, flows, ordered evidence |
| Current IOC/VT pointer | pointer hashes, PASS validators, shared tree hash | IOC occurrence/identity, supported links, reports |

The Full output is `results/graph/canonical/rsa_full_v1/`. The crosswalk is validated
before fusion; `AMBIGUOUS_MAPPING` stops the build. `graph_validation.json` checks counts,
IDs, endpoints, case isolation, JSON, hashes, leakage, and runtime-evidence boundaries.
PASS means graph integrity, not detection accuracy.

