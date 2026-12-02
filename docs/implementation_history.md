# Implementation History and Evidence Inventory

**Reconstructed:** 2026-11-18 từ Git log, source, manifests và validation artifacts. Đây là retrospective inventory, không phải event log được tạo ngược.

| Module | Giai đoạn | Công việc/kết quả | Evidence | Status |
|---|---|---|---|---|
| EDA | 2026-10 | P0/P1/P1.5 inventory, integrity, bias, leakage, context | commits từ `c012ffd`; `results/eda/`; docs | Full run + validation present |
| MG0/MG1/MG2 | 2026-10 | graph base, AST, operations, flows, policy | commits `53a2ea6`, `0b76a25`, `0597b34`; manifests | Full artifacts largely present |
| MG3/MG4/MG5 | 2026-10 | candidates, review infrastructure, label-free features/gates | commits `2db1d06`, `a2848fe`; results/docs | Full candidates/features; supervised evaluation blocked |
| SEM0/SEM1 | 2026-10 | sanitized hosting and deterministic connectivity | commits `5375f27` onward; semantic artifacts | tests + one connectivity run |
| SEM2 | 2026-10–11 | grounded claims, checkpoint/resume, RSA adapter, Qwen2.5-32B structured-output compatibility | source/tests; `rsa_sem2_qwen32b_full_v4` | RSA Full LIVE 100/100, 490 claims, independent validation PASS |
| MG1 security structure/RSA | 2026-11 | v1/v2 structural facts and RSA evaluation | commits `e143a42`, `ff2455b`; results/docs | Full RSA v2 validation present |
| IOC v1 | 2026-11-14 | extraction, normalization, contextual linking, trace/manifest, validators | `src/auditor/ioc/`; `tests/test_ioc_*`; pilot v4 | Source + tests + offline pilot + independent validation |
| VT v1 | 2026-11-14 | privacy gate, official GET paths, persistent shared quota/cache/resume, bounded HTTP-attempt budget | mocked tests; RSA dry-run v5; RSA live Full | Live Full independently valid; 37 requests, no 429/failover |
| IOC graph delta v1 | 2026-11-14 | versioned supplemental nodes/edges; publish VT nodes only for actual FOUND/NOT_FOUND responses | v4 delta; RSA live delta + validation | Live delta valid; canonical merge not implemented |
| RSA IOC directory adapter | 2026-11-14 | direct directory inventory, stable RSA IDs, symlink/path isolation, RSA MG2A/B linking | `rsa_ioc_smoke_20261114_v1`; `rsa_ioc_full_20261114_v3` | Smoke và Full independently valid |
| RSA VT live | 2026-11-14 | approved report-only lookup over 37 deduplicated public indicators, pilot then bounded resume batches | `rsa_vt_live_full_20261114T074114Z`; trace/ledger/cache/validation | Full live complete and valid; 34 FOUND, 1 NOT_FOUND, 2 HTTP 400 |

Artifact availability caveat: `results/graph/mg1_multilang_full_v2_1/` và `mg2a_multilang_full_v2/` không còn trong workspace, dù MG2 Unified manifest ghi hashes/path lịch sử. Không tái tạo hoặc giả lập chúng trong nhiệm vụ IOC.

Pilot v1 phát hiện standalone-domain false positives và được giữ nguyên làm failure evidence. v2 áp dụng TLD/context filter. v3 kiểm chứng operation linking; v4 bổ sung manifest Git/runtime và validation event, là artifact báo cáo hiện hành. Không có unique eligible flow link và không pilot nào gọi VirusTotal.

Pytest được giới hạn bằng `testpaths = ["tests"]` và `norecursedirs` để test discovery không import/execute tệp có tên giống test bên trong dataset không tin cậy. Starter package được test trong process riêng do dùng một `auditor` namespace độc lập.

RSA directory smoke xử lý 3 case/15 file và validation pass. Full v3 xử lý toàn bộ 100 case/375 file: 373 file được read, 368 decode, 165 có IOC; 587 IOC, 107 operation links, 27 flow links, 5 invalid UTF-8 và 2 unsupported files. VT dry-run v5 ghi 399 eligible records tương ứng 37 unique lookup keys, 188 skipped và 0 request. Graph delta v3 validation pass với 1.926 nodes/1.895 edges. Các số liệu là OBSERVED coverage cho tree hash `c0b9ce...82b2`, không phải precision/recall.

RSA live run `rsa_vt_live_full_20261114T074114Z` diễn ra 07:41–07:55 UTC bằng các batch 4+4+2 rồi Phase B hữu hạn, shared 4 requests/phút, concurrency 1 và persistent quota. OBSERVED: 37 HTTP attempts = 34 unique FOUND + 1 NOT_FOUND + 2 terminal HTTP 400; 0 HTTP 429, 0 failover, 0 pending, 157 cumulative resume cache/checkpoint hits. Ledger day/month = 37; chỉ slot `key_01` được dùng. Enrichment validation pass trên 587 rows. Graph delta live `rsa_ioc_graph_delta_live_20261114T074114Z` validation pass với 1.734 nodes/1.703 edges. Không upload, URL submission, runtime execution hoặc thay đổi artifact RSA/MG2 cũ.

Ngày 2026-11-18, SEM2 RSA Full LIVE plan `sem2plan_f2e51b1c00ddce3deabfcda1` xử lý 100/100 root `SKILL.md` bằng endpoint-served ID `Qwen2.5-32B`, prompt v5 và `structured_outputs.json`. OBSERVED: 490 claims, 102 successful segments, 103 extraction attempts, 151.180 prompt + 45.503 completion tokens, zero failed/pending segments, full merge và independent validation PASS. Một document dùng strict CP1252 fallback; underlying remote checkpoint/vLLM version không được API expose. Grounding/schema validity không phải semantic precision/recall.

Ngày 2026-11-14, IOC artifact audit kiểm kê 27 run directories và xuất bản machine-readable inventory/current pointers. Ba active artifacts giữ nguyên hash; 16 pilot/smoke/cited runs được giữ làm research evidence. Sau phê duyệt Phase B, tám pre-live RSA runs trong hai dependency groups (4.560.511 bytes) được move sang `results/ioc_archive/rsa_pre_live_20261114/`. Archive sidecar giữ old/new paths và file-level pre/post hashes; mọi hash khớp, archived-chain/active-chain validations pass, không có run nào bị xóa.

## 2026-11-18 — RSA Canonical Evidence Graph Full V1

- Added deterministic canonical contracts, Full builder, validator, case inspection, and
  the Risk Auditor evidence-pack interface.
- Fused 100 RSA cases from completed SEM2 Qwen2.5-32B, MG1/MG2A/MG2B, current IOC, and
  live VT artifacts without rerunning extraction, model calls, benchmark code, or lookup.
- Published 16,456 nodes and 20,572 edges with zero ambiguous mappings, cross-case edges,
  orphan endpoints, label/secret leaks, or invented runtime observations.
- Confirmed byte-identical outputs in a second build and passed 51 tests plus 3 subtests.

## 2026-11-19 — RSA Unified Research Statistics Full V1

- Added a read-only reporting CLI over source bytes and validated SEM2/IOC/MG1/MG2/canonical artifacts.
- Published 100 case reports, 375 file rows, distribution/uncertainty/runtime tables, a missing-metrics register, annotation template, and label-isolated research graph materialization.
- Explicitly separated the document token proxy from 151,180 prompt and 45,503 completion tokens reported by the live SEM2 service.
- Independent validation passed, and 147 deterministic analytical artifacts were byte-identical across two clean builds.

