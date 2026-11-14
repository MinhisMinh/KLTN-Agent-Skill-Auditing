# Implementation History and Evidence Inventory

**Reconstructed:** 2026-11-14 từ Git log, source, manifests và validation artifacts. Đây là retrospective inventory, không phải event log được tạo ngược.

| Module | Giai đoạn | Công việc/kết quả | Evidence | Status |
|---|---|---|---|---|
| EDA | 2026-10 | P0/P1/P1.5 inventory, integrity, bias, leakage, context | commits từ `c012ffd`; `results/eda/`; docs | Full run + validation present |
| MG0/MG1/MG2 | 2026-10 | graph base, AST, operations, flows, policy | commits `53a2ea6`, `0b76a25`, `0597b34`; manifests | Full artifacts largely present |
| MG3/MG4/MG5 | 2026-10 | candidates, review infrastructure, label-free features/gates | commits `2db1d06`, `a2848fe`; results/docs | Full candidates/features; supervised evaluation blocked |
| SEM0/SEM1 | 2026-10 | sanitized hosting and deterministic connectivity | commits `5375f27` onward; semantic artifacts | tests + one connectivity run |
| SEM2 | 2026-10 | grounded claims, checkpoint/resume, structured decoding | commits `17baeb7`, `fc4ffae`; source/tests | synthetic validation; full run blocked |
| MG1 security structure/RSA | 2026-11 | v1/v2 structural facts and RSA evaluation | commits `e143a42`, `ff2455b`; results/docs | Full RSA v2 validation present |
| IOC v1 | 2026-11-14 | extraction, normalization, contextual linking, trace/manifest, validators | `src/auditor/ioc/`; `tests/test_ioc_*`; pilot v4 | Source + tests + offline pilot + independent validation |
| VT v1 | 2026-11-14 | privacy gate, official GET paths, multi-key quota/cooldown/failover, TTL cache | mocked tests; v4 dry-run | No live request performed |
| IOC graph delta v1 | 2026-11-14 | versioned supplemental nodes/edges | v4 graph delta + validation | Delta valid; canonical merge not implemented |

Artifact availability caveat: `results/graph/mg1_multilang_full_v2_1/` và `mg2a_multilang_full_v2/` không còn trong workspace, dù MG2 Unified manifest ghi hashes/path lịch sử. Không tái tạo hoặc giả lập chúng trong nhiệm vụ IOC.

Pilot v1 phát hiện standalone-domain false positives và được giữ nguyên làm failure evidence. v2 áp dụng TLD/context filter. v3 kiểm chứng operation linking; v4 bổ sung manifest Git/runtime và validation event, là artifact báo cáo hiện hành. Không có unique eligible flow link và không pilot nào gọi VirusTotal.

Pytest được giới hạn bằng `testpaths = ["tests"]` và `norecursedirs` để test discovery không import/execute tệp có tên giống test bên trong dataset không tin cậy. Starter package được test trong process riêng do dùng một `auditor` namespace độc lập.

