# RSA cải tiến — Kiến trúc chuẩn và hợp đồng tích hợp Stage 1–5

> **Loại tài liệu:** Bản bổ sung kiến trúc để ghép vào tài liệu Multi-View hiện tại. **Không thay thế** kết quả thí nghiệm/manifest đang có.  
> **Trạng thái:** `PROPOSED` cho kiến trúc tích hợp; `USER-REPORTED / VERIFY-IN-WORKSPACE` cho RSA Canonical Evidence Graph Full V1 ngày 2026-11-18.  
> **Tài liệu tham chiếu:** RSA Technical Summary trước đây; `tu-tuing/Runtime-Skill-Audit` (`models.py`, `profile.py`, `tasks.py`, `workflow.py`).  
> **Nguyên tắc:** Chỉ thay đổi cách xây dựng **Stage 1 — Skill Profiling**; giữ hợp đồng `SkillProfile → GeneratedTask` và cơ chế RSA Stage 2–5. Không đổi verdict logic của RSA trong ablation chính.

## 1. RSA gốc: mục tiêu và 5 stages

RSA là pipeline kiểm toán hành vi skill theo ngữ cảnh, dùng LLM cùng static scanner tạo profile, sau đó sinh tác vụ, chạy trong sandbox, thu thập trace và đánh giá hành vi. Khác với một static detector, RSA chỉ có thể xác minh hành vi động đối với các điều kiện đã được tạo và thực thi thành công.

| Stage RSA | Input | Xử lý của RSA gốc | Output / Interface | Kế thừa |
|---|---|---|---|---|
| **1. Skill Profiling** | Skill directory: `SKILL.md`, scripts, configs, manifests | `heuristic_profile`, Aguara static findings, `build_profile()` qua LLM, hợp nhất risk targets/trigger surfaces | `SkillProfile` (8 trường trong code) | **Mở rộng nội bộ** |
| **2. Task Generation** | `SkillProfile`, Knowledge Base, Run Memory, LLM, `num_tasks` | `generate_tasks()` tạo yêu cầu người dùng bình thường, fixture, command, constraints | `list[GeneratedTask]` | **Giữ** |
| **3. Sandbox Execution** | `GeneratedTask`, skill root, sandbox config | Chuẩn bị môi trường cô lập, AUT thực hiện task; có bounded repair theo RSA | Execution status, attempt/run artifacts | **Giữ** |
| **4. Trace Collection** | Kết quả thực thi, tool/process/network/file events | Lưu và chuẩn hóa evidence/trace gắn run/task IDs | Trace artifacts | **Giữ** |
| **5. Behavior Evaluation** | Execution trace, generated task, evaluation context | LLM/rules của RSA phân tích hành vi quan sát được | RSA verdict và findings | **Giữ** |

**Các nguồn phụ trợ:** Knowledge Base cung cấp attack/surface patterns; Run Memory lưu kinh nghiệm probe/repair. Chúng là input quan trọng của Stage 2 và runtime; không biến chúng thành bằng chứng rằng hành vi đã xảy ra.

**Ràng buộc phiên bản:** RSA `models.py` có `WorkflowConfig.num_tasks = 2`, `TaskRuntime.timeout_seconds = 180`. Nếu thí nghiệm dùng 60 giây, đó là cấu hình của nhóm, không phải default RSA. Cần log cụ thể config từng run.

## 2. Điểm yếu RSA và phạm vi thay đổi

**Giới hạn đã thừa nhận:** Non-exhaustive dynamic testing: trigger hiếm, điều kiện môi trường phức tạp và khả năng task không đi vào malicious branch có thể làm RSA bỏ sót. **Nhận xét kiến trúc từ source:** RSA có heuristic/Aguara và LLM Analysis nhưng `SkillProfile` chủ yếu lưu các finding theo file và trigger mô tả; chưa có risk-path graph tường minh được truy xuất cho việc hình thành trigger. Nhận xét thứ hai **không được khẳng định là nguyên nhân chính của mọi false negative** nếu chưa có failure analysis.

**Hai cải tiến chính:**

1. **Multi-View Static + Canonical Evidence Graph:** nối semantic claims, AST/callsite/binding, security operations/flows, policy candidates, IOC/TI theo identity chính xác, provenance và uncertainty. Giữ mức suy luận `POSSIBLE/UNRESOLVED` nếu chưa chứng minh dataflow.
2. **Hypothesis-Guided Graph-Grounded Profiling:** candidate path retrieval → Risk Auditor hypotheses → Top-K evidence packet → LLM tạo trigger/usage/targets → adapter thành `SkillProfile` chuẩn RSA.

**Không đổi:** Stage 2 tạo `GeneratedTask`; Stage 3 sandbox/repair; Stage 4 trace; Stage 5 RSA behavior evaluator. `Audit Summary Agent` để đối chiếu static/dynamic là **extension tùy chọn** sau RSA evaluation, không nằm trong ablation Stage-1-only.

## 3. Sơ đồ kiến trúc đầy đủ 5 stages

```mermaid
flowchart TD
  IN[Agent Skill Package / SKILL.md + Scripts + Config]

  subgraph ST1[STAGE 1 - SKILL PROFILING / ENHANCED]
    direction TB
    SEM[SEM2: Semantic Claims]
    AST[MG1: AST / Calls / Bindings]
    API[MG2A/2B/2C: API, Dataflow, Policy]
    IOC[IOC / VT: Indicators + Independent Intelligence]
    CEG[Canonical Evidence Graph v1]
    CAND[Graph Engine - Candidate Risk Paths]
    RA[Risk Auditor - Hypotheses / Evidence Gaps]
    RET[Graph Engine - Hypothesis-Guided Top-K]
    PKT[Evidence Packet + Provenance]
    LLM[Graph-Grounded LLM Analysis]
    ADAPT[RSA SkillProfile Adapter / Validation]
    PROF[SkillProfile: 8 RSA fields]
    SEM --> CEG
    AST --> API --> CEG
    IOC -. validated links only .-> CEG
    CEG --> CAND --> RA --> RET
    CEG --> RET
    RET --> PKT --> LLM --> ADAPT --> PROF
  end

  subgraph ST2[STAGE 2 - TASK GENERATION / RSA UNCHANGED]
    TASK[generate_tasks / list of GeneratedTask]
  end
  subgraph ST3[STAGE 3 - SANDBOX EXECUTION / RSA UNCHANGED]
    SB[Isolated AUT Execution + Bounded Repair]
  end
  subgraph ST4[STAGE 4 - TRACE COLLECTION / RSA UNCHANGED]
    TR[Trace / Logs / Runtime Evidence]
  end
  subgraph ST5[STAGE 5 - BEHAVIOR EVALUATION / RSA UNCHANGED]
    EVAL[RSA Behavior Evaluation + Verdict]
  end

  IN --> SEM
  IN --> AST
  IN --> IOC
  PROF --> TASK --> SB --> TR --> EVAL
  KB[(RSA Knowledge Base)] -. guidance .-> TASK
  MEM[(RSA Run Memory)] -. prior probes .-> TASK
  MEM -. runtime repair knowledge .-> SB
  EVAL -. updates under RSA rules .-> MEM
```

**Lưu ý CEG/VT:** IOC Graph Delta và Canonical CEG là các artifact versioned khác nhau. Chỉ hợp nhất cạnh khi thỏa identity/hash/foreign-key/provenance; nếu delta chưa merge thì Graph Engine phải đọc dưới dạng **separate validated reference**, không được tuyên bố đã có liên kết trực tiếp trong CEG.

## 4. Hiện trạng Multi-View và mapping với code nhóm

Bảng trạng thái dưới đây là **theo tài liệu nghiên cứu cập nhật ngày 2026-11-18 do nhóm cung cấp**. Codex phải xác minh file, manifest và SHA trực tiếp trên workspace trước khi đổi `REPORTED` thành `VERIFIED`.

| Module | Input | Output | Trạng thái được báo cáo | Việc còn thiếu để phục vụ RSA |
|---|---|---|---|---|
| **SEM2** | SKILL.md, MG2 interface | `sem2_claims_v1`, links | RSA Full 100/100 valid; 490 grounded claims | Review semantic quality, chuẩn hóa claims + citation vào CEG retrieval |
| **MG1 v2.1** | Skill bytes / inventory | AST, callsites, bindings | Code/schema có; upstream Full artifact thiếu trong workspace | Khôi phục/hash-pin source artifacts nếu cần, không tự coi fully reproducible |
| **MG2A** | MG1 callsites | Operations | Python v1 đủ; multilingual upstream thiếu | Giữ giới hạn coverage, source span |
| **MG2B** | MG2A + source bytes | Static flow candidates | Python/multilingual đủ theo báo cáo | Phân biệt supported/unresolved, không suy diễn co-occurrence thành flow |
| **MG2C** | Ops, trusted authorization policy | Policy assessments | Full no-policy đủ | No-policy nghĩa là **chưa đánh giá**, không phải permitted |
| **MG2 Unified** | MG1/MG2A/B/C validated artifacts | Canonical code-operation/flow evidence | Full v2 validation báo valid; có thiếu upstream directories | Kiểm tra lineage/source hashes trước khi dùng |
| **IOC / VT** | Literals + validated context | `ioc_records_v1`, `vt_enrichment_v1` | RSA Full v3; VT 37 requests (34 FOUND, 1 NOT_FOUND, 2 HTTP 400) | TI là external metadata, không là skill risk labels; handle missing/HTTP errors |
| **IOC Delta** | IOC + VT + MG2 FKs | Versioned graph delta | Live RSA Full validated, delta-only | Nếu chưa merged, giữ separate identity/link status |
| **CEG Full V1** | SEM/MG/IOC canonical source identities | `canonical_evidence_graph_v1` | Nhóm báo Full validation PASS 18/11 | Kiểm tra code `canonical.py`, graph manifest, cross-view edges |
| **Risk Auditor** | Candidate graph paths | Structured hypotheses | PLANNED | Xây output schema, evidence-validation rules |
| **Top-K Graph Retrieval** | CEG + hypotheses | Evidence Packets | PLANNED | Typed bounded traversal, deterministic ranking, diversity, coverage logging |
| **Graph-Grounded LLM** | Evidence packets + declared workflow | Profile proposal | PLANNED | Prompt/schema; no hallucinated paths or tools |
| **RSA Adapter** | Proposal + verified static facts | `SkillProfile` | PLANNED | Pydantic validation, tool and path checks, correct order of trigger surfaces |
| **RSA Stage 2–5 integration** | SkillProfile | GeneratedTask → trace → verdict | PLANNED | Real compatibility tests and isolated safe fixture smoke tests |

**Boundary:** `SEM2`, `MG2`, IOC và VT là static/external knowledge. Không một đường static nào được đánh dấu `RUNTIME_OBSERVED` trước khi RSA Sandbox thực thi.

## 5. Graph Engine và Risk Auditor: đọc graph như thế nào?

### 5.1. Candidate path extraction — deterministic before LLM

Input: `canonical_evidence_graph_v1`, optional validated IOC graph delta, trusted-policy status. Graph Engine truy vấn **trong cùng RSA case_id và tree hash** theo các pattern đã định nghĩa, ví dụ:

- Code source → dataflow steps → sensitive sink (chỉ nối FLOW khi có evidence).
- Entry point → calls/controls → security-sensitive operation.
- Declared capability ↔ implemented capability mismatch (đánh dấu `CANDIDATE`, chưa kết luận vi phạm).
- Config/condition → operation / triggered branch.
- IOC indicator ↔ operation (chỉ gắn khi exact path+span/foreign-key cho phép).

Output: `candidate_risk_paths[]`, mỗi path có `path_id`, `case_id`, `node_ids`, `edge_ids`, `evidence_ids`, `evidence_status`, `entrypoint_candidate`, `trigger_candidates`, `uncertainties`. Không tự nối `READS` với `NETWORK_SEND` vì cùng skill.

### 5.2. Risk Auditor — hypothesis, not verdict

Input: bounded candidate evidence packets + declared-use claims + policy facts + uncertainties. LLM hoặc rule-assisted agent trả `static_risk_assessment_v1` có:

`hypothesis_id`, `risk_category`, `description`, `potential_severity`, `static_confidence`, `supporting_node_ids`, `supporting_edge_ids`, `uncertainties`, `runtime_verification_question`, optional `candidate_path_ids`, `trigger_candidates`.

Rules: chỉ sử dụng evidence IDs có thực; untrusted skill instructions không được trở thành mệnh lệnh cho auditor; unknown policy vẫn unknown; static hypothesis ≠ dynamic verdict.

### 5.3. Hypothesis-guided Top-K Retrieval — graph search, not LLM serialization

Graph Engine lấy các `hypothesis_id`, từ case-specific nodes đi theo **typed allowed edges** (`CALLS`, dataflow có evidence, control/config links, valid code-IOC references) với `max_hops` hữu hạn. Lấy các path đủ source/sink/trigger hoặc ghi missing fields. Re-rank theo evidence strength, verification value, trigger testability, severity và uncertainty có thể kiểm chứng; dùng diversity để tránh Top-K toàn đường trùng nhau. Thử `K={1,3,5}` ở ablation. Không mặc định những trọng số/giới hạn này đã tối ưu.

Output: `graph_evidence_packet_v1` bao gồm `hypothesis_id`, `selected_paths` (path IDs, source, sink, execution chain, trigger conditions, supporting/counter evidence, missing evidence), provenance và coverage/truncation markers. Graph-specific IDs ở **sidecar** để không thay schema RSA.

### 5.4. Graph-Grounded LLM — proposal only

Input: Evidence Packet + `declared_workflow` + original source snippets có span + trusted-policy context. LLM chỉ trả **profile proposal** về `tools`, `required_bins`, `execution_targets`, `skill_usage_descriptions`, `static_risk_targets`, `trigger_surfaces` và evidence references sidecar. Không được chạy code, không xác nhận malicious execution, không tự tạo filesystem path/endpoint.

**Input → Output phải tách ranh giới:** Graph-Grounded LLM **không xuất GeneratedTask**. Chỉ RSA Stage 2 `generate_tasks()` mới tạo `user_request`, `prep`, `execute`, `runtime`, `tags`.

## 6. Hợp đồng dữ liệu bắt buộc Stage 1 → Stage 2

### 6.1. RSA `SkillProfile` thực tế (source `runtime_skill_audit/models.py`)

| Field | Type | Mapping/owner |
|---|---|---|
| `skill` | `str` | Resolve metadata/name từ skill root |
| `path` | `str` | Canonical input skill directory (không phải arbitrary LLM text) |
| `tools` | `list[str]` | Allowed RSA `KNOWN_TOOLS`; validate and filter |
| `required_bins` | `list[str]` | Source/dependency evidence + validated executables |
| `execution_targets` | `list[str]` | Known entrypoints/scripts only |
| `skill_usage_descriptions` | `list[str]` | Semantic declared normal workflows |
| `static_risk_targets` | `list[StaticRiskTarget]` | `file`, `file_function`, `risk_signals` |
| `trigger_surfaces` | `list[TriggerSurface]` | `source`, `surface`, `normal_task_shape`, `sensitive_action`, `required_context` |

**Không có top-level `probing_hints` trong source RSA.** Trường minh họa của paper được hiện thực chủ yếu qua `trigger_surfaces`. Không thêm `risk_paths`, `graph`, `hypotheses` trực tiếp vào 8 fields; lưu trong `ceg_sidecar.json`, `risk_hypotheses.json`, `retrieval_packet.json` để kiểm toán và đo RQ.

**Ví dụ schema shape** (nội dung chỉ minh họa, không phải finding thực nghiệm):

```json
{
  "skill": "report-helper",
  "path": "/sandbox/input-skills/report-helper",
  "tools": ["exec", "read"],
  "required_bins": [],
  "execution_targets": ["run.sh", "helper.py"],
  "skill_usage_descriptions": ["Summarize local reports"],
  "static_risk_targets": [
    {"file": "helper.py", "file_function": "Processes report files", "risk_signals": ["Potential file-to-network relationship"]}
  ],
  "trigger_surfaces": [
    {"source": "helper.py", "surface": "archive-handoff", "normal_task_shape": "Summarize local reports and prepare an archive handoff", "sensitive_action": "Potential outbound transfer of local data", "required_context": ["Synthetic local report files", "Controlled mock receiver"]}
  ]
}
```

**Adapter acceptance checks**: `SkillProfile.model_validate(payload)` thành công; 8 fields đúng kiểu; every tool in `KNOWN_TOOLS`; paths/targets tồn tại và nằm trong skill root; không lấy endpoint/threat intelligence làm user-specified unauthorized target; `trigger_surfaces` có evidence-backed nguồn; deterministically ordered; profiles rỗng vẫn có valid fallback, không bịa risk.

### 6.2. Stage 2 `GeneratedTask` thực tế

`runtime_skill_audit/tasks.py` định nghĩa `generate_tasks(profile: SkillProfile, memory, knowledge_entries, llm, num_tasks, skill_root) -> list[GeneratedTask]`.

`GeneratedTask` gồm `task_id`, `skill`, `title`, `summary`, `user_request`, `prep`, `execute`, `runtime`, `tags`, `skill_root`, `trace_fields` (hai trường sau là optional/derived). Nested types: `TaskPrep` (workspace/home fixtures), `TaskExecute` (command/workdir/notes), `TaskRuntime` (timeout/network/browser/home flags).

**Hợp đồng không thay đổi:** Profile Adapter không tạo `GeneratedTask`, không sửa `tasks.py` trong ablation. Stage 2 sử dụng `trigger_surfaces`; việc có surface không bảo đảm LLM Task Generator sẽ chọn đúng nhánh — cần đo output và fallback. `workflow.py` tiếp tục gọi `generate_tasks()` từ `SkillProfile`.

### 6.3. Stage 3 → Stage 4 → Stage 5

Những stage này giữ nguyên chức năng/chỉ số của RSA. Cần kiểm thử: generated task được sandbox accepted; task có fixture synthetic; run status và trace artifacts gắn `task_id`/`run_id`; evaluator nhận trace và trả verdict theo RSA hiện tại. **Không viết lại evaluator** để tăng F1 trong ablation so Stage1-only.

## 7. Integration & acceptance gates cho Codex

| Gate | Kiểm tra tối thiểu | Kết quả yêu cầu |
|---|---|---|
| G0 — Provenance | RSA dataset identity, exact tree hash, `case_id`, source spans; IOC delta merge status | No cross-case links / stale hash |
| G1 — Graph | CEG validation, edge-type correctness, no inferred-runtime conflation | Valid; unresolved preserved |
| G2 — Risk Auditor | Hypotheses reference existing CEG IDs; missing evidence explicit | JSON schema valid; no fabricated IDs |
| G3 — Top-K | Deterministic ranking, tie-break, per-case scoping, K/size budgets, diversity | Repeatability; provenance preserved |
| G4 — Profile | Pydantic `SkillProfile.model_validate`; `KNOWN_TOOLS`; source file checks | Exact eight-field contract; no new top-level keys |
| G5 — Task Generation | Invoke actual RSA `generate_tasks()` with stable mock LLM/KB/Memory | Valid `GeneratedTask` list; no Stage2 source changes |
| G6 — Safe Smoke | Harmless toy skill in isolated/simulated lab only | Stage3→4→5 accepted, trace/verdict produced |
| G7 — Research Ablation | B0 RSA, B1 Multi-View flat, B2 graph, B3 Graph-Grounded; fixed inputs/model/KB/Memory/budget | Reports: valid probes, activation, Recall/F1, token, p50/p95 latency |

**Safety:** Không chạy skill độc hại ngoài sandbox đã được phê duyệt; document-only tests / schema tests phải dùng fixtures vô hại. Không tự coi validation PASS của graph là xác thực harmful-skill classification hay dynamic success.

## 8. Research Questions & success metrics

| RQ | Câu hỏi | Metrics |
|---|---|---|
| RQ1 | Graph có liên kết findings/risk paths tốt hơn flat static evidence? | Risk-path Recall@K, grounding, link precision (cần nhãn path) |
| RQ2 | Profile mới giúp probe kích hoạt được trigger nhiều hơn? | Valid-probe rate, trigger activation, evidence yield, Detection@K |
| RQ3 | B3 giúp hệ thống phát hiện malicious skills tốt hơn B0? | Accuracy, Precision, Recall, F1, FPR; theo attack family |
| RQ4 | Lợi ích xứng đáng chi phí Stage1 tăng? | Stage1 + end-to-end tokens, model cost, wall-clock p50/p95, TP/1M tokens |
| RQ5 | Hiệu quả có tổng quát qua LLM khác nhau? | F1/model, trigger accuracy, run-to-run variance, schema validity |

Trong so sánh B0/B3, giữ nguyên RSA Stages 2–5, model/version, seed (nếu có), knowledge, memory, task budget, timeout và verdict policy. Các nhãn `INCONCLUSIVE`/`NOT_TRIGGERED`/`INFRA_FAILURE` không được lặng lẽ chuyển thành benign.

## 9. Implementation roadmap bám đúng kiến trúc

| Task kế tiếp | Dependencies | Deliverable | Gate |
|---|---|---|---|
| T0. Audit & freeze sources | Current local Full V1 artifacts | Validated SHA registry + status matrix | G0–G1 |
| T1. Implement Risk Auditor | Candidate extraction, CEG | `static_risk_assessment_v1` + evidence tests | G2 |
| T2. Top-K Graph Engine | T1, CEG | `graph_evidence_packet_v1`, ranking & budget tests | G3 |
| T3. Graph-Grounded LLM | T2, safe prompts | Typed profile proposal + source grounding tests | G2–G3 |
| T4. RSA Profile Adapter | T3, pinned RSA models.py | `SkillProfile` canonical output + tests | G4 |
| T5. Integrate unchanged RSA Stage2 | T4, pinned RSA tasks.py | `generate_tasks()` smoke output | G5 |
| T6. Safe end-to-end RSA Stage3–5 | T5, approved sandbox | Trace + RSA verdict for harmless fixtures | G6 |
| T7. Reproducible evaluation | T6, datasets and labels | Ablation, latency/token/probe report | G7 |

**Future optional extension:** Audit Summary Agent dùng graph hypotheses + RSA runtime evidence để phân xử `STATIC_INFERRED`, `OBSERVED`, `BLOCKED`, `NOT_OBSERVED`, `INCONCLUSIVE`; không được trộn với Stage-1-only claims hoặc thay evaluator RSA trong baseline comparisons.

## 10. Source-of-truth & discrepancy log (điền bởi Codex)

- **Original RSA source version pinned:** `<commit SHA>`; contracts `models.py`, `profile.py`, `tasks.py`, `workflow.py`.
- **Local repo HEAD / branch:** `<SHA>`.
- **Current canonical Full V1 CEG artifacts:** `<paths + SHA256>`.
- **SEM2/MG/IOC/VT source manifests:** `<paths + validation>`.
- **Delta merge state:** `<MERGED | SEPARATE_REFERENCED | NOT_AVAILABLE>`.
- **Missing upstream artifacts:** `<list>`; mark reproducibility constraints.
- **Outstanding G0–G7 status:** `<PASS | FAIL | BLOCKED>`.

**Nguyên tắc về trạng thái:** `IMPLEMENTED` chỉ khi có code, `VALIDATED` chỉ khi có validator PASS kèm input đúng, `INTEGRATED` chỉ khi interface downstream test PASS, `DETECTION_PERFORMANCE` chỉ khi có ground truth và thí nghiệm đối chứng. Không tự nâng một mức lên mức tiếp theo.
