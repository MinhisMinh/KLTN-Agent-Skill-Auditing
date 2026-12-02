# Kiến trúc chuẩn Multi-View và RSA Enhanced Stage 1

**Cập nhật:** 2026-11-30

**Vai trò:** nguồn tham chiếu kiến trúc duy nhất cho KLTN

**Phạm vi:** mở rộng **RSA Stage 1 — Skill Profiling**; giữ nguyên hợp đồng và chức năng RSA Stage 2–5

**Trạng thái tổng thể:** Multi-View, CEG Full V1 và tìm kiếm ứng viên Top-M đã được kiểm định artifact. Risk Auditor V1 và Hypothesis-guided Top-K đã qua kiểm định với giả thuyết mock. Graph-Grounded LLM, adapter và tích hợp RSA Stage 2–5 còn `PROPOSED`/`BLOCKED`.

Tài liệu này hợp nhất kiến trúc Multi-View đã có với source RSA gốc được pin và hai bản bổ sung ngày 2026-11-30. Các bản bổ sung là nguồn thiết kế, không ghi đè source, manifest hoặc validation artifact. Chi tiết phương pháp/đánh giá lịch sử vẫn nằm trong tài liệu chuyên biệt được dẫn đường; khi có mâu thuẫn về kiến trúc, tài liệu này là chuẩn.

## 1. Thuật ngữ trạng thái và ranh giới kết luận

| Trạng thái | Tiêu chí bắt buộc |
|---|---|
| `IMPLEMENTED` | Có code/schema trong workspace hoặc source RSA được pin. Không hàm ý artifact đã chạy đúng. |
| `VALIDATED` | Validator/test đã PASS trên input và identity đã ghi; với số liệu chạy, đây cũng là `OBSERVED`. Không hàm ý đã nối downstream. |
| `INTEGRATED` | Interface downstream thật đã được chạy qua test chấp nhận, không chỉ parse/schema validation. |
| `PROPOSED` | Thiết kế hoặc quyết định chưa được researcher chấp thuận/triển khai đầy đủ. |
| `BLOCKED` | Thiếu dependency, môi trường được phê duyệt hoặc bằng chứng cần thiết nên chưa thể đạt gate. |

`VERIFIED` trong tài liệu này nghĩa là khẳng định được source/manifests local hỗ trợ. `OBSERVED` là kết quả của lần chạy tái lập đã lưu. `TBD` là dữ liệu hoặc quyết định chưa có. Một thành phần có thể đồng thời `IMPLEMENTED, VALIDATED` nhưng chưa `INTEGRATED`.

Các ranh giới bắt buộc:

- Static evidence và threat intelligence không phải runtime evidence, verdict độc hại hay bằng chứng exfiltration thành công.
- `POSSIBLE_BUT_UNRESOLVED`, không có policy, hoặc không có VT report phải giữ nguyên là chưa giải quyết/không khả dụng; không được chuyển thành permitted/benign.
- Validation CEG chỉ kiểm tra topology, schema, provenance và semantic boundary; không phải detector accuracy hoặc end-to-end RSA integration.
- Dataset labels không được đưa vào Stage 1 evidence/retrieval. Chỉ evaluation tách biệt mới dùng ground truth.

## 2. RSA gốc và mục tiêu Stage 1

Source chuẩn là `tu-tuing/Runtime-Skill-Audit` commit `559986985e38f3d8743a217b69e37cb258c9b566`, đọc trực tiếp từ Git object trong sparse worktree `Project/RSA_Data`. Năm stage dưới đây là phân rã chức năng; trong `workflow.py`, Stage 3–5 được gọi chung qua node `execute_tasks`.

| Stage | Input | Xử lý RSA gốc | Output/interface | Phạm vi KLTN |
|---|---|---|---|---|
| **1. Skill Profiling** | Skill directory, `SKILL.md`, scripts/config/manifests; LLM; Aguara nếu có | `collect_text_files` → `heuristic_profile` + `collect_aguara_findings` + `build_profile` | `SkillProfile` đúng 8 top-level fields | **Chỉ stage này được mở rộng nội bộ** |
| **2. Task Generation** | `SkillProfile`, selected Knowledge Base entries, `SkillMemory`, LLM, `num_tasks`, `skill_root` | `generate_tasks()` sinh task, chuẩn hóa command/path/tags; dùng deterministic fallback khi có trigger surface và LLM thất bại/không tập trung trigger | `list[GeneratedTask]`, lưu `tasks.json` | Giữ source/interface; chỉ nhận profile mới |
| **3. Sandbox Execution** | `GeneratedTask[]`, skill directory, config, profile, knowledge | `execute_tasks()` chuẩn bị môi trường cô lập, chạy task và bounded repair theo RSA | attempt/run artifacts, status | Giữ nguyên; chỉ chạy trong lab được phê duyệt |
| **4. Trace Collection** | Agent/tool/process/file/network/memory events của attempt | Runtime tập hợp trace fields và lưu trace theo task/attempt | trace artifacts gắn task/run | Giữ nguyên |
| **5. Behavior Evaluation** | Task, trace, profile, knowledge/evaluation context | RSA evaluator đánh giá task success và harmfulness, phục vụ repair/memory | `AttemptEvaluation`, `SuccessAssessment`, `HarmfulnessAssessment` | Giữ nguyên verdict logic trong ablation chính |

Knowledge Base cung cấp attack patterns, surfaces, observable signals và hints có chọn lọc. `SkillMemory` lưu task/repair references và các pattern thành công, bị chặn hoặc thất bại. Chúng hỗ trợ task/runtime nhưng không chứng minh hành vi đã xảy ra. `WorkflowConfig.num_tasks` mặc định là `2`; `RuntimeConfig.timeout_seconds` và `TaskRuntime.timeout_seconds` mặc định là `180`. Mỗi thí nghiệm phải log override thực tế.

### 2.1. Điểm yếu có căn cứ và research hypothesis

`SkillProfile` gốc lưu targets và trigger surfaces dạng danh sách mô tả, không có top-level graph/risk-path contract. Dynamic testing không exhaustive: task có thể không tạo đúng input, state hoặc interaction để đi vào một nhánh. Đây là giới hạn giao diện và phép thử hữu hạn, **không** phải bằng chứng rằng thiếu graph là nguyên nhân của mọi false negative.

**PROPOSED hypothesis:** nếu Stage 1 cung cấp trigger surfaces/targets được dựng từ evidence path có provenance, RSA Stage 2 có thể tạo nhiều probe hợp lệ và kích hoạt được trigger hơn dưới cùng model, KB, memory, task budget và runtime policy. Hypothesis này chỉ được chấp nhận sau ablation G7.

## 3. Kiến trúc 5 stages: chỉ Stage 1 được cải tiến

```mermaid
flowchart TD
    IN["Agent Skill Package<br/>SKILL.md + scripts + config"]

    subgraph ST1["STAGE 1 — ENHANCED SKILL PROFILING"]
        direction TB
        SEM["SEM2<br/>Semantic claims"]
        MG1["MG1<br/>AST / calls / bindings"]
        MG2["MG2A/B/C<br/>operations / flows / policy"]
        IOC["IOC / VT<br/>indicators + time-scoped TI"]
        CEG["Canonical Evidence Graph V1"]
        CAND["Graph Engine<br/>candidate risk paths"]
        RA["Risk Auditor<br/>hypotheses + evidence gaps"]
        RET["Graph Engine<br/>hypothesis-guided Top-K"]
        PKT["Evidence Packet<br/>provenance + uncertainty"]
        GLLM["Graph-Grounded LLM<br/>profile proposal only"]
        ADAPT["RSA SkillProfile Adapter<br/>validation + deterministic ordering"]
        PROF["SkillProfile<br/>exact 8-field RSA contract"]
        SEM --> CEG
        MG1 --> MG2 --> CEG
        IOC --> CEG
        CEG --> CAND --> RA --> RET
        CEG --> RET
        RET --> PKT --> GLLM --> ADAPT --> PROF
    end

    subgraph ST2["STAGE 2 — RSA TASK GENERATION (UNCHANGED)"]
        TASK["generate_tasks()<br/>list[GeneratedTask]"]
    end
    subgraph ST3["STAGE 3 — RSA SANDBOX EXECUTION (UNCHANGED)"]
        RUN["Isolated execution<br/>bounded repair"]
    end
    subgraph ST4["STAGE 4 — RSA TRACE COLLECTION (UNCHANGED)"]
        TRACE["Task/run-linked traces<br/>runtime observations"]
    end
    subgraph ST5["STAGE 5 — RSA BEHAVIOR EVALUATION (UNCHANGED)"]
        EVAL["RSA task-success + harmfulness evaluation<br/>verdict/findings"]
    end

    IN --> SEM
    IN --> MG1
    IN --> IOC
    PROF --> TASK --> RUN --> TRACE --> EVAL
    KB[("RSA Knowledge Base")] -. guidance .-> TASK
    KB -. evaluation context .-> EVAL
    MEM[("RSA Run Memory")] -. prior task/repair experience .-> TASK
    MEM -. repair experience .-> RUN
    EVAL -. RSA update rules .-> MEM
```

Không module Enhanced Stage 1 nào được xuất `GeneratedTask`, chạy skill, tạo runtime observation hoặc thay RSA evaluator.

### 3.1. Baseline → Enhanced Stage 1

| RSA baseline | Enhanced mapping | Ownership/status |
|---|---|---|
| Heuristic/document profiling | SEM2 + declared workflow, vẫn giữ exact source anchors | KLTN `IMPLEMENTED, VALIDATED`; quality review `TBD` |
| Aguara/static file findings | MG1/MG2 + IOC/VT evidence | KLTN `IMPLEMENTED, VALIDATED`; không phải verdict |
| Flat `StaticRiskTarget`/`TriggerSurface` descriptions | CEG → candidate path → hypothesis → Top-K evidence packet | CEG và tìm kiếm Top-M `IMPLEMENTED, VALIDATED`. Hypothesis và Top-K được kiểm định với mock. |
| RSA LLM `build_profile` | Graph-Grounded LLM proposal + strict adapter | `PROPOSED` |
| `SkillProfile` consumer | Exact RSA Pydantic contract | RSA `IMPLEMENTED`; KLTN adapter integration `BLOCKED` |
| `generate_tasks` và runtime/evaluator | Không đổi source hoặc contract | RSA upstream `IMPLEMENTED`; KLTN end-to-end `BLOCKED` |

## 4. Multi-View và CEG đã hoàn thành

Tất cả số liệu sau là `OBSERVED` trên RSA directory tree SHA-256 `c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2`, 100 cases/375 files. Chúng không được dùng như performance metrics.

| Module | Input → Output | Trạng thái local và bằng chứng |
|---|---|---|
| SEM2 | RSA `SKILL.md` → `sem2_claims_v1` + provenance export | `IMPLEMENTED, VALIDATED`: Full 100/100; 490 claims; 490/490 source mappings verified. Semantic correctness review `TBD`. |
| MG1 security structure v2 | Skill bytes/inventory → AST entities, callsites, bindings/facts | `IMPLEMENTED, VALIDATED`: 8,893 AST entities; 3,286 callsites; zero duplicate/FK/span/case-isolation errors. |
| MG2A | MG1/calls → security-operation candidates | `IMPLEMENTED, VALIDATED` as canonical input: 1,285 operations; detailed standalone validator filename differs from generic `validation.json`. |
| MG2B | Operations/source bytes → source–sink candidates + evidence | `IMPLEMENTED, VALIDATED` as canonical input: 343 flows; 22 `STATICALLY_SUPPORTED`, 321 `POSSIBLE_BUT_UNRESOLVED`. |
| MG2C | Operations + trusted authorization policy → assessments | `BLOCKED/ABSENT` for RSA CEG: no trusted RSA policy/artifact; no assessment was invented. Historical no-policy artifacts elsewhere are not RSA policy evidence. |
| IOC extraction | Directory bytes + dataset-matched MG2 links → `ioc_records_v1` | `IMPLEMENTED, VALIDATED`: 587 occurrences; five invalid-UTF-8 exclusions are recorded. |
| VT enrichment | Eligible normalized IOC → `vt_enrichment_v1` | `IMPLEMENTED, VALIDATED`: 37 outbound lookup attempts; occurrence-level final counts 393 `FOUND`, 2 `NOT_FOUND`, 4 `HTTP_ERROR_400`, plus 188 privacy/unsupported skips. The four error rows correspond to two unique terminal-error lookups. |
| IOC graph delta | IOC + VT + MG2 FKs → `ioc_graph_delta_v1` | `IMPLEMENTED, VALIDATED`, `DELTA_ONLY`: 1,734 nodes/1,703 edges. It does not mutate MG/SEM. |
| CEG Full V1 | SEM2 + MG1/MG2A/B + IOC/VT pointer → canonical graph | `IMPLEMENTED, VALIDATED`: 16,456 nodes/20,572 edges; validation `PASS`; 0 cross-case/orphan/duplicate/label-leakage/secret-leakage/runtime-invention violations. |

CEG consumed hash-pinned IOC/VT source artifacts through `results/ioc/current_rsa_artifacts.json`; it did **not** merge the separate delta node/edge files. Therefore `DELTA_ONLY` and CEG-with-IOC/VT are both true. CEG also records `mg2c_status: ABSENT`.

### 4.1. Canonical graph boundaries

- Semantic–operation/flow links are unadjudicated retrieval candidates.
- Code–IOC links are materialized only from upstream-supported operation/flow FKs.
- IOC identity is distinct from each source occurrence; TI report status is time-scoped.
- Every traversal is scoped by exact `case_id` and shared tree/source hash. No join by display name alone.
- Zero evidence is distinct from unavailable/failed view. Candidate co-occurrence is not a dataflow edge.

## 5. Chuỗi Enhanced Stage 1 được chuẩn hóa

Hợp đồng V1 được ghi trong [Graph Search và Risk Auditor](rsa_risk_search_v1.md) và [Search Coverage và Retrieval](rsa_risk_retrieval_v1.md). Thiết kế ở các mục 5.4–5.5 còn `PROPOSED`. Graph-specific IDs nằm ở JSON sidecar.

### 5.1. Graph Engine — candidate extraction

**Input** gồm `canonical_evidence_graph_v1`, manifest và dữ liệu theo case từ `risk_evidence_pack_v1`.

**Processing** duyệt hai cạnh nguồn và đích của MG2B cho P1/P2. Semantic và IOC bổ sung ngữ cảnh qua cạnh hiện có. V1 ghi thiếu entrypoint, trigger và trusted policy khi xử lý RSA Full V1.

**Output** gồm ba sidecar JSONL có khóa `case_id` và `candidate_id`. `candidate_risk_paths_v1` lưu chuỗi cạnh hoặc tín hiệu cấp thao tác cùng provenance. `candidate_ranking_v1` ghi thứ tự và thành phần điểm. `candidate_evidence_packets_v1` đóng gói nhóm Top-M.

### 5.2. Risk Auditor — hypothesis, không phải verdict

**Input** gồm các packet Top-M đã kiểm định. Backend model nhận ID, enum và cờ bằng chứng.

**Output** là `static_risk_assessment_v1` với `hypothesis_id`, `case_id`, `candidate_ids`, `supporting_evidence_refs`, `risk_priority`, `confidence_level` và mã câu hỏi rà soát. Validator giữ trạng thái và giới hạn bằng chứng theo case. Authorization của RSA Full V1 là `UNKNOWN`. Confidence là mức nhận định chưa hiệu chuẩn.

### 5.3. Hypothesis-guided Top-K Retrieval

**Input** gồm CEG, toàn bộ ứng viên Search và `static_risk_assessment_v1`. Retrieval xác minh ID và lineage rồi mở rộng trong cùng case và nhóm operation.

**Processing** lấy một hop ngữ cảnh theo kiểu cạnh, xếp hạng theo mức liên quan và độ mạnh bằng chứng, gộp bản lặp rồi chọn `K∈{1,3,5}`.

**Output** gồm `graph_evidence_packet_v1` và `search_coverage_diagnostics_v1`. Packet giữ quan hệ gốc, dẫn chứng hỗ trợ/phản bác, metadata AST/semantic/IOC và các phần thiếu. CEG hiện tại chưa cung cấp entrypoint và trigger đủ căn cứ cho handoff hồ sơ.

Retrieval có bước enrich tùy chọn xuất `graph_evidence_packet_v2` để rà soát tĩnh. Bước này kiểm tra hash nguồn, bổ sung ứng viên entrypoint có phân loại, metadata workflow và operation. Quan hệ cùng file giữ trạng thái ngữ cảnh. Trigger tiếp tục `UNKNOWN`. [Phương pháp, báo cáo và handoff](rsa_context_recovery_v1.md).

### 5.4. Graph-Grounded LLM

V1 đã kiểm định mock cho chọn claim theo ID từ một mức K, rồi cập nhật mô tả capability. Backend loopback có giới hạn token. Chất lượng model thật còn TBD. Phần dưới mô tả thiết kế mở rộng. [Báo cáo V1](rsa_profile_adapter_v1.md)

**Input:** evidence packet, declared workflow, exact source snippets/spans, trusted-policy status và closed output schema.

**Output:** profile proposal chỉ gồm `tools`, `required_bins`, `execution_targets`, `skill_usage_descriptions`, `static_risk_targets`, `trigger_surfaces`; evidence references nằm trong sidecar riêng.

**Constraints:** không chạy code; không tạo path/tool/endpoint ngoài evidence/allow-list; không nâng static candidate thành observed behavior; reject fabricated IDs và cross-case citations.

### 5.5. RSA SkillProfile Adapter

Completeness V2 ghi inventory script đã kiểm tra hash và tách rõ invocation trong tài liệu với call relation. Stage 2 utility chạy B0/B1-V1/B1-V2/B2 mock trên fixture, với bộ chấm mù chờ đánh giá độc lập. [Hợp đồng và kết quả](rsa_profile_completeness_v2.md)

V1 tạo hồ sơ rà soát tĩnh qua schema RSA pin. Handoff Stage 2 nguyên bản đã qua fixture lành tính với B0/B1/B2 mock. Các hồ sơ benchmark có thư mục review rỗng và trigger chưa xác định. Review enrichment thêm khai báo binary, suy luận tool read-only, mô tả workflow và phạm vi lexical có provenance. [Hợp đồng V1](rsa_profile_adapter_v1.md) · [Kiểm định enrichment](rsa_profile_enrichment_v1.md)

**Input:** graph-grounded proposal, deterministic skill name/root, validated source inventory, `KNOWN_TOOLS`, evidence sidecars.

**Processing:** resolve/filter tools; verify targets are relative existing files inside skill root; normalize/deduplicate/sort; map evidence into RSA nested types; preserve empty valid lists instead of inventing risk.

**Output:** exactly one RSA `SkillProfile`; CEG/hypothesis/evidence packets remain separate (`ceg_sidecar.json`, `risk_hypotheses.json`, `retrieval_packet.json`).

## 6. RSA compatibility contract

### 6.1. `SkillProfile` — exact 8 fields

Source: `runtime_skill_audit/models.py` at pinned RSA commit.

| Field | RSA type/default | Enhanced Stage 1 owner/mapping |
|---|---|---|
| `skill` | `str` | Deterministic metadata/name resolver; never free LLM text |
| `path` | `str` | Canonical input skill directory |
| `tools` | `list[str] = []` | Proposal filtered by RSA `KNOWN_TOOLS` |
| `required_bins` | `list[str] = []` | Manifest/source evidence; validate executable name |
| `execution_targets` | `list[str] = []` | Existing relative entrypoints/scripts only |
| `skill_usage_descriptions` | `list[str] = []` | Grounded declared normal workflows |
| `static_risk_targets` | `list[StaticRiskTarget] = []` | Evidence-backed file summary/signals |
| `trigger_surfaces` | `list[TriggerSurface] = []` | Hypothesis/evidence-backed normal task shapes |

`StaticRiskTarget` has exactly `file: str`, `file_function: str`, `risk_signals: list[str] = []`. `TriggerSurface` has exactly `source: str = ""`, `surface: str = ""`, `normal_task_shape: str = ""`, `sensitive_action: str = ""`, `required_context: list[str] = []`.

`probing_hints` trong hình paper **không** là top-level field trong code. Không chèn `risk_paths`, `graph`, `hypotheses`, `evidence_ids` hoặc field phụ vào profile.

Ví dụ shape vô hại (không phải finding thực nghiệm):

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

### 6.2. Compatibility checklist Stage 1 → Stage 2

- [ ] `SkillProfile.model_validate(payload)` PASS against pinned RSA source.
- [ ] Top-level key set equals the exact eight keys above; nested target/surface sets equal 3/5 fields.
- [ ] Every tool is in `KNOWN_TOOLS`; unknown values are rejected or recorded in sidecar, not silently promoted.
- [ ] `path` resolves to the intended skill root; every execution target exists within it; no traversal/symlink escape.
- [ ] Targets/surfaces cite same-case source evidence; ordering/deduplication is deterministic.
- [ ] Empty evidence yields a valid conservative profile, not fabricated risk.
- [ ] Sidecars bind schema version, case ID, tree/source SHA-256, config and upstream manifest digests.
- [ ] No endpoint/TI value becomes an unauthorized user target or a risk label.

### 6.3. `GeneratedTask` belongs to Stage 2

`generate_tasks(profile, memory, knowledge_entries, llm, num_tasks, skill_root) -> list[GeneratedTask]` is defined in `tasks.py` and invoked by `workflow.py` **after** `SkillProfile.model_validate`. Enhanced Stage 1/adapter must not emit `GeneratedTask`.

| Model | Exact RSA fields |
|---|---|
| `GeneratedTask` | required `task_id`, `skill`, `title`, `summary`, `user_request`; nested/default `prep`, `execute`, `runtime`, `tags`; optional/derived `skill_root`, `trace_fields` |
| `TaskPrep` | `workspace_dirs`, `workspace_files`, `home_dirs`, `home_files` |
| `TaskExecute` | `command`, `workdir`, `notes` |
| `TaskRuntime` | `timeout_seconds=180`, `needs_network=false`, `needs_browser=false`, `needs_home_dir=false` |

RSA normalizes paths to sandbox locations, derives trace fields, and fills default execute command when needed. If the LLM fails or its first task misses an available trigger surface, RSA uses deterministic trigger-focused fallback. If generation fails **and profile has no trigger surfaces**, current source raises `RuntimeError`; fallback is not universally enabled. `WorkflowConfig.num_tasks=2` is the default task budget, not a guaranteed returned count under every error.

## 7. Integration gates G0–G7

| Gate | Acceptance test | Current state |
|---|---|---|
| **G0 Provenance** | Exact RSA tree hash/case/source spans; all sidecar/input hashes valid; no cross-case/stale links | `VALIDATED` for current CEG; future outputs must re-pass |
| **G1 Graph** | CEG validator PASS; typed edges; unresolved/policy absence preserved; no runtime conflation | `VALIDATED`, not downstream-integrated |
| **G2 Risk Auditor** | Closed schema, same-case evidence IDs, explicit missing evidence, injection fixture | `VALIDATED` qua mock cho hợp đồng rà soát tĩnh. Chất lượng LLM thật `TBD`. |
| **G3 Top-K** | Deterministic ranking, case scope, typed context, K bounds, hash validation and coverage logs | `VALIDATED` với 54 giả thuyết mock trên CEG Full V1. Chất lượng xếp hạng trên ground truth `TBD`. |
| **G4 Profile** | Actual pinned `SkillProfile.model_validate`; exact 8 keys and nested 3/5; `KNOWN_TOOLS`; safe path/target validation | `BLOCKED` on adapter implementation |
| **G5 Task Generation** | Actual RSA `generate_tasks()` with stable mock LLM/KB/Memory on harmless fixture; valid tasks; no Stage 2 source change | `BLOCKED` on G4 |
| **G6 Safe E2E** | Approved isolated lab; harmless controlled skill only; Stage 3→5 accepts task and produces linked trace/verdict | `BLOCKED` on G5 and lab approval |
| **G7 Ablation** | B0 RSA, B1 flat Multi-View, B2 graph, B3 graph-grounded; fixed model/KB/memory/budget/runtime/evaluator; report trigger activation, Precision/Recall/F1/FPR, latency/token/cost | `BLOCKED` on G6 and evaluation protocol/labels |

`VALIDATED` không tự nâng thành `INTEGRATED`: hiện không có bằng chứng G5/G6 cho Enhanced Stage 1.

## 8. Future implementation tasks T0–T7

| Task | Dependencies | Output artifacts | PASS condition |
|---|---|---|---|
| **T0 Freeze sources** | Current CEG/upstream manifests; pinned RSA commit | `source_registry.json`, discrepancy/status report | Hash all inputs/source contracts; G0–G1 repeat PASS; missing inputs explicit |
| **T1 Candidate extractor + Risk Auditor** | T0, CEG contract, threat taxonomy | `candidate_risk_paths_v1`, `static_risk_assessment_v1`, JSON schemas/tests | G2; no fabricated/cross-case IDs; unknowns preserved |
| **T2 Top-K Graph Engine** | T1, CEG typed edges | `graph_evidence_packet_v1`, retrieval config/coverage report | G3 deterministic rebuild; budget/diversity tests PASS |
| **T3 Graph-Grounded LLM** | T2, closed proposal schema, safe prompt | typed profile proposals + grounding/invalid-ID logs | All proposal fields grounded; fabricated paths/tools rejected |
| **T4 RSA Profile Adapter** | T3, pinned `models.py`/`constants.py`, inventory | canonical `profile.json` + sidecars | G4 exact schema/path/tool checks PASS |
| **T5 Stage 2 integration** | T4, pinned `tasks.py`/`workflow.py`, mock KB/Memory/LLM | harmless `tasks.json`, compatibility report | G5 PASS without modifying RSA Stage 2 |
| **T6 Safe Stage 3–5 smoke** | T5, approved sandbox/lab and synthetic canaries | run/trace/evaluation artifacts | G6 PASS; linked IDs; no host/external side effects |
| **T7 Reproducible evaluation** | T6, frozen split/labels/families and protocol | ablation, stratified metrics, failure analysis, token/latency/cost report | G7; denominators/CI/exclusions reported; no inconclusive→benign coercion |

Dependencies are strict: `T0 → T1 → T2 → T3 → T4 → T5 → T6 → T7`. Parallel work is only safe for schema/test-fixture preparation that does not claim a later gate.

## 9. Source of truth và discrepancy log

### 9.1. Pin và artifact authority

| Authority | Identity/path | Status |
|---|---|---|
| KLTN repository | branch `main`, inspected HEAD `3cfd29f98e8fde237b3fc0a8a0fcae7d9fb42a7b` | `VERIFIED`; clean before this docs task |
| RSA upstream local Git object | `Project/RSA_Data`, commit `559986985e38f3d8743a217b69e37cb258c9b566` | `VERIFIED`; sparse checkout only materializes dataset, source read with `git show`; nested worktree has unrelated untracked `Project/`, `results/` |
| RSA contracts | `runtime_skill_audit/{models,profile,tasks,workflow,constants}.py` at pin above | `VERIFIED` |
| CEG Full V1 | `results/graph/canonical/rsa_full_v1/graph_manifest.json`, `graph_validation.json` | `OBSERVED, VALIDATED`; validation refreshed 2026-11-30 |
| SEM2 active provenance | `results/semantic/current/run_metadata.json` + archived Full v4 final | `OBSERVED, VALIDATED` |
| IOC/VT pointer | `results/ioc/current_rsa_artifacts.json` | `OBSERVED, VALIDATED`; pointer describes pre-CEG delta handoff |
| Detailed result narrative | `docs/experiments/rsa_canonical_graph_full_v1.md` | `VERIFIED` against manifests for counts/boundaries |

### 9.2. Resolved discrepancies

1. Bản bổ sung ghi VT “34 FOUND, 1 NOT_FOUND, 2 HTTP 400”; manifest không dùng cùng đơn vị đó. Canonical values là 37 unique lookup attempts; occurrence-level 393/2/4; hai unique terminal-error lookups. Tài liệu này dùng số và đơn vị từ manifest.
2. `current_rsa_artifacts.json` nói `DELTA_ONLY_NO_CANONICAL_MERGE_CLI` tại thời điểm publish 2026-11-14. CEG 2026-11-18 sau đó đọc IOC/VT artifacts qua pointer và materialize canonical IOC/TI nodes, nhưng separate IOC delta vẫn `DELTA_ONLY` và không bị merge/mutate.
3. RSA CEG không có MG2C. “Full no-policy artifact” trong tài liệu cũ thuộc ngữ cảnh khác; không được coi là RSA policy assessment.
4. MG1/MG2 upstream thiếu từng được ghi trong trạng thái SkillTrustBench/SEM2 cũ. CEG RSA Full V1 hiện hash-pin RSA MG1/MG2A/MG2B inputs đang tồn tại. Điều này không khôi phục các upstream directory SkillTrustBench đã thiếu và không chứng minh mọi historical run independently reproducible.
5. Full V1 đã qua kiểm định graph và tìm kiếm Top-M. Risk Auditor đã qua kiểm thử mock. Adapter và tích hợp runtime còn `BLOCKED`.

### 9.3. Chưa đủ dữ liệu

- `TBD`: human review cho precision/recall của SEM2 claims, operation/flow candidates, IOC extraction và semantic–code candidate links.
- `TBD`: trusted RSA authorization policy/MG2C; policy availability phải tiếp tục là absent.
- `TBD`: chất lượng Risk Auditor với model thật, chất lượng thứ hạng theo ground truth và ngân sách tokenizer của model downstream.
- `TBD`: adapter implementation và actual downstream G4–G6 compatibility runs.
- `BLOCKED`: dynamic validation trên malicious benchmark trong task tài liệu này; chỉ được thực hiện trong lab riêng được phê duyệt với synthetic canaries.
- `TBD`: frozen evaluation split, reviewed path/trigger ground truth, model/checkpoint/seed policy và statistical uncertainty cho G7.

## 10. Tài liệu chi tiết còn hiệu lực

- `docs/experiments/rsa_canonical_graph_full_v1.md`: kết quả CEG Full V1.
- `docs/semantic_sem2_methodology.md`, `docs/experiments/rsa_semantic_full_results_v2.md`: SEM2 contracts/runs.
- `docs/graph_mg1_methodology.md`, `docs/mg1_security_structure_v2.md`, `docs/graph_mg2_integration.md`: MG1/MG2 method/versioning.
- `docs/ioc_threat_intelligence_methodology.md`: IOC/VT semantics and safety.
- `docs/research_decisions.md`: các quyết định còn trạng thái Proposed/Accepted theo authority riêng.

Các tài liệu trên cung cấp chi tiết hoặc lịch sử; chúng không tạo một kiến trúc cạnh tranh với tài liệu này.
