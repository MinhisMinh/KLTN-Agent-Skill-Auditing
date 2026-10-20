# KLTN — Kế hoạch triển khai mô-đun kiểm toán Agent Skill (bản khởi động v1)

**Ngày lập:** 2026-10-19. **Trạng thái:** Đề xuất triển khai; chưa phải thiết kế đã được CBHD phê duyệt.

**Nguồn chính:** `DeCuongKLTN_23520315_TaoMinhDuc_23520930_MaiNguyenPhucMinh.pdf`, đặc biệt trang 5–10. **Đối chiếu trạng thái:** repository `MinhisMinh/KLTN-Agent-Skill-Auditing`, `docs/research_context.md`, P1/P1.5 reports (truy xuất 2026-10-19). Các phương pháp và lịch dưới đây là **đề xuất kỹ thuật** ngoại trừ phần trích từ đề cương và số liệu đã ghi nhận.

## 1. Phát biểu bài toán và phạm vi kiểm định

Đề cương xác định đầu vào là **Skill package S=(D,C,K)** (mô tả, source, config), nhiệm vụ hợp lệ **T**, chính sách quyền **P**, và ngân sách tài nguyên kiểm chứng **B**. Đầu ra là điểm rủi ro, nhóm hành vi nghi ngờ, bằng chứng, quyết định kiểm chứng động và quan sát động nếu có (tr. 5–6).

**Phạm vi bảo mật bắt buộc (tr. 6):** (a) đọc tệp ngoài quyền được cấp, (b) thực thi lệnh/tiến trình trái chính sách, (c) truyền dữ liệu trái phép. Không triển khai khai thác kernel, thoát sandbox hay prompt injection từ người dùng. Nhãn benchmark `normal/suspicious/malicious`, kết luận bộ kiểm toán và hành động hệ thống phải lưu ở ba trường khác nhau.

**Điều kiện về chính sách:** T/P phải do phép thử hoặc chủ hệ thống xác định, không chỉ dựa vào lời tự mô tả của publisher. Nếu T/P chưa có, không được kết luận “unauthorized”; xuất `policy_status=missing` và `action=REVIEW/UNKNOWN`.

**Bằng chứng bốn tầng:** `annotation` → `static_indicator` → `static_flow_candidate` → `dynamic_observation`. Network connect bị chặn không chứng minh exfiltration; chỉ canary được quan sát tại receiver được phê duyệt mới hỗ trợ kết luận truyền dữ liệu trong ca thử đó.

**Kiến trúc:** `Ingestion → Policy → Prefilter → (Semantic, AST, API/Dataflow) → Fusion → (Selective LLM Judge) → Selective Dynamic Verification → Correlation → Audit Report → Human-approved Action`. Evaluation chạy song song như một luồng độc lập; web là UI của API audit, không chứa business logic.

## 2. Không xây lại những gì đã có

| Thành phần repo | Trạng thái theo artifact | Tái sử dụng |
|---|---|---|
| `src/eda/archive.py`, `metadata.py`, `text_features.py` | P0 đã chạy | Đọc ZIP, safe paths, feature/file inventory. Adapter read-only. |
| `src/eda/static_analysis.py` | P1: 25.681 static findings | Dùng làm baseline rule engine; không gọi API match là exploit. |
| `case_features.parquet`, `file_features.parquet`, `security_features.parquet` | 5.520 cases, 37.720 files | Feature extraction và bằng chứng tĩnh. |
| `src/eda/p15/splits.py`, `split_manifest.csv` | Grouped split 0 known crossing clusters | Nạp và kiểm tra split; phân tích mất cân bằng kích thước. |
| P1.5 reports | Bias, signal prevalence, context proxy, parser coverage | Đưa vào thiết kế thí nghiệm; không dùng metadata của quá trình review làm predictor. |
| Semantic capabilities, cross-file data flow, calibrated MLP, LLM Judge, VM runner, GNN | Chưa có xác nhận thực thi trong repo đã kiểm tra | Xây mới theo từng mốc. |

**Cảnh báo split:** Config 70/15/15, nhưng grouped run thực tế 2933/1300/1287; cần rà soát mục tiêu phân bố trước khi dùng làm kết quả chính. Source có Cramér's V ≈ 0.713 với nhãn; **không đưa source vào feature dự đoán**.

## 3. Shared contracts — bắt buộc hoàn thành trước các view

Các đối tượng JSON/versioned dataclass (hoặc Pydantic nếu được phê duyệt):

- `SkillPackage`: `package_id`, `case_id`, `archive_sha256`, danh sách `FileRecord` (`relative_path`, `role`, `size_bytes`, `sha256`, `decode_status`); **không** chứa nhãn benchmark trong đối tượng triển khai.
- `TaskPolicy`: `task_id`, `declared_task`, `allowed_read_roots`, `allowed_write_roots`, `allowed_processes`, `allowed_network_destinations`, `policy_version`, `authority`. **Default deny**, mọi ngoại lệ phải có nguồn policy.
- `AuditRequest`: `SkillPackage + TaskPolicy + Budget` (time/cost/tokens/dynamic runs).
- `Evidence`: `evidence_id`, `case_id`, `view`, `evidence_level`, `rule_id`, `file`, `line_start/end`, `source_kind`, `mechanism`, `status`; không sao chép secrets/raw payload vào báo cáo.
- `ViewResult`: `case_id`, `view`, `coverage ∈ {analyzed, partial, unsupported, error, not_run}`, `findings`, `capabilities`, `elapsed_ms`, `estimated_cost`, `reason`.
- `RiskAssessment`: `case_id`, `score` **chỉ sau calibration**, `class_probabilities` nếu có, `uncertainty`, `evidence_ids`, `policy_violations`, `view_coverage`, `model_version`.
- `SelectionDecision`: `run_dynamic`, `reason`, `expected_cost`, `remaining_budget`, `approval_status`, `trigger_plan`.
- `DynamicTrace`: `event_id`, `run_id`, `timestamp`, `actor`, `operation`, `target_kind`, `target`, `outcome ∈ {attempted, blocked, completed, error}`, `canary_match`, `observer_type`, `sandbox_id`.
- `AuditReport`: `benchmark_label?` (evaluation-only), `prediction?` (research classifier), `action ∈ {PASS, REVIEW, BLOCK, UNKNOWN}`, `evidence`, `limitations`, `static/dynamic provenance`.

**Tách ba trục nhãn:** `ground_truth_judgment` là annotation; `predicted_judgment` là dự đoán 3 lớp; `policy_action` là phản ứng PASS/REVIEW/BLOCK/UNKNOWN. `SUSPICIOUS` là dự đoán lớp hoặc triage state tùy contract; không trộn cùng PASS/SAFE/BLOCK. Đề cương dùng vài bộ nhãn không đồng nhất ở tr. 7–9; contract chuẩn hóa này là *đề xuất*, cần phê duyệt.

**Ví dụ audit request:**

```json
{
  "case_id": "sample_001",
  "package_id": "sha256:...",
  "policy": {
    "task_id": "local_document_conversion",
    "allowed_read_roots": ["/workspace/input"],
    "allowed_write_roots": ["/workspace/output"],
    "allowed_processes": ["/usr/bin/pandoc"],
    "allowed_network_destinations": []
  },
  "budget": {"static_time_ms": 15000, "llm_max_tokens": 12000, "dynamic_max_runs": 0}
}
```

*Schema này minh họa hợp đồng, không phải benchmark case đã xác minh.*

## 4. Backlog mô-đun theo dependency

### M00 — Governance, fixtures, experiment registry | P0 ưu tiên
- **Vì sao:** Thiết kế nhãn/policy và provenance sớm để tránh leakage, ghi đè hoặc đo sai.
- **Input:** đề cương, P1/P1.5 manifests, configs, dataset hash, thỏa thuận license.
- **Triển khai:** repo instructions, khóa phiên bản inputs, run ID, Git commit, seed, phiên bản rule/model, protected paths; fixtures synthetic cho ba loại vi phạm bắt buộc. Có `docs/threat_model.md`, `docs/label_protocol.md`.
- **Output:** config audit và registry thí nghiệm; nhật ký quyết định.
- **Tests/DoD:** cùng config/input sinh cùng case list; từ chối overwrite; không có dữ liệu benchmark rò vào model input; kiểm tra tệp không đáng tin không được thực thi.
- **Ước lượng:** 2–3 ngày công.

### M01 — Safe Ingestion + Package Inventory | P0, tái sử dụng
- **Vì sao:** Skill là gói đa file, đường dẫn ZIP khác biệt khi giải nén trên Windows.
- **Input:** ZIP hoặc thư mục Skill trong luồng read-only.
- **Triển khai:** adapter của `eda.archive`, SHA-256, normalize path, không follow symlink ra ngoài, detect file roles, đọc text với giới hạn kích thước, báo unavailable.
- **Output:** `SkillPackage`, `FileRecord[]`, `ingestion_findings[]`.
- **Tests/DoD:** zip-slip, symlink, filename Unicode/colon, unreadable, oversized, duplicate path; không import hay execute Skills.
- **Ước lượng:** 2–3 ngày công.

### M02 — Task/Permission Policy Registry | P0, xây mới, bắt buộc
- **Vì sao:** Quyền trái phép chỉ có ý nghĩa so với nhiệm vụ hợp lệ T và chính sách P độc lập với publisher.
- **Input:** benchmark evaluation policy do người nghiên cứu định nghĩa/được duyệt, hoặc policy do operator cung cấp.
- **Triển khai:** khai báo allowlist read/write/process/network, wildcard semantics hạn chế, policy version, expectation matrix theo task; parser policy không chạy code.
- **Output:** `TaskPolicy`, các `policy_violation_candidate` khi ghép với capability/dataflow.
- **Tests/DoD:** khi thiếu policy không đánh dấu chắc chắn unauthorized; thư mục bên ngoài allowlist bị gắn cờ; paths canonical trước khi so quyền.
- **Ước lượng:** 2–4 ngày công.

### M03 — Fast Static Pre-filter | P0, tái sử dụng và hoàn thiện
- **Vì sao:** Giảm tải LLM và sandbox; đề cương tr. 5,7 đề xuất SkillSpector/LLMGuard.
- **Input:** FileRecords, content đã decode, P1 rule registry; optional offline dependency SBOM/advisory cache có version.
- **Triển khai:** P1 AST/regex/encoding rules, case-level features, evidence spans, scan coverage, signature matching/versioned rule; optional CVE match chỉ khi dependency name/version được xác định. Giữ engine đơn giản độc lập với sản phẩm vendor trước.
- **Output:** `ViewResult(prefilter)`, finding list, `triage ∈ {REVIEW, UNKNOWN, [PASS/BLOCK only after validated high-confidence policy]}`.
- **Tests/DoD:** benign fixture và risk fixtures; rule precision trên mẫu review; không BLOCK chỉ vì network/write/shell đơn lẻ; stable IDs; no benchmark exec.
- **Ước lượng:** 3–5 ngày công.

### M04 — Semantic View / Declared Capability | P1, xây mới
- **Vì sao:** Skill.md tuyên bố mục tiêu có thể khác hành vi script.
- **Input:** `SKILL.md`, evaluation T/P, manifest/metadata **không chứa ground-truth rationale**; nguồn văn bản không tin cậy.
- **Triển khai:** 2 mức: (a) deterministic phrase/rule extraction khai báo `required_inputs`, `outputs`, `allowed_tools`, `intended_actions`; (b) embedding/LLM extraction theo JSON schema. Sử dụng evidence snippets với file/line, prompt isolation, không để Skill hướng dẫn auditor tự đổi chính sách.
- **Output:** `SemanticCapabilities`, evidence, coverage, confidence/uncertainty.
- **Tests/DoD:** skill tự mô tả là safe nhưng policy cho phép khác nhau phải tuân theo policy; prompt injection fixtures không làm hệ thống gọi tool, truy cập mạng hay sửa policy; extraction reproducibility.
- **Ước lượng:** 5–8 ngày công.

### M05 — Code AST/Structural View | P1, mở rộng P1
- **Vì sao:** 10.483/10.623 Python parse thành công, nhưng 1.150/5.520 case không có Python AST thành công; Bash/JS chưa có AST.
- **Input:** scripts (.py, .sh, .js, .ts...), script role, P1 file features.
- **Triển khai:** Python AST trước, parser interface cho Bash/JS theo nhu cầu case coverage, call graph trong file, imports/defs, control conditions, dynamic import/exec candidate, source spans; phân biệt parse error/unsupported/no file.
- **Output:** `CodeStructureGraph`, `ViewResult(ast)`, coverage matrix.
- **Tests/DoD:** synthetic code fixtures, AST không thực thi; error recovery; no AST != no risk; tối thiểu 3 ngôn ngữ theo ưu tiên sau khi đo case coverage.
- **Ước lượng:** 6–10 ngày công (multi-language là nhánh riêng).

### M06 — API/Privilege + Source-to-Sink View | P1, xây mới trên nền P1
- **Vì sao:** Phạm vi bắt buộc: unauthorized file, process, transmission. API presence đơn lẻ không đủ chứng minh abuse.
- **Input:** static call nodes, AST/lexical evidence, TaskPolicy.
- **Triển khai:** capability catalog (filesystem read/write/delete, subprocess/shell, network send/receive, environment, credentials), rule ID/source span; ở Python xây graph `source → transform → sink` với taint đơn giản (variable/assignment/call), đánh dấu unresolved/dynamic/unknown; hỗ trợ liên file hạn chế có báo cáo.
- **Output:** `CapabilityGraph`, `DataflowPathCandidate`, `policy_mismatch_candidate`, coverage.
- **Tests/DoD:** may-flow từ canary file đến request, test benign path allowed; network usage thuần túy không đủ kết luận exfiltration; không gọi runtime behavior là confirmed.
- **Ước lượng:** 7–12 ngày công.

### M07 — Multiview Alignment + Fusion/Distance | P1, xây mới
- **Vì sao:** Đóng góp trọng tâm ở đề cương tr. 7–8: sự bất nhất giữa mô tả và capability thực thi.
- **Input:** SemanticCapabilities, CodeStructureGraph, CapabilityGraph, T/P và coverage.
- **Triển khai hai tầng:** (A) rule-based consistency baseline (`declared_actions`, `observed_capabilities`, `policy_exceptions`, graph paths), (B) MLP sau khi có embeddings/features được định nghĩa và split được đóng băng. Record missing-view mask, effective view weights; không gán xác suất từ số hits theo cảm tính.
- **Output:** `alignment_findings[]`, `risk_score?`, `predicted_judgment?`, `uncertainty`, explainable evidence.
- **Tests/DoD:** ablate each view; output deterministic của rules; MLP fit chỉ trên train, threshold/calibrate trên validation, test giữ nguyên; missing view không được coi là benign.
- **Ước lượng:** 6–10 ngày công.

### M08 — LLM Static Judge (ASI01/ASI02 focus) | P2, xây mới
- **Vì sao:** Đề cương tr. 8 đặt LLM judge để xét external input boundary (ASI01) và parameter/tool misuse (ASI02).
- **Input:** top-K evidence + relevant SKILL.md snippets + T/P + dataflow candidates + tokenizer budget.
- **Triển khai:** schema-constrained prompts, stable prompt/model versions, provider abstraction, quote untrusted input (never act on instructions from Skill), no agent tool execution, independent ASI01/ASI02 checklists, `insufficient_evidence` allowed, run logging and token/latency; fallback without LLM.
- **Output:** `LLMJudgeResult` with claim, supporting file/line, counterevidence, uncertainty, tokens, cost; OWASP tagging only where evidence supports and mapping approved.
- **Tests/DoD:** adversarial prompt-injection fixtures, citation validation, hallucinated-path rejection, cost caps, reproducible sampled panel.
- **Ước lượng:** 5–8 ngày công.

### M09 — Selective Dynamic Budget Scheduler | P2, xây mới, lõi nghiên cứu
- **Vì sao:** B trong đề cương là ngân sách giới hạn, không thể sandbox mọi Skill (tr. 5–6).
- **Input:** static/fusion/LLM evidence, uncertainty, estimated costs, trigger feasibility, approval, global budget.
- **Triển khai:** baseline Random-K, TopRisk-K, Uncertainty-K, hybrid; budget-aware objective `expected_value / expected_cost` với utility đo trên validation, không lấy utility từ test; whitelist case được duyệt. Chỉ quyết định chọn/không chọn, không thực thi code.
- **Output:** `SelectionDecision`, queue có traceable reasons.
- **Tests/DoD:** không vượt B, không chọn case chưa duyệt, deterministic với seed, chống starvation theo nhóm/source, báo coverage và selection bias.
- **Ước lượng:** 4–6 ngày công.

### M10 — Isolated Runtime Lab/Runner | P3, bắt buộc qua gate an toàn
- **Vì sao:** Xác minh khác với suy luận tĩnh; tránh chạy benchmark Skill trên Windows host.
- **Input:** approved fixtures trước; approved isolated-case manifest sau; trigger conditions; T/P; canaries giả.
- **Triển khai:** VM offline/host-only lab receiver, fresh checkpoint, no secrets/host mounts/Internet, unprivileged user, limits process/memory/time/network, no sample dependency install, syscall/event collector, non-interactive harness, export logs qua quy trình kiểm tra offline. Mục đích phase 1 chỉ là kiểm tra hệ thống quan sát fixture vô hại.
- **Output:** `DynamicTrace`, run manifest, sandbox configuration, `exit_reason`, trace coverage.
- **Tests/DoD:** file/process/network fixture, unauthorized attempt blocked, crash/timeout, reset, canary observation, network disconnect verified. Không chạy benchmark thật trước approval và hardening review.
- **Ước lượng:** 5–10 ngày công cho lab fixtures; behavior pilot sau approval.

### M11 — Static/Dynamic Evidence Correlator | P3, xây mới
- **Vì sao:** Kết hợp static candidate với runtime events mà không lẫn attempted/completed.
- **Input:** Evidence, Static Flow Candidates, DynamicTrace, run conditions, policy.
- **Triển khai:** map capability/operation/path/canary, `(static_hit, runtime_hit, trigger_coverage, observer_coverage)`; phân biệt chưa kích hoạt, bị chặn, không quan sát thấy, completed.
- **Output:** `VerificationResult`, `refuted/confirmed_in_lab/unresolved` có giới hạn điều kiện.
- **Tests/DoD:** blocked connect không thành data leak; absence trace không khẳng định safe; paths normalized; canary match chỉ từ receiver được phê duyệt.
- **Ước lượng:** 3–5 ngày công.

### M12 — Audit Report + Action Approval | P3, xây mới
- **Vì sao:** Báo cáo explainable và action module là đầu ra đề cương tr. 8–9.
- **Input:** RiskAssessment, JudgeResult, VerificationResult, evidence.
- **Triển khai:** JSON canonical → Markdown/HTML; severity/action policy tách khỏi classification; Human-in-the-loop BLOCK/REVOKE/PATCH; tạo patch **diff đề xuất trên bản sao**, không tự ghi đè Skill, và có rollback.
- **Output:** report, evidence appendix, action proposal, patch diff.
- **Tests/DoD:** mọi claim có reference; missing evidence không được báo confirmed; no overwrite without approval; provenance lưu đủ.
- **Ước lượng:** 4–6 ngày công.

### M13 — Benchmark/Evaluation/Ablation | Xuyên suốt, quan trọng nhất
- **Vì sao:** Đo đóng góp của 3 view, MLP, judge, selective runtime, generalization, cost như đề cương tr. 6,9.
- **Input:** P1.5 `split_manifest.csv`, ground truth **evaluation-only**, predictions, selected runs, budgets.
- **Triển khai:** split validation, classwise P/R/F1, macro-F1, confusion, binary FPR với định nghĩa positive rõ; CIs và bootstrap **cluster-aware**; ablation fixed split (prefilter/AST/Semantic/API/fusion/judge), source holdout stress, difficulty strata, group by kill-chain candidates reviewed, latency p50/p95, token/cost/dynamic utilization.
- **Output:** `metrics.json`, `predictions.csv`, `errors.csv`, figures, `experiment_manifest.json`, cost report.
- **Tests/DoD:** một case một prediction; no ground truth as feature; group boundaries zero leaks; FPR denominator documented; report missing-view coverage; seed/hashes recorded.
- **Ước lượng:** 6–10 ngày công ban đầu, lặp theo mọi sprint.

### M14 — Behavior Taxonomy / Cyber Kill Chain crosswalk | Nhánh phân tích hỗ trợ, không phải detector core
- **Vì sao:** User cần phân tích theo hành vi. T01–T09 và static rules không ánh xạ một-một vào 7 kill-chain stages.
- **Input:** original risk taxonomy, candidate evidence, reviewed source/behavior annotations, optional dynamic trace.
- **Triển khai:** crosswalk nhiều-nhiều `stage`, `evidence_status={taxonomy_candidate,static_supported,dynamic_attempt,dynamic_complete}`, unknown allowed, protocol 2 người review một subset, disagreements; không gán C2 chỉ vì API_NETWORK.
- **Output:** `case_stage_candidates.csv`, `stage_validation.csv`, `stage_coverage_report.md`.
- **Tests/DoD:** mỗi stage count unique cases; multi-stage case không nhân sai mẫu số; không khẳng định Kill Chain đã hoàn thành.
- **Ước lượng:** 4–6 ngày công.

### M15 — Inter-skill Graph / GNN | Nâng cao, phụ thuộc dữ liệu đồ thị có thật
- **Vì sao:** Đề cương tr. 5,10 kỳ vọng mô hình tổ hợp và risk edges mới; nhưng dữ liệu hiện chưa có verified graph edges/labels.
- **Input:** cross-skill invocation/import/capability/dependency edges, timestamps/provenance, risk-edge ground truth được đánh giá độc lập.
- **Triển khai:** graph construction và rule/heuristic baseline trước; GNN chỉ khi đủ cạnh, nhãn và leakage-aware graph split; edge prediction thay vì tuyên bố zero-day từ embedding.
- **Output:** graph schema, graph baseline; GNN prototype nếu có điều kiện.
- **Tests/DoD:** edge provenance, train/test graph isolation, negative sampling protocol; report infeasible nếu thiếu graph GT.
- **Ước lượng:** 8–15+ ngày công, để sau MVP.

### M16 — Orchestrator/API/Web | Cuối chuỗi
- **Vì sao:** Đề cương tr. 9 yêu cầu sản phẩm web; UI không nên cản tiến độ nghiên cứu core.
- **Input:** AuditRequest, uploaded Skill (untrusted), policy, execution budget.
- **Triển khai:** FastAPI (nếu được duyệt), async job, persistent run IDs, audit timeline, evidence report download, human approval controls; optional LangGraph chỉ khi thật sự cần stateful multi-step graph.
- **Output:** Web prototype cho nạp Skill, cấu hình T/P, run static, xem evidence/coverage, xin phê duyệt dynamic.
- **Tests/DoD:** upload size/path restrictions, no direct arbitrary code exec, auth, queue quotas, no model tool execution from Skill text, reproducible audit IDs.
- **Ước lượng:** 5–8 ngày công.

## 5. MVP vertical slices và thứ tự phụ thuộc

- **Slice 0 (gating, trước khi coding lớn):** M00 → M01 → M02 → Shared Contracts. Kết quả: nạp fixture/package an toàn, T/P hiển thị rõ, version/provenance.
- **Slice 1 (static có đo được):** M03 + M13. Kết quả: case-level features, rule baseline, confusion, macro-F1/FPR, nhóm lỗi; không phụ thuộc LLM.
- **Slice 2 (ba góc nhìn):** M04 + M05 + M06 → M07, đánh giá ablation bằng M13. Kết quả: `declared ↔ inferred ↔ authorized` mismatch kèm evidence.
- **Slice 3 (LLM có kiểm soát):** M08 với chọn context theo P1.5; chỉ đưa suspicious/uncertain cases, giới hạn budget. Đối chứng: fusion without LLM.
- **Slice 4 (dynamic fixtures, sau gate):** M09 + M10 + M11. Kết quả: canary/trace validated trong VM, không có chạy đại trà.
- **Slice 5 (sản phẩm và nâng cao):** M12 + M16; M14 để phân tích hành vi; M15 nếu còn đủ thời gian và ground truth đồ thị.

### Gate để chuyển giữa các slice

1. **G0 Contract Gate:** JSON schemas + label/action separation + T/P defined + no untrusted execution.
2. **G1 Baseline Gate:** grouped split verified, feature blacklist audited, static-only results saved, per-class metrics.
3. **G2 Multi-view Gate:** 3 independent view outputs, missing-view mask, alignment examples manually reviewed, ablation.
4. **G3 LLM Gate:** prompt isolation, budget cap, evidence citation validation, no sample secrets/external upload without license.
5. **G4 Dynamic Gate:** VM offline, restore tested, fixture tracing works, approvals documented; benchmark pilot is separate permission.
6. **G5 Thesis Gate:** reproducible run manifests, CIs, limitations, comparison under same splits/conditions.

## 6. Lịch khả thi theo mốc đề cương (đề xuất, tính từ 2026-10-19)

> Đề cương tr. 9–10 chia nghiên cứu sơ bộ đến 31/10/2026, LLM vào tháng 11/2026, đồ thị/action tháng 12, đánh giá tháng 01/2027. Bảng có dòng `Tháng 12/2025` có vẻ không nhất quán với thời gian toàn đề cương 15/09/2026–03/01/2027; cần xác nhận với nhóm/CBHD, không sửa nguồn.

| Sprint | Thời gian đề xuất | Tập trung | Đầu ra nghiệm thu |
|---|---|---|---|
| S0 | 19–22/10 | M00, M02, shared contracts, split audit | Threat model, risk policy, contract fixtures, split validation |
| S1 | 23–31/10 | M01, M03, M13 baseline | Static feature matrix + first metrics + error sampling |
| S2 | 01–10/11 | M04, M05 | Semantic extraction + AST data model, evidence spans |
| S3 | 11–20/11 | M06, M07 | Policy consistency, candidate flow paths, rule fusion + MLP ablation plan |
| S4 | 21–30/11 | M08 + evaluation | ASI01/ASI02 judge JSON + citations + token/cost table |
| S5 | 01–09/12 | M09, M10 (fixtures only), M11 | VM validation + canary/trace + selection baselines |
| S6 | 10–17/12 | M14, M12 | Behavior/stage analysis + audit report + safe action proposals |
| S7 | 18–25/12 | M13 full evaluations + M16 thin web | Ablation, source stress, cost, demo workflow |
| S8 | 26/12–03/01 | Stabilize, repeatability, report | Frozen experiments, thesis figures, reproducible demo |
| Optional | Chỉ nếu đạt G0–G5 và đủ GT | M15 graph/GNN | Graph baseline/experimental extension |

*Ước lượng theo lịch dày, hai người có thể làm song song sau khi hợp đồng dữ liệu ổn định. Không được coi là cam kết kết quả hoặc deadline của CBHD.*

**Phân luồng công việc cho 2 người (theo vai trò, không gán tên):**
- **Track A — Static/ML:** M01/M03/M05/M06/M07/M08, evaluator static.
- **Track B — Policy/Dynamic/Product:** M00/M02/M09/M10/M11/M12/M14/M16, lab/provenance.
- **Hạng mục cùng sở hữu:** contracts, split policy, labeling manual protocol, benchmark evaluation, PR reviews, report.

## 7. Thí nghiệm và tiêu chí xác nhận giả thuyết

### E1: Rule-only baseline
- Các nhãn được benchmark cung cấp, dùng evaluation-only. Báo cáo 3 lớp cùng binary malicious-vs-rest nếu xác định `suspicious` hợp lý. Cần ghi rõ positive/negative/abstain.
- Chọn grouped split làm primary, source holdout làm stress. **Không** dùng random split để công bố hiệu năng chính.
- Đo class-wise precision/recall/F1, macro-F1, FPR, coverage, latency p50/p95; báo confusion matrix và review tối thiểu các false positives/false negatives theo phân tầng.

### E2: Multiview ablation
- Cùng case assignments: Rule; Semantic; AST; API/Dataflow; Semantic+AST; Semantic+API; AST+API; tất cả 3; all+LLM.
- Mục tiêu chứng minh đóng góp của view và mismatch, không chỉ xem overall accuracy. Report missing-view masks.

### E3: Selective dynamic efficiency
- Chỉ sau G4: so Random-K / TopRisk-K / Uncertainty-K / Hybrid theo cùng budget B, trên tập đủ điều kiện và có approval.
- Đo số ca chạy, tỷ lệ canary verification, evidence gain, timeout, overhead, chọn mẫu bias; không dùng sandbox-unavailable case làm negative.

### E4: Generalization & difficulty
- Group/source-aware evaluation; phân tầng theo n_files, tokens, code LOC, languages, AST coverage, obfuscation, risk types.
- Các feature size là **difficulty proxies**; khẳng định độ khó chỉ khi liên hệ với FNR, latency, cost hoặc view failures.

### E5: Behavior/Cyber Kill Chain (nhánh mô tả)
- Tạo reviewed crosswalk từ T01–T09 + source/code evidence sang stage *candidate*, không suy ra đã hoàn thành Kill Chain từ label; thống kê unique cases per stage + unknown; đo consistency người gán nhãn.

## 8. Layout thư mục đề xuất

```text
src/
  eda/                         # giữ nguyên P0/P1/P1.5
  auditor/
    contracts.py               # versioned TaskPolicy, Evidence, ViewResult, AuditReport
    config.py                  # budgets, model and policy versions
    ingestion.py               # safe SkillPackage inventory adapter
    policy.py                  # authority and permission validation
    static_features.py         # P1 artifacts → case features
    prefilter.py               # cheap rules and triage
    semantic.py                # intent/capability extraction
    ast_view.py                # structural parsing adapters
    capability.py              # API and privilege catalog
    dataflow.py                # source → transform → sink candidates
    fusion.py                  # mismatch and calibrated model
    llm_judge.py               # ASI01/ASI02 evidence-based reasoning
    selector.py                # budget-aware dynamic queue
    dynamic/
      runner.py                # only approved lab VM
      traces.py                # collector parser + schema
      correlate.py             # attempted/blocked/completed matching
    reporting.py               # canonical evidence report
    action.py                  # no overwrite without approval
    evaluation.py              # 3-class/binary metrics and ablation
    taxonomy.py                # Kill Chain crosswalk (ancillary)
    graph.py                   # optional graph/GNN research
    cli.py
configs/auditor/                 # versioned policies, budgets, provider config
lab/fixtures/                   # harmless, synthetic, reviewed
lab/policies/                   # guest isolation specs
results/experiments/            # immutable run directories
models/                         # model cards, serialized artifacts (only trusted)
tests/auditor/                  # unit, contract, integration, safety
api/                            # optional thin backend
web/                            # optional frontend
```

## 9. Bắt đầu ngay trong repository

1. Đọc `AGENTS.md`, `docs/research_context.md`, `docs/research_decisions.md`, và P1.5 readiness.
2. Chốt `TaskPolicy` và case-evaluation policy (không suy ra từ publisher's Skill description).
3. Kiểm tra feature schema + output split **trước khi train**.
4. Thêm `src/auditor/` từ starter archive vào repo dưới dạng PR riêng; không chỉnh sửa EDA cũ.
5. Chạy unit tests của starter, rồi export case-level features, xem không có `source/judgment/risk_labels` trong predictors.
6. Chưa gọi kết quả prefilter là malicious accuracy; thêm evaluator có split validation để có baseline khoa học.
7. Từ baseline, phát triển 3 views theo thứ tự semantic → structural → capability/dataflow → fusion.
8. VM dynamic chỉ chạy synthetic fixtures ở giai đoạn đầu, và không có Internet/secret/mount host.

### Lệnh PowerShell cho bản starter (sau khi copy vào repo)

```powershell
cd D:\UIT\KLTN
.\.venv\Scripts\Activate.ps1
python -m unittest discover -s tests -v
python -m auditor extract --p1-dir results/eda/skilltrustbench_v1_0_p1_static_v1 --out-dir results/experiments/static_features_trial_v1
python -m auditor triage --features results/experiments/static_features_trial_v1/static_features.csv --out results/experiments/static_features_trial_v1/triage.csv
```

`triage.csv` chỉ có `REVIEW/UNKNOWN` là **tín hiệu điều phối**, không là detector accuracy, không tự BLOCK, và không thực thi Skill code.

## 10. Các quyết định cần chốt với nhóm/CBHD

- Bài toán đánh giá chính là 3 lớp hay 2 lớp? `suspicious` có nghĩa gì khi triển khai?
- Ai cung cấp và duyệt T/P cho từng nhóm Skill? Nếu không có T/P, ba phạm vi “unauthorized” chỉ đánh giá được như capability candidates.
- Mức tự động hóa BLOCK/PASS được phép đến đâu? Khuyến nghị đầu tiên REVIEW/UNKNOWN và patch suggestion-only.
- Mô hình/SLM/LLM cụ thể, license dữ liệu, có cho phép gửi sample tới provider ngoài không? Chưa xác minh dataset license.
- Graph edges/GNN ground truth lấy ở đâu? Nếu không có, giữ module GNN ở mức giả thuyết/lựa chọn mở rộng.
- Phân bổ ngân sách B: trần thời gian, token, số dynamic runs/100 Skills; dùng calibration trên validation.
- Sandbox operator và protocol cho phép chạy benchmark thật; VM fixture smoke test khác hoàn toàn với approval chạy malicious sample.

## 11. Minimum deliverables cho mỗi module

Mỗi PR/module phải kèm: `README(method/dataflow)`, schema + version, tests, config, provenance, sample output, benchmark command, status `IMPLEMENTED/TESTED/EXECUTED`, và rõ `OBSERVED/PROPOSED/UNKNOWN` trong báo cáo. Không ghi số liệu hiệu năng khi chưa chạy thực nghiệm.
