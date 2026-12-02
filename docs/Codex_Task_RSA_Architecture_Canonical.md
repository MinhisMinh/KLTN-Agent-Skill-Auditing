# Codex Task — Chuẩn hóa tài liệu kiến trúc RSA cải tiến và Integration Contract

**Repository:** `MinhisMinh/KLTN-Agent-Skill-Auditing`; workspace local dự kiến `D:\UIT\KLTN` (xác minh `pwd`, không giả định).  
**Nhiệm vụ:** Documentation-first. Bổ sung và đồng bộ tài liệu kiến trúc hiện tại dựa trên bản `Kiến trúc Multi-View cho KLTN Agent Skill Auditing`, **không viết code mới trong task này**.

## Context bắt buộc

Nghiên cứu **không xây một Static Graph detector độc lập** để thay RSA. Chỉ **mở rộng RSA Stage 1 — Skill Profiling** bằng SEM2, MG1/2, IOC/VT, Canonical Evidence Graph, planned Risk Auditor, hypothesis-guided Top-K path retrieval, Graph-Grounded LLM và `SkillProfile` adapter; **Stage 2–5 giữ nguyên chức năng/interface của `tu-tuing/Runtime-Skill-Audit`**.

Bản cập nhật 2026-11-18 nhóm báo **RSA Canonical Evidence Graph Full V1 validation PASS**, SEM2 RSA Full 100/100, 490 claims; IOC/VT delta validated; **Risk Auditor và Runtime chưa hoàn thành**. GitHub default `main` có thể cũ hơn local workspace; kiểm tra cả working tree/untracked docs trước khi thay đổi trạng thái. Canonical graph VALID không bằng end-to-end RSA integration PASS.

## Read and verify before editing

1. Đọc `AGENTS.md`, `docs/research_context.md`, `docs/research_decisions.md`, tài liệu Multi-View hiện tại (tìm theo heading), `docs/experiments/rsa_canonical_graph_full_v1.md` nếu có, cùng manifests/validation của SEM2, MG, IOC, VT, CEG. Đọc source `src/auditor/graph/canonical.py` nếu có; không giả định file tồn tại trên GitHub main.
2. Đọc **source RSA thật** `runtime_skill_audit/models.py`, `profile.py`, `tasks.py`, `workflow.py`, `constants.py` từ một commit xác định (`tu-tuing/Runtime-Skill-Audit`) hoặc local vendored copy được pin. Ghi SHA và link. Nếu không truy cập được, đánh dấu BLOCKED thay vì tạo schema giả.
3. Đối chiếu với tài liệu bổ sung `RSA_Enhanced_Stage1_Architecture_Canonical_Draft.md` được cung cấp trong task. Tài liệu này là bản nháp kiến trúc, **không có quyền ghi đè thực tế source/manifests**.

## Editing requirements

**Chỉnh sửa tại chỗ** tài liệu Multi-View đang dùng làm chuẩn. Nếu chưa có ở repository, tạo `docs/PROPOSED_RSA_ARCHITECTURE.md` và chỉ rõ tài liệu nguồn chưa tồn tại tại HEAD. Không tạo nhiều tài liệu chuẩn có nội dung mâu thuẫn.

Đặt một phần mới **trước mô tả chi tiết SEM2/MG/IOC**:
- `RSA gốc và mục tiêu Stage 1` (5 stages; inputs/outputs/Knowledge Base/Run Memory).
- `Điểm yếu có căn cứ và research hypothesis` (không gán nguyên nhân false negative khi chưa đo).
- `Kiến trúc 5 stages với Stage1 mở rộng` (Mermaid rõ ràng: Stage2–5 đầy đủ và có trọng lượng thị giác tương xứng).
- `Bản đồ: RSA baseline → Proposed Stage 1` và `Component ownership/status` (USER-REPORTED/VERIFIED/PLANNED).

Bổ sung phần kỹ thuật **sau các module hiện tại**:
- Candidate extraction → Risk Auditor hypothesis → hypothesis-guided Top-K → Evidence Packet → Graph-Grounded LLM → adapter.
- Input/output và schema cho từng interface; giữ provenance và uncertainty; case/hash identity nghiêm ngặt, không tạo cross-case link.
- `SkillProfile` **8 trường**, `StaticRiskTarget` 3 trường và `TriggerSurface` 5 trường đúng `models.py`, bảng mapping từ graph; `probing_hints` trong hình paper không phải top-level field trong code.
- `GeneratedTask` do Stage2 `generate_tasks()` tạo, **không phải** output của Stage1; mô tả KB/Memory, fallback task, timeout mặc định và metadata.
- Giữ các JSON sidecar riêng: CEG, hypotheses, evidence packets; không chèn field phụ vào profile.
- G0–G7 integration/acceptance gates; roadmap T0–T7, định nghĩa `VALIDATED` khác `INTEGRATED`.

**Giữ nguyên** kết quả có thật của user-document (SEM2 490 claims; VT counts; Full V1 validation) trừ khi có manifest mới hơn. Ghi ghi chú nếu có upstream dir mất, delta-only chưa merge, policy no-policy và source hash mismatches. Không dùng VT score làm label và không coi static là runtime evidence.

## Validation (documentation task)

- Kiểm tra các đường dẫn source/manifests nhắc tới tồn tại trong workspace hoặc được đánh dấu missing.
- Kiểm tra Mermaid parse hoặc syntax sanity.
- Kiểm tra bảng Input/Output chính xác với RSA source pin.
- Kiểm tra mẫu JSON `SkillProfile` có đúng 8 keys, `TriggerSurface`/`StaticRiskTarget` đúng schema; validate bằng Pydantic trên môi trường có source RSA khi sẵn có, nếu chưa có dependency đánh dấu chưa chạy.
- Kiểm tra không có câu nào khẳng định Stage 2–5 hoặc Risk Auditor đã tích hợp nếu chưa có test/evidence.
- Chỉ dùng fixture vô hại; không chạy benchmark malicious skill và không đụng sandbox trong docs-only task.

## Deliverables

1. Một file Markdown canonical được cập nhật **tại path hiện có**.
2. `README`/docs index link đến file nếu dự án đang có index (chỉ sửa khi cần).
3. Phần `Source-of-Truth and Discrepancy Log` với SHA, status, unresolved assumptions.
4. Một `git diff --stat`, danh sách file thay đổi, các checks đã chạy và vấn đề chặn.
5. `Future Codex task breakdown`: tasks T0–T7 với dependencies, input/output, cụ thể PASS gate; **chưa implement** các tasks này.

**Không dọn thư mục, không xóa kết quả, không thay source code, không commit/force-push/merge tự động.** Nếu muốn thay scope, báo chỗ mâu thuẫn và đề xuất sửa tài liệu để researcher review.
