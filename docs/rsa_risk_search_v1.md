# Graph Search và Risk Auditor V1

## Phương pháp

Graph Search dùng lại validator CEG ở chế độ chỉ đọc và hàm dựng `risk_evidence_pack_v1`. Nó xác minh hash của đầu ra CEG, đối chiếu crosswalk và nhóm dữ liệu theo case. Validation-only tái tính ba bảng JSONL từ cùng đồ thị và cấu hình rồi đối chiếu từng bản ghi.

| Mẫu | Quy tắc V1 | Khi thiếu bằng chứng |
|---|---|---|
| P1 | MG2B có nguồn `FILE_READ` hoặc `ENV_READ`, đích `NETWORK_SEND` | Tín hiệu cấp thao tác gửi |
| P2 | MG2B có nguồn `NETWORK_RECEIVE`, đích `PROCESS_EXEC` hoặc `DYNAMIC_EXEC` | Tín hiệu cấp thao tác thực thi |
| P3 | Thao tác nhạy cảm với liên kết semantic ứng viên nếu có | Ghi thiếu semantic context |
| P4 | Thao tác nhạy cảm cần rà soát ngữ cảnh điều kiện | CEG Full V1 thiếu cạnh điều kiện và entrypoint phù hợp. V1 ghi thiếu cả hai. |
| P5 | Thao tác nhạy cảm cần đối chiếu policy | Authorization `UNKNOWN`. Đánh giá với trusted policy chưa được triển khai. |

Đường dẫn lấy đúng hai cạnh có hướng từ nút `StaticFlow` đến hai nút `Operation`, đọc theo thứ tự nguồn rồi đích. Độ sâu mặc định là 6. Mức dưới 2 chỉ giữ tín hiệu cấp thao tác. Duyệt hai cạnh cố định bảo đảm dừng kể cả khi đồ thị có chu trình. Cạnh nguồn bằng chứng, semantic và IOC cung cấp provenance hoặc ngữ cảnh. Trạng thái flow phải khớp ở cả nút và hai cạnh. ID ứng viên gắn với cây dữ liệu, case, mẫu, anchor, cạnh và bằng chứng.

Điểm xếp hạng gồm impact (2–3), strength của quan hệ (0, 2 hoặc 4) và số loại ngữ cảnh liên kết (0–2). Ưu tiên đa dạng theo nhóm thao tác và file, sau đó dùng thứ tự điểm và ID. Báo cáo giữ toàn bộ ứng viên. `max_candidates_per_case` là trần số packet giữ lại. Mặc định chọn tối đa 15 packet mỗi case. VT và nhãn benchmark không tham gia tính điểm.

## Hợp đồng đầu ra

| Schema | Tệp và trường chính |
|---|---|
| `candidate_risk_paths_v1` | `candidate_risk_paths.jsonl`. Case, candidate ID, mẫu, loại và trạng thái, anchor, source/sink operation IDs tùy chọn, `path_steps`, evidence IDs, provenance/context edge IDs, missing evidence và uncertainty. |
| `candidate_ranking_v1` | `candidate_ranking.jsonl`. Candidate ID, rank theo case, score, components, selected. |
| `candidate_evidence_packets_v1` | `candidate_evidence_packets.jsonl`. Ứng viên đã chọn, rank, tối đa bốn tham chiếu cho mỗi loại semantic và IOC, coverage, context truncation và provenance. Trigger và contradictions để trống. |
| `static_risk_assessment_v1` | `static_risk_assessment.jsonl`. Hypothesis ID ổn định, case, nhóm mẫu, candidate IDs, evidence IDs, trạng thái kế thừa, priority, confidence và câu hỏi rà soát. Trigger, execution targets, required context, observable signals và contradicting evidence để trống. |

Risk Auditor dùng [prompt có phiên bản](../src/auditor/graph/risk_auditor_prompt_v1.py). Payload model chỉ chứa ID, enum, cờ ngữ cảnh và tình trạng thiếu bằng chứng. Mỗi packet cung cấp tối đa tám evidence ID cho model. Mỗi lần gọi dùng tối đa 20 packet. Schema đóng yêu cầu model chọn evidence ID và mã câu hỏi trong tập đã cấp. Validator kiểm tra mỗi ứng viên được dẫn có bằng chứng hỗ trợ. Confidence và priority là mức rà soát chưa hiệu chuẩn. Việc thu gọn này giới hạn đánh giá semantic chi tiết. Câu hỏi đầu ra hướng đến rà soát tĩnh.

`audit_events.jsonl` lưu trạng thái, lỗi, số lần gọi, retry, latency và token usage nếu backend cung cấp. `audit_manifest.json` ghi model, prompt hash, inference config và nguồn packet. Dry-run chỉ kiểm tra packet. Mock kiểm thử hợp đồng. Backend OpenAI-compatible loopback yêu cầu một case, model và giới hạn output token. V1 ghi mỗi run vào thư mục mới.

## Lệnh tái lập

```powershell
python -X tracemalloc=1 -m auditor.graph search-risk-paths --graph-dir results/graph/canonical/rsa_full_v1 --output-dir results/graph/risk_search/rsa_full_v1
python -m auditor.graph search-risk-paths --graph-dir results/graph/canonical/rsa_full_v1 --output-dir results/graph/risk_search/rsa_full_v1 --validate-only
python -m auditor.graph audit-risk-paths --graph-dir results/graph/canonical/rsa_full_v1 --search-dir results/graph/risk_search/rsa_full_v1 --output-dir results/graph/risk_search/rsa_full_v1_mock --mock
python -m pytest -q tests/test_graph_risk_search.py tests/test_graph_canonical.py
```

Dùng đường dẫn output mới khi tạo run. Chọn `--case-id` để giới hạn một case và `--top-m` để đổi số packet. Dùng `--dry-run` thay cho `--mock` để chỉ kiểm tra dữ liệu.

## Kiểm định Full RSA

- 100 case được xử lý. 46 case có 0 ứng viên. 2.073 ứng viên gồm 82 quan hệ unresolved và 1.991 tín hiệu thao tác. Trong 22 flow supported của CEG, 0 flow khớp P1/P2.
- P1/P2/P3/P4/P5 lần lượt có 83/346/548/548/548 ứng viên. Một thao tác có thể xuất hiện dưới nhiều mẫu.
- Top-5/10/15/20 lần lượt giữ 262/481/677/854 trên 2.073 ứng viên, tương ứng 12,6%/23,2%/32,7%/41,2%.
- 3.460 lượt dẫn bằng chứng được phân giải, với 0 orphan, 0 lỗi chéo case và 0 ID trùng. Validation-only tái tính khớp ba tệp JSONL.
- Search mất 28,15 giây với `tracemalloc`. Peak bộ nhớ Python được theo dõi là 114.000.301 byte. Peak RSS bao gồm phân bổ native của Arrow chưa đo.
- Mock xử lý 677 packet trong 54 case và xuất 54 giả thuyết hợp lệ từ 54 lần gọi mock. Latency mock trung vị khoảng 0,14 ms. Token usage là null. Live quality và Precision/Recall/F1 chưa được đánh giá.

Artifact nằm trong [results/graph/risk_search](../results/graph/risk_search). Hypothesis-guided Top-K có thể dùng `case_id`, `candidate_ids` và `supporting_evidence_refs` để truy hồi CEG trong cùng một manifest. Graph-Grounded LLM cần gói downstream có provenance, giới hạn ngữ cảnh và trạng thái thiếu bằng chứng.
