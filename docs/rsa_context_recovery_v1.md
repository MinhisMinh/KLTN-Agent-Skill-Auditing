# Grounded Context Recovery V1

## Phạm vi

Quét tĩnh 100 case qua inventory và crosswalk đã pin. So khớp file ID, case, skill ID, tree hash và SHA-256 trước khi dùng dữ liệu. Hash được tính trên toàn file. Dữ liệu dùng để phân tích giới hạn 256 KiB mỗi file. Tham chiếu nguồn trong output dùng ID nút File, hash và dòng, với tối đa tám mục mỗi nhóm enrich. Các artifact đầu vào được đọc tại chỗ.

| Phân loại | Bằng chứng | Ý nghĩa |
|---|---|---|
| `EXPLICIT_DOCUMENTED` | Token script có trong inventory cùng case, xuất hiện trong inline code hoặc fenced shell example của `SKILL.md` | Tài liệu nhắc đến ứng viên. Callsite vẫn chưa xác minh. |
| `STRUCTURALLY_RESOLVED` | Python module có main guard cấp cao nhất, xác minh bằng AST sau kiểm tra hash | Nhận ra điểm vào cấp module. Reachability đến operation vẫn thiếu. |
| `INFERRED_CANDIDATE` | Đuôi script được RSA gốc xét khi tìm execution target | Gợi ý từ inventory. |
| `UNRESOLVED` | Packet thiếu ứng viên trong file của anchor được chọn | Trạng thái packet khi chưa có entrypoint liên quan theo quy tắc trên. |

Workflow dùng SEM2 claim đã xác minh provenance. Packet giữ polarity và modality, cùng nhãn `UNADJUDICATED_SEMANTIC_LINK` hoặc `CASE_LEVEL_ONLY`. Observable operation candidate dùng operation ID và callsite ID đã có trong CEG. Các flow, cạnh và references MG2A/MG2B đã chọn đi qua từ V1. MG1 file coverage cung cấp ngôn ngữ. V1 chưa phân giải call graph, binding xuyên file, executable manifests hoặc file/config dependency. Bộ nhận diện bin declaration chỉ đọc mảng JSON một dòng trong frontmatter.

## Handoff

`graph_evidence_packet_v2` bảo toàn giá trị các trường V1 và ghi version cũ ở `input_schema_version`. Join bằng `(case_id, hypothesis_id, k)`. Các trường mới gồm `entrypoint_candidates`, `declared_workflows`, `trigger_conditions`, `required_context_candidates`, `observable_operation_candidates`, `context_evidence_refs`, `context_status`, `missing_context` và flags/truncation riêng cho phần enrich.

Downstream phục vụ rà soát tĩnh có thể dùng role, ID, span và trạng thái của từng fact để trình bày bằng chứng. Các giá trị cùng file chỉ có quan hệ `SAME_FILE_ONLY`. Source code, dòng lệnh, giá trị bin và điều kiện kích hoạt nhánh nhạy cảm nằm ngoài output. Trigger và runtime preconditions tiếp tục ở trạng thái chưa xác định. Các câu lệnh ví dụ và nội dung skill được xử lý như dữ liệu.

Đối chiếu `models.py`, `profile.py` và `tasks.py` tại RSA commit `559986985e38f3d8743a217b69e37cb258c9b566`. Các field trong `rsa_mapping_readiness.jsonl` là mức sẵn sàng của bằng chứng. `execution_targets` có thể tham khảo ứng viên cấp file. `required_bins` chỉ có span của declaration. `skill_usage_descriptions` có SEM2 claim để người rà soát đối chiếu. `static_risk_targets` có operation candidates và provenance. `trigger_surfaces` còn thiếu căn cứ. Adapter cần giữ lineage ở sidecar và để Stage 2 làm chủ GeneratedTask.

## Kết quả Full RSA

100 case, 375/375 file khớp SHA-256. Có 53 case với ứng viên documented, 15 case với Python main guard và 11 case có ít nhất một ứng viên inferred. Các nhóm có thể giao nhau. Hợp documented/structural là 62 case. Có 29 case chỉ có workflow, 38 case thiếu ứng viên documented/structural, và 100 case chưa xác minh được chuỗi tới operation. Grounded trigger là 0 case theo phạm vi module.

54 case mock cung cấp 162 packet qua ba mức K. Có 159 packet có ứng viên cùng file, 159 có workflow và 1.071/1.071 lượt tham chiếu context phân giải. Không phát hiện tham chiếu chéo case. Kích thước trung vị/tối đa là 12.280/30.332 byte, tương ứng proxy 3.070/7.583 token bằng ceil(byte UTF-8 / 4). Chưa đo tokenizer thật.

Run có tracemalloc mất 5,80 giây, trung vị 9,37 ms/case và p95 39,81 ms/case cho xử lý từng case. Peak bộ nhớ Python là 83.915.338 byte. RSS chưa đo.

## Tái lập

```powershell
$g = 'results/graph/canonical/rsa_full_v1'
$r = 'results/graph/risk_retrieval/rsa_full_v1_mock'
$i = 'results/graph/rsa_inventory_v1'
$m = 'results/graph/rsa_mg1_full_extended_v2'
$o = 'results/graph/risk_context/rsa_full_v1'
python -X tracemalloc=1 -m auditor.graph recover-risk-context --graph-dir $g --retrieval-dir $r --inventory-dir $i --mg1-dir $m --source-root Project/RSA_Data --output-dir $o
python -m auditor.graph recover-risk-context --graph-dir $g --retrieval-dir $r --inventory-dir $i --mg1-dir $m --source-root Project/RSA_Data --output-dir $o --validate-only
python -m pytest -q tests/test_graph_context_recovery.py tests/test_graph_risk_retrieval.py tests/test_graph_risk_search.py tests/test_graph_canonical.py
```

Dùng output mới cho lượt tạo artifact. Kết quả đã lưu tại [risk_context/rsa_full_v1](../results/graph/risk_context/rsa_full_v1).
