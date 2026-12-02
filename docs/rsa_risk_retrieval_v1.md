# RSA Search Coverage và Hypothesis-Guided Retrieval V1

## Đối soát 22 flow supported

CLI xác minh hash của manifest MG2B đã được CEG pin cùng hash của hai bảng flow/evidence. Với từng flow supported, diagnostics đối chiếu nút canonical, hai operation endpoint, kiểu cạnh, case, trạng thái và từng bước bằng chứng theo ID, path, span và reference. Kết quả ghi hai phép so khớp P1 và P2 và lý do loại.

| Cặp operation upstream | Flow | Lý do |
|---|---:|---|
| `FILE_READ → FILE_WRITE` | 15 | Nguồn khớp P1, đích nằm ngoài P1 và P2 |
| `NETWORK_RECEIVE → FILE_WRITE` | 7 | Nguồn khớp P2, đích nằm ngoài P1 và P2 |

Cả 22 flow có biểu diễn CEG hợp lệ và qua bước duyệt endpoint. Mã lý do là `OUTSIDE_P1_P2_OPERATION_PAIRS`. Hai mẫu chỉ bao phủ một phần các cặp operation. CEG Full V1 thiếu cạnh có kiểu dành cho entrypoint và điều kiện. Liên kết semantic cung cấp ngữ cảnh ứng viên. Các giới hạn này độc lập với việc P1/P2 loại 22 cặp. Chưa thấy lỗi trích xuất hoặc duyệt trong đối soát này. Predicate P1/P2 được dùng chung cho Search và Diagnostics.

## Truy hồi và bàn giao

1. Xác minh hash và tái tính đầu ra Search. Xác minh hypothesis ID từ case, câu hỏi, candidate IDs và evidence IDs. Các ứng viên được trích dẫn phải thuộc nhóm đã chuyển cho Risk Auditor.
2. Tạo pool từ toàn bộ ứng viên Search cùng case và nhóm operation với các ứng viên được trích dẫn. Packet lưu ID toàn bộ pool. Artifact Search giữ 2.073 ứng viên cho phân tích ngoài pool.
3. Duyệt một hop có hướng theo allowlist. Cạnh AST–operation bổ sung ngữ cảnh cú pháp và ID nguồn. Cạnh semantic–operation/flow bổ sung semantic category và polarity. IOC chỉ được đưa vào khi có cạnh upstream hợp lệ. Mỗi nhóm ngữ cảnh giữ tối đa bốn bản ghi theo mặc định và ghi số bị cắt. Các cạnh bối cảnh nằm ngoài `path_steps`.
4. Xếp hạng theo thứ tự ưu tiên trích dẫn gốc, khớp mẫu, độ giao của evidence IDs, độ mạnh quan hệ, độ đầy đủ ngữ cảnh và giá trị rà soát (counterevidence hoặc dấu hiệu bất nhất chưa phân xử), rồi theo ID. Gộp bản lặp dùng cùng anchor và chuỗi edge IDs. Trạng thái upstream đi cùng từng đường dẫn. Mỗi mức K xuất độc lập từ cùng thứ hạng.

`graph_evidence_packet_v1` có khóa `(case_id, hypothesis_id, k)`. `candidate_ids` là tập đầu vào của giả thuyết. `eligible_candidate_ids` lưu pool trước gộp. `selected_paths` giữ thứ tự đã chọn, kiểu ứng viên, trạng thái, cạnh, evidence IDs và thành phần điểm. `source_evidence_refs` gồm các dẫn chứng của giả thuyết và đường dẫn đã chọn. Các dẫn chứng phản bác có trường riêng. Mỗi packet có `entrypoint_context`, `execution_context`, `semantic_context`, `trigger_context`, `ioc_context`, `missing_evidence`, `uncertainty_flags` và `provenance`. Graph manifest, Search manifest, cây RSA và assessment đều được định danh bằng SHA-256.

Handoff cho Graph-Grounded LLM phục vụ rà soát tĩnh nên kiểm tra hash và khóa packet, giữ ID bằng chứng trong sidecar, truyền trạng thái thiếu/uncertainty và áp dụng giới hạn context theo tokenizer của model. V1 cung cấp metadata và tham chiếu, với entrypoint và trigger rỗng trên CEG hiện tại. Handoff sang adapter chỉ xác định cách giữ sidecar tách khỏi hợp đồng SkillProfile. Chưa có nguồn đã kiểm định để điền TriggerSurface trong run này.

## Lệnh tái lập

```powershell
$graph = 'results/graph/canonical/rsa_full_v1'
$search = 'results/graph/risk_search/rsa_full_v1'
$assessment = 'results/graph/risk_search/rsa_full_v1_mock/static_risk_assessment.jsonl'
$mg2b = 'results/graph/rsa_data/mg2b/full_v1'
$out = 'results/graph/risk_retrieval/rsa_full_v1_mock'
python -X tracemalloc=1 -m auditor.graph retrieve-risk-evidence --graph-dir $graph --search-dir $search --assessment $assessment --mg2b-dir $mg2b --output-dir $out --k 1 3 5
python -m auditor.graph retrieve-risk-evidence --graph-dir $graph --search-dir $search --assessment $assessment --mg2b-dir $mg2b --output-dir $out --k 1 3 5 --validate-only
python -m auditor.graph search-risk-paths --graph-dir $graph --output-dir $search --validate-only
python -m pytest -q tests/test_graph_risk_retrieval.py tests/test_graph_risk_search.py tests/test_graph_canonical.py
```

Lượt tạo artifact yêu cầu thư mục output mới. `--context-limit` cấu hình trần mỗi loại ngữ cảnh trong khoảng 1–20. `--validate-only` kiểm tra hash rồi đối chiếu output khi tái tính.

## Kết quả quan sát

54 giả thuyết mock trên 54 case có packet. Mỗi K sinh 54 packet. Retention dùng tổng 221 ứng viên đủ điều kiện trước gộp, tính theo từng giả thuyết. Evidence resolution dùng số tham chiếu duy nhất trong từng packet, cộng qua các packet.

| K | Ứng viên giữ lại | Lượt dẫn phân giải | Byte trung vị / tối đa | Token proxy trung vị / tối đa |
|---:|---:|---:|---:|---:|
| 1 | 54/221 (24,4%) | 258/258 | 6.269 / 10.839 | 1.567,5 / 2.710 |
| 3 | 97/221 (43,9%) | 333/333 | 6.690,5 / 17.313 | 1.673 / 4.329 |
| 5 | 102/221 (46,2%) | 336/336 | 6.690,5 / 18.357 | 1.673 / 4.590 |

Token proxy dùng ceil(byte UTF-8 / 4). Cả ba K giữ 54/54 ứng viên được trích dẫn, với 0 tham chiếu không hợp lệ và 0 liên kết chéo case. Độ đầy đủ ngữ cảnh là 38,1% trên 54 × 5 nhóm. Execution context có 54/54 packet, semantic 32/54 và IOC 17/54. Grounded entrypoint và trigger đều 0/54.

Run có tracemalloc ghi 31,02 giây, gồm kiểm định lại Search, đối soát và ghi artifact. Độ trễ tạo ba mức K mỗi giả thuyết có trung vị 6,00 ms, p95 16,50 ms. Peak bộ nhớ Python là 122.475.721 byte. Chưa đo RSS toàn tiến trình hay token bằng tokenizer thật. Kết quả dùng mock để kiểm định đường đi dữ liệu. Chất lượng giả thuyết live và hiệu quả xếp hạng trên ground truth vẫn TBD.

Xem [manifest và output](../results/graph/risk_retrieval/rsa_full_v1_mock).
