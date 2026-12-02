# RSA Profile Adapter và Graph-Grounded Claim Selection V1

Xem [review enrichment V1](rsa_profile_enrichment_v1.md) cho lượt làm giàu đã kiểm định và fixture scenario sau baseline này.

## Hợp đồng

Adapter đọc CEG và Context Recovery V2 sau khi tái xác minh inventory, nguồn và packet. `profile.json` giữ tám trường theo `SkillProfile` pin tại `559986985e38f3d8743a217b69e37cb258c9b566`. Validator kiểm tra danh sách key chính xác ở model ngoài và model lồng, dùng Pydantic strict và kiểm tra `KNOWN_TOOLS`. `profile_evidence.json` giữ candidate, hypothesis, static operation, declaration, missing context, uncertainty và quyết định refinement.

Benchmark profiles có scope `STATIC_REVIEW_ONLY`. `skill` dùng case ID trung tính. `path` chỉ đến thư mục review trung tính được tạo cho run. Các thư mục này rỗng. Chương trình không sao chép benchmark source sang môi trường thực thi. Các trường `tools`, `required_bins`, `execution_targets`, `trigger_surfaces` để trống. Tên tool không suy ra từ enum operation. Các declaration và entrypoint candidate được giữ theo ID ở sidecar. `static_risk_targets` dùng đường dẫn file tương đối đã lọc và enum operation. Workflow dùng category của SEM2 claim có polarity affirmed và modality khác negated. Việc rút gọn này giới hạn độ chi tiết của profile.

B2 dùng closed JSON schema để chọn claim IDs từ taxonomy đã cung cấp. Một pilot chọn một case và một K. Payload chỉ mang category metadata, hypothesis IDs, trạng thái thiếu trigger và claim IDs. Phản hồi chỉ cập nhật mô tả capability, giữ các trường khác. JSON lỗi, key ngoài schema, key trùng và ID ngoài allowlist bị từ chối. Có backend mock mặc định và lựa chọn loopback với `--local-url`, `--model`, `--max-tokens`. Phiên loopback giới hạn một request và tối đa 512 output token. Chưa kiểm định model thật. Trigger và verification scenario nằm ngoài output.

## Kiểm thử Stage 2

Handoff dùng `generate_tasks()` nguyên bản trên một fixture báo cáo lành tính có script do test tạo. B0 gọi `build_profile()` gốc với model mock và kết quả scanner rỗng được mock. B1 dùng profile fixture với script đã biết. B2 áp dụng claim selector lên fixture. Ba mode dùng cùng task mock và budget 2. Nghiệm thu kiểm tra profile xuất hiện trong prompt, marker lớp benchmark vắng mặt trong payload profile, và kết quả hợp lệ theo `GeneratedTask`, `TaskPrep`, `TaskExecute` và `TaskRuntime`. Một lượt riêng kiểm tra fallback bằng surface định dạng báo cáo do fixture định nghĩa. Các command mà RSA sinh ra chỉ được xem dưới dạng dữ liệu. Handoff trên fixture xác nhận kiểu và đường truyền dữ liệu. Stage 2 trên 100 case benchmark và Stage 3–5 chưa được đánh giá.

## Kết quả

- B1 có 100/100 profile hợp lệ, 100 `skill` và `path`, 92 `skill_usage_descriptions`, 60 `static_risk_targets`. Bốn trường còn lại có 0 case được điền. Trigger grounded và inferred đều 0. Handoff benchmark và grounding của targets đã xuất không áp dụng vì danh sách target rỗng.
- B1 mất khoảng 2,18 giây gồm input validation. B2 pilot K=3 dùng một lần gọi mock, với packet 21.179 byte và profile 776 byte. Mock output qua kiểm định. Token usage là null.
- Fixture Stage 2 có 3/3 lần model mock thành công và 3/3 task hợp lệ. Có 0 fallback ở nhóm thành công. Phép thử riêng ghi nhận 1/1 deterministic fallback với task hợp lệ. Thời gian Stage 1/2 theo mode nằm trong report. Token usage mock là null.

## Tái lập

Cần dependency optional `rsa-profile` và local Git objects của RSA pin. Dùng thư mục output mới cho các lệnh tạo run.

```powershell
$opts = @(
  '--graph-dir','results/graph/canonical/rsa_full_v1',
  '--retrieval-dir','results/graph/risk_retrieval/rsa_full_v1_mock',
  '--inventory-dir','results/graph/rsa_inventory_v1',
  '--mg1-dir','results/graph/rsa_mg1_full_extended_v2',
  '--source-root','Project/RSA_Data',
  '--context-dir','results/graph/risk_context/rsa_full_v1',
  '--rsa-repo','Project/RSA_Data'
)
python -m auditor.graph build-rsa-profile @opts --output-dir results/graph/rsa_profiles/rsa_full_v1
python -m auditor.graph build-rsa-profile @opts --output-dir results/graph/rsa_profiles/rsa_b2_mock_v1 --mode B2 --case-id rsa_02b7d392d04c717e52bf4657 --k 3
python -m auditor.graph test-rsa-stage2-handoff --rsa-repo Project/RSA_Data --output results/graph/rsa_profiles/rsa_full_v1/stage2_handoff.json
python -m auditor.graph validate-rsa-profile --rsa-repo Project/RSA_Data --profile results/graph/rsa_profiles/rsa_full_v1/profiles/rsa_02b7d392d04c717e52bf4657/profile.json
python -m pytest -q tests/test_graph_rsa_profile_adapter.py tests/test_graph_context_recovery.py tests/test_graph_risk_retrieval.py tests/test_graph_risk_search.py tests/test_graph_canonical.py
```

Artifacts nằm trong [rsa_profiles](../results/graph/rsa_profiles).
