# KLTN — Missing metrics checklist

Ngày rà soát: 2026-10-29. Trạng thái dưới đây là **TBD** hoặc chưa đủ bằng chứng thực nghiệm được xác minh.

1. **Test pass/skip hiện tại.** Môi trường thiếu `pytest`; đã xác nhận 299 test methods bằng đếm tĩnh nhưng chưa xác nhận 299 passed/1 skipped. Lệnh đề nghị sau khi cài dependency trong môi trường được quản lý: `python -m pytest -q`.
2. **MG1 multilingual full v2.1.** Tài liệu tham chiếu `results/graph/mg1_multilang_full_v2_1/` nhưng thư mục không tồn tại trong worktree hiện tại. Cần phục hồi đúng artifact/hashes rồi chạy validator: `python -m auditor.graph mg1-multilang-validate --graph-dir results/graph/mg1_multilang_full_v2_1`.
3. **MG2A multilingual full v2.** Tài liệu tham chiếu `results/graph/mg2a_multilang_full_v2/` nhưng artifact nguồn không tồn tại. Cần phục hồi trước khi tái kiểm tra; không tái tạo từ dữ liệu benchmark nếu chưa được chấp thuận.
4. **MG2C có trusted policy.** Full-run hiện tại dùng `no_policy`; 13.564/13.564 assessment là UNRESOLVED. Cần policy do bên độc lập cung cấp và phê duyệt trước khi chạy lại.
5. **MG4 adjudication.** Queue 310 mẫu đã tạo nhưng 0 nhãn thực. Cần ít nhất hai reviewer độc lập, adjudication và kiểm tra agreement trước khi tính precision/recall/F1.
6. **MG5 supervised baseline/ablation.** Bị chặn đúng thiết kế vì `eligible_label_count=0`; chỉ chạy sau MG4.
7. **SEM2 full corpus.** Chưa có full result; batch 50 case là PARTIAL (33 thành công, 17 thất bại). Cần quyết định tăng `max_tokens`, chiến lược retry/truncation và endpoint hỗ trợ structured output trước khi tiếp tục.
8. **Semantic ↔ MG2 fusion.** Các live run hiện là claims-only, operation/flow/link count bằng 0. Cần phục hồi upstream artifact đúng hash để chạy retrieval và source anchoring đầy đủ.
9. **Dynamic verification/sandbox.** Chưa được phê duyệt; cần lab cô lập, synthetic canary, giới hạn mạng/quyền và biên bản scope.
10. **License/revision upstream.** Dataset v1.0 và SHA-256 đã ghi nhận, nhưng license cục bộ vẫn `unresolved_no_local_license_supplied`.
11. **Token accounting toàn corpus.** EDA dùng `unicode_wordpunct_v1`, không phải tokenizer Qwen. Cần chọn model/tokenizer/version trước khi báo cáo context utilization theo mô hình.
12. **Đánh giá false positive/false negative.** Static/dataflow mới là candidates; chưa có review đủ mẫu và verified negatives để tính tỷ lệ.
