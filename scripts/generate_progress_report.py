"""Generate the evidence-backed KLTN progress report.

The script only reads repository artifacts. It never imports or executes benchmark
packages. Microsoft Word automation is used to produce and render the DOCX.
"""

from __future__ import annotations

import csv
import json
import re
from collections import Counter
from pathlib import Path

import pandas as pd
import win32com.client


ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
DOCX_PATH = REPORTS / "Bao_cao_tien_do_KLTN_day_du_so_lieu.docx"
PDF_PATH = REPORTS / "Bao_cao_tien_do_KLTN_day_du_so_lieu_preview.pdf"
CSV_PATH = REPORTS / "KLTN_experiment_metrics_inventory.csv"
CHECKLIST_PATH = REPORTS / "KLTN_missing_metrics_checklist.md"


def rel(path: str | Path) -> str:
    return Path(path).as_posix()


def read_json(path: str) -> dict:
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def parquet(path: str) -> pd.DataFrame:
    return pd.read_parquet(ROOT / path)


def csv_frame(path: str) -> pd.DataFrame:
    return pd.read_csv(ROOT / path)


def pct(n: int | float, d: int | float) -> str:
    return "N/A" if not d else f"{100 * n / d:.2f}%"


def fmt_int(value: int | float) -> str:
    return f"{int(value):,}".replace(",", ".")


def metric(module, name, value, unit, scope, run, source, status, notes=""):
    return {
        "Module": module,
        "Metric": name,
        "Value": str(value),
        "Unit": unit,
        "Dataset/scope": scope,
        "Run ID/version": run,
        "Artifact source path": source,
        "Validation status": status,
        "Notes": notes,
    }


def collect_data():
    p1_root = "results/eda/skilltrustbench_v1_0_p1_static_v1"
    cases = parquet(f"{p1_root}/case_features.parquet")
    files = parquet(f"{p1_root}/file_features.parquet")
    quality = read_json(f"{p1_root}/data_quality_report.json")
    static = read_json(f"{p1_root}/static_analysis_report.json")

    mg0_nodes = parquet("results/graph/mg0_full_v1/graph_nodes.parquet")
    mg0_edges = parquet("results/graph/mg0_full_v1/graph_edges.parquet")
    mg0_val = read_json("results/graph/mg0_full_v1/graph_validation.json")
    mg1_nodes = parquet("results/graph/mg1_full_v1/graph_nodes.parquet")
    mg1_edges = parquet("results/graph/mg1_full_v1/graph_edges.parquet")
    mg1_val = read_json("results/graph/mg1_full_v1/graph_validation.json")
    mg2a = parquet("results/graph/mg2a_full_v1/operations.parquet")
    mg2a_val = read_json("results/graph/mg2a_full_v1/operation_validation.json")
    mg2b = parquet("results/graph/mg2b_multilang_full_v2/flow_candidates.parquet")
    mg2b_ev = parquet("results/graph/mg2b_multilang_full_v2/flow_evidence.parquet")
    mg2b_val = read_json("results/graph/mg2b_multilang_full_v2/flow_validation.json")
    mg2b_review = csv_frame("results/graph/mg2b_multilang_full_v2/flow_review_queue.csv")
    mg2c = parquet("results/graph/mg2c_full_no_policy_v1/policy_assessments.parquet")
    mg2c_val = read_json("results/graph/mg2c_full_no_policy_v1/policy_validation.json")
    unified_ops = parquet("results/graph/mg2_unified_multilang_full_v2/unified_operations.parquet")
    unified_flows = parquet("results/graph/mg2_unified_multilang_full_v2/unified_flows.parquet")
    unified_ev = parquet("results/graph/mg2_unified_multilang_full_v2/unified_flow_evidence.parquet")
    unified_val = read_json("results/graph/mg2_unified_multilang_full_v2/integration_validation.json")
    mg3 = parquet("results/graph/mg3_full_v1/risk_edge_candidates.parquet")
    mg3_ev = parquet("results/graph/mg3_full_v1/candidate_evidence.parquet")
    mg3_val = read_json("results/graph/mg3_full_v1/candidate_validation.json")
    mg4_manifest = read_json("results/graph/mg4_review_310_v1/mg4_manifest.json")
    mg4_val = read_json("results/graph/mg4_review_310_v1/annotation_validation.json")
    mg4_eval = read_json("results/graph/mg4_review_310_v1/edge_evaluation.json")
    mg5_manifest = read_json("results/graph/mg5_features_full_v1/feature_manifest.json")
    mg5_val = read_json("results/graph/mg5_features_full_v1/mg5_validation.json")
    mg5_gate = read_json("results/graph/mg5_baselines_full_v2/training_eligibility.json")

    sem1_v1 = parquet("results/semantic/sem1_qwen14b_live_v1/llm_calls.parquet")
    sem1_v2 = parquet("results/semantic/sem1_qwen14b_live_v2/llm_calls.parquet")
    sem2_v6_root = "results/semantic/sem2_qwen14b_nonblank_anchor_case_00000_batches_v6/batch_0001"
    sem2_v6_manifest = read_json(f"{sem2_v6_root}/manifest.json")
    sem2_v6_val = read_json(f"{sem2_v6_root}/run_validation.json")
    sem2_v6_runs = parquet(f"{sem2_v6_root}/extraction_runs.parquet")
    sem2_v6_claims = parquet(f"{sem2_v6_root}/semantic_claims.parquet")
    sem2_50_root = "results/semantic/sem2_qwen14b_batches_v6/_partial/batch_0001/1c3eb4a0-f626-4200-8aaa-aa0425b2a1c3"
    sem2_50_manifest = read_json(f"{sem2_50_root}/manifest.json")
    sem2_50_runs = parquet(f"{sem2_50_root}/extraction_runs.parquet")
    sem2_50_claims = parquet(f"{sem2_50_root}/semantic_claims.parquet")

    test_methods = 0
    for path in (ROOT / "tests").glob("test_*.py"):
        test_methods += len(re.findall(r"^\s+def test_", path.read_text(encoding="utf-8"), re.M))

    d = locals()
    d["test_methods"] = test_methods
    return d


def build_metrics(d):
    m = []
    add = m.append
    cases, files, quality, static = d["cases"], d["files"], d["quality"], d["static"]
    p1 = "results/eda/skilltrustbench_v1_0_p1_static_v1"
    judgment = cases["judgment"].value_counts().to_dict()
    for label in ("malicious", "suspicious", "normal"):
        add(metric("EDA", f"Số case nhãn {label}", judgment[label], "case", "5.520 case", "p1_static_v1", f"{p1}/case_features.parquet", "VERIFIED", f"{pct(judgment[label], len(cases))} của 5.520"))
    add(metric("EDA", "Tổng case", len(cases), "case", "SkillTrustBench v1.0", "p1_static_v1", f"{p1}/case_features.parquet", "VERIFIED"))
    add(metric("EDA", "Tổng file", len(files), "file", "5.520 case", "p1_static_v1", f"{p1}/file_features.parquet", "VERIFIED"))
    add(metric("EDA", "File rỗng", quality["archive"]["empty_file_count"], "file", "37.720 file", "p1_static_v1", f"{p1}/data_quality_report.json", "VERIFIED"))
    add(metric("EDA", "File/thư mục case trung vị", cases["n_files"].median(), "file/case", "5.520 case", "p1_static_v1", f"{p1}/tables/case_numeric_summary.csv", "VERIFIED"))
    add(metric("EDA", "Token proxy trung vị mỗi case", cases["total_tokens"].median(), "token proxy/case", "5.520 case", "p1_static_v1", f"{p1}/tables/case_numeric_summary.csv", "VERIFIED", "unicode_wordpunct_v1, không phải token của Qwen"))
    add(metric("EDA", "Case vượt 8.192 token proxy", 1438, "case", "5.520 case", "P1.5 checkpoint 4", "results/eda/skilltrustbench_v1_0_p15_complete_v1/tables/context_budget_analysis.csv", "VERIFIED", "26,05%; ngưỡng proxy"))
    add(metric("EDA", "Cụm leakage không đơn", 1050, "cluster", "5.520 case", "P1.5 checkpoint 2", "results/eda/skilltrustbench_v1_0_p15_complete_v1/dataset_bias_report.md", "VERIFIED"))
    add(metric("EDA", "Case thuộc cụm leakage không đơn", 3539, "case", "5.520 case", "P1.5 checkpoint 2", "results/eda/skilltrustbench_v1_0_p15_complete_v1/dataset_bias_report.md", "VERIFIED"))
    add(metric("EDA", "Source-only macro-F1 (source holdout)", "0.2943", "macro-F1", "source-holdout test", "P1.5 checkpoint 2", "results/eda/skilltrustbench_v1_0_p15_complete_v1/tables/source_only_baseline_metrics.csv", "VERIFIED", "Chỉ đo shortcut nguồn, không phải detector"))

    add(metric("Static/P1", "Tổng findings", static["finding_count"], "finding", "37.720 file / 5.520 case", "p1_static_v1", f"{p1}/static_analysis_report.json", "VERIFIED"))
    for k, v in static["status_counts"].items():
        add(metric("Static/P1", f"Trạng thái file: {k}", v, "file", "37.720 file", "p1_static_v1", f"{p1}/static_analysis_report.json", "VERIFIED"))
    add(metric("Static/P1", "Finding bị truncate", static["truncated_finding_count"], "finding", "25.681 findings", "p1_static_v1", f"{p1}/static_analysis_report.json", "VERIFIED"))

    for typ, count in d["mg0_nodes"]["node_type"].value_counts().items():
        add(metric("MG0", f"Node {typ}", count, "node", "5.520 case", "mg0_full_v1", "results/graph/mg0_full_v1/graph_nodes.parquet", "VERIFIED"))
    add(metric("MG0", "Tổng edge", len(d["mg0_edges"]), "edge", "5.520 case", "mg0_full_v1", "results/graph/mg0_full_v1/graph_edges.parquet", "VERIFIED"))

    add(metric("MG1", "AST entity Python", (d["mg1_nodes"]["node_type"] == "ASTEntity").sum(), "node", "10.483 Python file parse được", "mg1_full_v1", "results/graph/mg1_full_v1/graph_nodes.parquet", "VERIFIED"))
    add(metric("MG1", "Python file parse thành công", 10483, "file", "10.623 .py", "mg1_full_v1", "results/graph/mg1_full_v1/graph_coverage.csv", "VERIFIED", "98,68%"))
    add(metric("MG1", "Python file parse lỗi", 140, "file", "10.623 .py", "mg1_full_v1", "results/graph/mg1_full_v1/graph_coverage.csv", "VERIFIED", "1,32%"))
    add(metric("MG1 đa ngôn ngữ", "AST entity", 1933219, "entity", "5.520 case / 37.720 file", "mg1_multilang_full_v2_1", "docs/graph_mg1_multilang_methodology.md", "PROPOSED/UNAVAILABLE", "Tài liệu ghi nhận nhưng thư mục full nguồn không còn trong worktree"))
    add(metric("MG1 đa ngôn ngữ", "Callsite", 965446, "callsite", "5.520 case", "mg1_multilang_full_v2_1", "docs/graph_mg1_multilang_methodology.md", "PROPOSED/UNAVAILABLE", "Không thể tái kiểm tra do artifact full thiếu"))

    for typ, count in d["mg2a"]["operation_type"].value_counts().items():
        add(metric("MG2A", f"Operation {typ}", count, "operation", "Python v1, 5.520 case", "mg2a_full_v1", "results/graph/mg2a_full_v1/operations.parquet", "VERIFIED"))
    add(metric("MG2A", "Tổng operation Python", len(d["mg2a"]), "operation", "5.520 case", "mg2a_full_v1", "results/graph/mg2a_full_v1/operations.parquet", "VERIFIED"))
    add(metric("MG2A đa ngôn ngữ", "Operation delta non-Python", 186077, "operation", "Shell/JS/TS", "mg2a_multilang_full_v2", "docs/graph_mg2a_multilang_methodology.md", "PROPOSED/UNAVAILABLE", "Thư mục nguồn full thiếu; số được đối chiếu gián tiếp qua unified operations"))

    flow_status = d["mg2b"]["flow_status"].value_counts().to_dict()
    add(metric("MG2B", "Tổng dataflow", len(d["mg2b"]), "flow", "Shell/JavaScript; 5.520 case", "mg2b_multilang_full_v2", "results/graph/mg2b_multilang_full_v2/flow_candidates.parquet", "VERIFIED"))
    add(metric("MG2B", "Tổng evidence", len(d["mg2b_ev"]), "evidence", "26.368 flow", "mg2b_multilang_full_v2", "results/graph/mg2b_multilang_full_v2/flow_evidence.parquet", "VERIFIED"))
    for k, v in flow_status.items():
        add(metric("MG2B", f"Flow status {k}", v, "flow", "26.368 flow", "mg2b_multilang_full_v2", "results/graph/mg2b_multilang_full_v2/flow_status_distribution.csv", "VERIFIED", pct(v, len(d["mg2b"]))))
    for pair, count in (d["mg2b"]["source_operation_type"] + " → " + d["mg2b"]["sink_operation_type"]).value_counts().items():
        add(metric("MG2B", f"Cặp {pair}", count, "flow", "26.368 flow", "mg2b_multilang_full_v2", "results/graph/mg2b_multilang_full_v2/source_sink_type_distribution.csv", "VERIFIED"))
    add(metric("MG2B", "Review queue", len(d["mg2b_review"]), "item", "mẫu kiểm tra từ 26.368 flow", "mg2b_multilang_full_v2", "results/graph/mg2b_multilang_full_v2/flow_review_queue.csv", "VERIFIED", "Chưa có human_verdict"))

    add(metric("MG2C", "Tổng policy assessment", len(d["mg2c"]), "assessment", "13.564 Python operation", "mg2c_full_no_policy_v1", "results/graph/mg2c_full_no_policy_v1/policy_assessments.parquet", "VERIFIED"))
    add(metric("MG2C", "UNRESOLVED do thiếu policy tin cậy", int((d["mg2c"]["assessment_state"] == "UNRESOLVED").sum()), "assessment", "13.564 assessment", "mg2c_full_no_policy_v1", "results/graph/mg2c_full_no_policy_v1/policy_assessments.parquet", "VERIFIED", "100%; không được diễn giải là allowed"))
    for state in ("PERMITTED", "PROHIBITED", "POTENTIALLY_PROHIBITED"):
        add(metric("MG2C", state, int((d["mg2c"]["assessment_state"] == state).sum()), "assessment", "13.564 assessment", "mg2c_full_no_policy_v1", "results/graph/mg2c_full_no_policy_v1/policy_assessments.parquet", "VERIFIED"))

    add(metric("MG2 Integration", "Unified operations", len(d["unified_ops"]), "operation", "5.520 case", "mg2_unified_multilang_full_v2", "results/graph/mg2_unified_multilang_full_v2/unified_operations.parquet", "VERIFIED"))
    add(metric("MG2 Integration", "Unified flows", len(d["unified_flows"]), "flow", "5.520 case", "mg2_unified_multilang_full_v2", "results/graph/mg2_unified_multilang_full_v2/unified_flows.parquet", "VERIFIED"))
    add(metric("MG2 Integration", "Unified flow evidence", len(d["unified_ev"]), "evidence", "26.478 flow", "mg2_unified_multilang_full_v2", "results/graph/mg2_unified_multilang_full_v2/unified_flow_evidence.parquet", "VERIFIED"))

    for typ, count in d["mg3"]["candidate_type"].value_counts().items():
        add(metric("MG3", typ, count, "candidate", "6.858 candidates", "mg3_full_v1", "results/graph/mg3_full_v1/risk_edge_candidates.parquet", "VERIFIED"))
    for status, count in d["mg3"]["analysis_status"].value_counts().items():
        add(metric("MG3", f"Analysis status {status}", count, "candidate", "6.858 candidates", "mg3_full_v1", "results/graph/mg3_full_v1/risk_edge_candidates.parquet", "VERIFIED", pct(count, len(d["mg3"]))))
    add(metric("MG3", "Candidate evidence", len(d["mg3_ev"]), "evidence", "6.858 candidates", "mg3_full_v1", "results/graph/mg3_full_v1/candidate_evidence.parquet", "VERIFIED"))

    add(metric("MG4", "Population candidates", d["mg4_manifest"]["sampling"]["population_size"], "candidate", "MG3 full", "mg4_review_310_v1", "results/graph/mg4_review_310_v1/mg4_manifest.json", "VERIFIED"))
    add(metric("MG4", "Review sample", d["mg4_val"]["queue_count"], "item", "stratified sample", "mg4_review_310_v1", "results/graph/mg4_review_310_v1/annotation_validation.json", "VERIFIED"))
    add(metric("MG4", "Adjudicated labels", d["mg4_val"]["adjudicated_label_count"], "label", "310-item queue", "mg4_review_310_v1", "results/graph/mg4_review_310_v1/annotation_validation.json", "VERIFIED", "Precision/Recall/F1 chưa ước lượng được"))

    add(metric("MG5", "Candidate feature rows", d["mg5_manifest"]["feature_row_count"], "row", "6.858 candidates", "mg5_features_full_v1", "results/graph/mg5_features_full_v1/feature_manifest.json", "VERIFIED"))
    add(metric("MG5", "Predictive features", d["mg5_manifest"]["predictive_feature_count"], "feature", "label-free", "mg5_features_full_v1", "results/graph/mg5_features_full_v1/feature_manifest.json", "VERIFIED"))
    add(metric("MG5", "Runtime feature generation", f"{d['mg5_manifest']['performance']['runtime_seconds']:.2f}", "second", "6.858 rows", "mg5_features_full_v1", "results/graph/mg5_features_full_v1/feature_manifest.json", "VERIFIED"))
    add(metric("MG5", "Eligible supervised labels", d["mg5_gate"]["eligible_label_count"], "label", "MG4 dataset", "mg5_baselines_full_v2", "results/graph/mg5_baselines_full_v2/training_eligibility.json", "VERIFIED", "Training bị chặn đúng thiết kế"))

    s1v1 = d["sem1_v1"].iloc[0]
    s1v2 = d["sem1_v2"].iloc[0]
    add(metric("SEM1", "Live v1 status", s1v1.status, "request", "1 smoke request", s1v1.run_id, "results/semantic/sem1_qwen14b_live_v1/llm_calls.parquet", "VERIFIED", f"{s1v1.error_category}; {s1v1.latency_ms:.0f} ms"))
    add(metric("SEM1", "Live v2 status", s1v2.status, "request", "1 smoke request", s1v2.run_id, "results/semantic/sem1_qwen14b_live_v2/llm_calls.parquet", "VERIFIED", f"{s1v2.latency_ms:.0f} ms; 107+17 tokens"))

    v6run = d["sem2_v6_runs"].iloc[0]
    add(metric("SEM2", "Live v6 case thành công", 1, "case", "case_00000", d["sem2_v6_manifest"]["run_id"], f"{d['sem2_v6_root']}/manifest.json", "VERIFIED"))
    add(metric("SEM2", "Live v6 segment", int(v6run.segment_count), "segment", "1 case", d["sem2_v6_manifest"]["run_id"], f"{d['sem2_v6_root']}/extraction_runs.parquet", "VERIFIED"))
    add(metric("SEM2", "Live v6 claims", len(d["sem2_v6_claims"]), "claim", "1 case / 1 segment", d["sem2_v6_manifest"]["run_id"], f"{d['sem2_v6_root']}/semantic_claims.parquet", "VERIFIED"))
    add(metric("SEM2", "Live v6 prompt tokens", int(v6run.prompt_tokens), "token", "1 segment", d["sem2_v6_manifest"]["run_id"], f"{d['sem2_v6_root']}/extraction_runs.parquet", "VERIFIED"))
    add(metric("SEM2", "Live v6 completion tokens", int(v6run.completion_tokens), "token", "1 segment", d["sem2_v6_manifest"]["run_id"], f"{d['sem2_v6_root']}/extraction_runs.parquet", "VERIFIED"))
    add(metric("SEM2", "Live v6 latency", f"{v6run.latency_ms/1000:.2f}", "second", "1 segment", d["sem2_v6_manifest"]["run_id"], f"{d['sem2_v6_root']}/extraction_runs.parquet", "VERIFIED"))
    r50 = d["sem2_50_runs"]
    status50 = r50.status.value_counts().to_dict()
    add(metric("SEM2", "Batch 50 case: succeeded", status50.get("SUCCEEDED", 0), "case", "50 planned/executed", d["sem2_50_manifest"]["run_id"], f"{d['sem2_50_root']}/extraction_runs.parquet", "VERIFIED", "66%"))
    add(metric("SEM2", "Batch 50 case: failed", status50.get("FAILED", 0), "case", "50 planned/executed", d["sem2_50_manifest"]["run_id"], f"{d['sem2_50_root']}/extraction_runs.parquet", "VERIFIED", "34%"))
    add(metric("SEM2", "Batch 50: validated claims", len(d["sem2_50_claims"]), "claim", "33 case thành công", d["sem2_50_manifest"]["run_id"], f"{d['sem2_50_root']}/semantic_claims.parquet", "VERIFIED"))
    add(metric("SEM2", "Batch 50: output truncated", int((r50.error_category == "OUTPUT_TRUNCATED").sum()), "case", "50 case", d["sem2_50_manifest"]["run_id"], f"{d['sem2_50_root']}/extraction_runs.parquet", "VERIFIED"))
    add(metric("SEM2", "Batch 50: structured output unsupported", int((r50.error_category == "STRUCTURED_OUTPUT_UNSUPPORTED").sum()), "case", "50 case", d["sem2_50_manifest"]["run_id"], f"{d['sem2_50_root']}/extraction_runs.parquet", "VERIFIED"))

    add(metric("Testing", "Test methods được định nghĩa", d["test_methods"], "test method", "tests/", "working tree 2026-10-29", "tests/", "VERIFIED", "Đếm tĩnh; không đồng nghĩa tests passed"))
    add(metric("Testing", "Regression pass/skip hiện tại", "TBD", "test result", "tests/", "working tree 2026-10-29", "python -m pytest -q", "TBD", "Không chạy được: No module named pytest"))
    return m


def write_csv(metrics):
    REPORTS.mkdir(parents=True, exist_ok=True)
    with CSV_PATH.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(metrics[0]))
        writer.writeheader()
        writer.writerows(metrics)


def write_checklist():
    content = """# KLTN — Missing metrics checklist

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
"""
    CHECKLIST_PATH.write_text(content, encoding="utf-8")


WD_STYLE_NORMAL = -1
WD_STYLE_H1 = -2
WD_STYLE_H2 = -3
WD_STYLE_H3 = -4
WD_STYLE_TITLE = -63
WD_BREAK_PAGE = 7
WD_ALIGN_LEFT = 0
WD_ALIGN_CENTER = 1
WD_ALIGN_RIGHT = 2
WD_ALIGN_JUSTIFY = 3
WD_FORMAT_DOCX = 12
WD_FORMAT_PDF = 17
WD_STAT_PAGES = 2
WD_FIELD_PAGE = 33
WD_AUTOFIT_WINDOW = 2


class WordReport:
    def __init__(self, doc):
        self.doc = doc
        self.sel = doc.Application.Selection
        self.table_count = 0
        self.figure_count = 0

    def text(self, text="", style=WD_STYLE_NORMAL, bold=False, italic=False, align=WD_ALIGN_JUSTIFY, after=6):
        self.sel.Style = style
        self.sel.Font.Bold = int(bold)
        self.sel.Font.Italic = int(italic)
        self.sel.ParagraphFormat.Alignment = align
        self.sel.ParagraphFormat.SpaceAfter = after
        self.sel.TypeText(str(text))
        self.sel.TypeParagraph()
        self.sel.Font.Bold = 0
        self.sel.Font.Italic = 0

    def heading(self, text, level=1):
        style = {1: WD_STYLE_H1, 2: WD_STYLE_H2, 3: WD_STYLE_H3}[level]
        self.text(text, style=style, align=WD_ALIGN_LEFT, after=6)

    def bullet(self, text):
        self.sel.Style = WD_STYLE_NORMAL
        self.sel.Range.ListFormat.ApplyBulletDefault()
        self.text(text, align=WD_ALIGN_JUSTIFY, after=3)
        self.sel.Range.ListFormat.RemoveNumbers()

    def page_break(self):
        self.sel.InsertBreak(WD_BREAK_PAGE)

    def table(self, title, headers, rows, widths=None, font_size=8.5):
        self.table_count += 1
        self.text(f"Bảng {self.table_count}. {title}", bold=True, align=WD_ALIGN_LEFT, after=3)
        table = self.doc.Tables.Add(self.sel.Range, len(rows) + 1, len(headers))
        table.Borders.Enable = 1
        table.Rows.AllowBreakAcrossPages = False
        table.Rows(1).HeadingFormat = True
        table.AutoFitBehavior(WD_AUTOFIT_WINDOW)
        for j, value in enumerate(headers, 1):
            cell = table.Cell(1, j)
            cell.Range.Text = str(value)
            cell.Range.Font.Bold = 1
            cell.Range.ParagraphFormat.Alignment = WD_ALIGN_CENTER
            cell.Shading.BackgroundPatternColor = 14277081
        for i, row in enumerate(rows, 2):
            for j, value in enumerate(row, 1):
                cell = table.Cell(i, j)
                cell.Range.Text = str(value)
                cell.Range.ParagraphFormat.Alignment = WD_ALIGN_LEFT
        table.Range.Font.Name = "Times New Roman"
        table.Range.Font.Size = font_size
        table.Range.ParagraphFormat.SpaceAfter = 0
        table.Range.ParagraphFormat.SpaceBefore = 0
        if widths:
            for j, width in enumerate(widths, 1):
                table.Columns(j).PreferredWidth = width
        self.sel.SetRange(table.Range.End, table.Range.End)
        self.sel.TypeParagraph()
        return table

    def figure(self, path, caption, width=430):
        path = ROOT / path
        if not path.exists():
            return
        self.sel.ParagraphFormat.Alignment = WD_ALIGN_CENTER
        shape = self.sel.InlineShapes.AddPicture(str(path.resolve()), False, True)
        shape.LockAspectRatio = True
        shape.Width = width
        self.sel.TypeParagraph()
        self.figure_count += 1
        self.text(f"Hình {self.figure_count}. {caption}", italic=True, align=WD_ALIGN_CENTER, after=6)


def module_block(r, title, status, objective, inputs, method, work, experiment, results, notes, outputs, downstream, table_rows):
    r.heading(title, 1)
    r.text(f"Trạng thái: {status}", bold=True, align=WD_ALIGN_LEFT)
    for name, value in [
        ("Mục tiêu", objective), ("Đầu vào", inputs), ("Phương pháp", method),
        ("Công việc đã làm", work), ("Thực nghiệm đã chạy", experiment),
        ("Nhận xét", notes), ("Đầu ra", outputs), ("Cách sử dụng tiếp", downstream),
    ]:
        r.heading(name, 2)
        r.text(value)
    r.table(f"Kết quả định lượng — {title}", ["Chỉ số", "Giá trị", "Mẫu số/phạm vi", "Nguồn"], table_rows, font_size=8)


def build_word(d, metrics):
    p1 = "results/eda/skilltrustbench_v1_0_p1_static_v1"
    app = win32com.client.DispatchEx("Word.Application")
    app.Visible = False
    app.DisplayAlerts = 0
    doc = app.Documents.Add()
    try:
        section = doc.Sections(1)
        # Avoid Application.CentimetersToPoints: some Click-to-Run Word builds
        # raise an unspecified COM error when invoked from an invisible instance.
        section.PageSetup.PageWidth = 595.28
        section.PageSetup.PageHeight = 841.89
        section.PageSetup.TopMargin = 56.69
        section.PageSetup.BottomMargin = 56.69
        section.PageSetup.LeftMargin = 62.36
        section.PageSetup.RightMargin = 56.69

        normal = doc.Styles(WD_STYLE_NORMAL)
        normal.Font.Name = "Times New Roman"
        normal.Font.Size = 12
        normal.ParagraphFormat.LineSpacing = 15
        normal.ParagraphFormat.SpaceAfter = 6
        for style_id, size, color in [(WD_STYLE_H1, 16, 0x7A3C00), (WD_STYLE_H2, 14, 0x7A3C00), (WD_STYLE_H3, 12, 0x7A3C00)]:
            style = doc.Styles(style_id)
            style.Font.Name = "Times New Roman"
            style.Font.Size = size
            style.Font.Bold = 1
            style.Font.Color = color
            style.ParagraphFormat.KeepWithNext = True

        header = section.Headers(1).Range
        header.Text = "BÁO CÁO TIẾN ĐỘ KLTN — KIỂM ĐỊNH AI AGENT SKILLS"
        header.Font.Name = "Times New Roman"
        header.Font.Size = 9
        header.ParagraphFormat.Alignment = WD_ALIGN_CENTER
        footer = section.Footers(1).Range
        footer.Text = "KLTN 2026  |  "
        footer.Collapse(0)
        footer.Fields.Add(footer, WD_FIELD_PAGE)
        footer.ParagraphFormat.Alignment = WD_ALIGN_CENTER
        footer.Font.Name = "Times New Roman"
        footer.Font.Size = 9

        r = WordReport(doc)
        r.text("TRƯỜNG ĐẠI HỌC CÔNG NGHỆ THÔNG TIN", bold=True, align=WD_ALIGN_CENTER, after=4)
        r.text("KHOA AN TOÀN THÔNG TIN", bold=True, align=WD_ALIGN_CENTER, after=30)
        r.text("BÁO CÁO TIẾN ĐỘ KHÓA LUẬN TỐT NGHIỆP", style=WD_STYLE_TITLE, bold=True, align=WD_ALIGN_CENTER, after=18)
        r.text("KIỂM ĐỊNH KỸ NĂNG AI AGENT BÊN THỨ BA", bold=True, align=WD_ALIGN_CENTER, after=12)
        r.text("Tổng hợp triển khai, thực nghiệm và khả năng truy vết bằng chứng", italic=True, align=WD_ALIGN_CENTER, after=50)
        r.table("Thông tin báo cáo", ["Mục", "Nội dung"], [
            ["Sinh viên", "Tào Minh Đức — 23520315; Mai Nguyễn Phúc Minh — 23520930"],
            ["Dữ liệu chính", "SkillTrustBench v1.0 (archive SHA-256 bắt đầu e1d8950e…)"],
            ["Thời điểm chốt số liệu", "29/10/2026 — Asia/Saigon"],
            ["Nguyên tắc", "Chỉ dùng artifact cục bộ; không thực thi skill benchmark; không gọi lại LLM"],
        ], font_size=10)
        r.text("TP. HỒ CHÍ MINH, THÁNG 10 NĂM 2026", bold=True, align=WD_ALIGN_CENTER, after=0)
        r.page_break()

        r.heading("MỤC LỤC", 1)
        toc_range = r.sel.Range
        doc.TablesOfContents.Add(toc_range, True, 1, 3)
        r.sel.SetRange(toc_range.End, toc_range.End)
        r.page_break()

        r.heading("TÓM TẮT TIẾN ĐỘ", 1)
        r.text("Báo cáo này tổng hợp bằng chứng hiện có trong repository theo bốn mức: VERIFIED (artifact cục bộ và kiểm tra hợp lệ), OBSERVED (đo từ một lần chạy tái lập được), PROPOSED (quyết định/phương pháp chưa được phê duyệt), và TBD (chưa có đủ bằng chứng). Các chỉ báo tĩnh, operation và dataflow được giữ đúng nghĩa là bằng chứng cấu trúc hoặc ứng viên; không được diễn giải thành hành vi runtime hay kết luận độc hại.")
        r.table("Các kết quả nổi bật", ["Hạng mục", "Kết quả", "Diễn giải an toàn"], [
            ["Dataset", "5.520 case; 37.720 file", "Đã đối chiếu case/file và hash archive"],
            ["Static/P1", "25.681 findings", "Chỉ báo; 0 finding bị truncate"],
            ["MG1 Python", "901.558 AST entity", "10.483/10.623 file Python parse được"],
            ["MG2A Python", "13.564 operations", "Candidate operation, không phải hành vi runtime"],
            ["MG2B multilingual", "26.368 flows; 79.937 evidence", "95,08% flow unresolved; 168 review items"],
            ["MG3", "6.858 candidates", "98,40% unresolved; tất cả cần review"],
            ["MG4/MG5", "310 queue; 0 adjudicated labels", "Chưa thể tính Precision/Recall/F1 hoặc train supervised"],
            ["SEM2 live v6", "1 case; 1 segment; 12 claims", "2.964 prompt + 1.106 completion tokens"],
            ["SEM2 batch 50", "33 succeeded; 17 failed; 218 claims", "PARTIAL, không phải full corpus"],
        ], font_size=8)
        verified_count = sum(x["Validation status"] == "VERIFIED" for x in metrics)
        r.text(f"Inventory phụ chứa {len(metrics)} metric; {verified_count} metric có trạng thái VERIFIED. Các số liệu còn thiếu được liệt kê trong checklist riêng.")

        r.heading("BỐI CẢNH, MỤC TIÊU VÀ PHẠM VI", 1)
        r.text("KLTN nghiên cứu phương pháp kiểm định AI Agent Skills bên thứ ba theo nhiều view: mô tả ngữ nghĩa, cấu trúc mã nguồn, API/đặc quyền và luồng dữ liệu. Mục tiêu thực nghiệm là tạo bằng chứng truy vết được từ case, file, source span đến candidate, sau đó đánh giá trên split chống leakage. Phạm vi hiện tại chủ yếu là phân tích tĩnh và semantic claims; dynamic verification chưa được phê duyệt.")
        r.text("Nguồn ưu tiên theo thứ tự: artifact đã validator xác nhận; manifest/hash; Parquet/CSV; log; source/tests; cuối cùng mới là tài liệu mô tả. Hội thoại không được dùng làm nguồn dữ liệu nghiên cứu.")

        r.heading("KIẾN TRÚC TỔNG THỂ VÀ LUỒNG DỮ LIỆU", 1)
        r.table("Ánh xạ pipeline và khóa liên kết", ["Bước", "Artifact chính", "Khóa liên kết", "Ý nghĩa"], [
            ["EDA", "case_features, file_features", "case_id; (case_id, relative_path)", "Inventory, nhãn, kích thước, leakage"],
            ["MG0", "graph_nodes, graph_edges", "node_id, edge_id, case_id", "Đồ thị bằng chứng trực tiếp"],
            ["MG1", "ASTEntity", "ast_entity_id; source span", "Cấu trúc cú pháp"],
            ["MG2A", "operations", "operation_id → ast_entity_id", "API/capability candidate"],
            ["MG2B", "flows, evidence", "flow_id → operation_id/evidence_id", "Source–sink intraprocedural"],
            ["MG2C", "policy_assessments", "assessment_id → operation_id", "So khớp trusted policy nếu có"],
            ["SEM2", "semantic_claims", "claim_id; case_id; document_path; source span", "Điều skill tự mô tả"],
            ["Fusion/MG3", "risk_edge_candidates", "candidate_id + supporting_evidence_ids", "Ứng viên rủi ro có provenance"],
            ["MG4/MG5", "annotations/features", "candidate_id + split", "Review và evaluation"],
            ["Dynamic", "TBD", "canary/evidence ID", "Chỉ sau phê duyệt lab"],
        ], font_size=7.5)
        r.text("Nguyên tắc kết luận: mã nguồn chứng minh cấu trúc/callsite; SKILL.md chứng minh tuyên bố; MG3 chỉ là candidate; chỉ dynamic lab mới có thể chứng minh hiệu ứng runtime. Khi policy thiếu hoặc dataflow unresolved, hệ thống phải giữ trạng thái UNKNOWN/UNRESOLVED, không suy ra allowed, benign hoặc exfiltration.")

        module_block(r, "DATASET VÀ EDA", "VERIFIED/OBSERVED — full corpus", "Định lượng provenance, schema, integrity, nhãn, kích thước, độ phức tạp và nguy cơ leakage của SkillTrustBench.", "ZIP v1.0, ground_truth.json, extracted tree; ZIP là inventory chuẩn.", "Đọc byte tĩnh; chuẩn hóa đường dẫn; hash; thống kê CASE/FILE; near-duplicate; split theo leakage cluster; tokenizer offline unicode_wordpunct_v1.", "Pipeline P0/P1/P1.5 đã tạo Parquet, CSV, báo cáo chất lượng, biểu đồ và split manifest.", "Run p1_static_v1 và P1.5 checkpoints 2–5 trên 5.520 case.", "Các phân bố cho thấy dataset lệch theo source và có nhiều cụm gần trùng; đánh giá phải dùng cluster-grouped split và báo cáo theo nguồn.", "5.520 case gồm 2.863 malicious, 1.014 suspicious, 1.643 normal. 3.539 case nằm trong 1.050 cụm không đơn; source-only baseline giảm macro-F1 từ khoảng 0,61 ở random/cluster split xuống 0,294 ở source holdout, cho thấy shortcut nguồn đáng kể.", "case_features.parquet, file_features.parquet, label links, leakage clusters, split_manifest.csv.", "Cung cấp denominators, case_id/file path và split chống leakage cho mọi MG/SEM downstream.", [
            ["Case", "5.520", "toàn corpus", f"{p1}/case_features.parquet"],
            ["File", "37.720", "toàn corpus", f"{p1}/file_features.parquet"],
            ["Malicious / suspicious / normal", "2.863 / 1.014 / 1.643", "5.520", f"{p1}/tables/judgment_distribution.csv"],
            ["Median file/case", "5", "5.520 case", f"{p1}/tables/case_numeric_summary.csv"],
            ["Median token proxy/case", "4.647,5", "5.520 case", f"{p1}/tables/case_numeric_summary.csv"],
            ["Case >8.192 token proxy", "1.438 (26,05%)", "5.520", "P1.5 context_budget_analysis.csv"],
        ])
        r.figure("results/eda/skilltrustbench_v1_0_p15_complete_v1/figures/source_judgment_heatmap.png", "Phân bố nguồn × judgment; nguồn có thể trở thành shortcut.")
        r.figure("results/eda/skilltrustbench_v1_0_p15_complete_v1/figures/duplicate_cluster_sizes.png", "Phân bố kích thước cụm trùng/gần trùng.")

        module_block(r, "STATIC AUDIT / P1 (ÁNH XẠ MG0 THEO YÊU CẦU)", "VERIFIED — full corpus", "Tìm chỉ báo API, encoding/obfuscation và parse Python, tạo evidence span nhưng không kết luận vulnerability.", "37.720 file từ ZIP chuẩn.", "Python AST 3.12; non-Python lexical; encoding scan; giới hạn 100 findings/rule/file và ghi truncate.", "16 rule IDs thuộc 11 nhóm; lưu rule, symbol, matcher và source span, không lưu snippet nhạy cảm.", "p1_static_v1, validator P1.5 xác nhận joins và reconciliation.", "25.681 findings trên toàn corpus; Python parse success 10.483/10.623. Non-Python lexical có false-positive risk do comment/string.", "Tổng findings lớn không đồng nghĩa tỷ lệ malicious. API_DYNAMIC_CODE có liên hệ nhãn mạnh trong EDA nhưng chưa phải hiệu năng detector.", "security_features.parquet; static_analysis_report.json; rule/category cross-tabs.", "MG0 tạo StaticFinding/APICapability nodes; MG2 dùng operation catalog có semantics chặt hơn.", [
            ["Findings", "25.681", "37.720 file", f"{p1}/static_analysis_report.json"],
            ["Python parsed / error", "10.483 / 140", "10.623 .py", f"{p1}/static_analysis_report.json"],
            ["Lexical-only", "5.337", "non-Python code files", f"{p1}/static_analysis_report.json"],
            ["Truncated findings", "0", "25.681 findings", f"{p1}/static_analysis_report.json"],
            ["Network / process / file-write", "2.314 / 3.435 / 3.165", "finding rows", f"{p1}/static_analysis_report.json"],
        ])

        module_block(r, "MG0 — ĐỒ THỊ BẰNG CHỨNG NỀN", "VERIFIED — full corpus", "Chuyển P1 artifacts thành heterogeneous graph theo từng case mà không đưa nhãn benchmark vào predictor.", "case/file/security Parquet P1.", "ID SHA-256 từ canonical identity; node/edge deterministic; capability scope theo case.", "Skill, File, StaticFinding, APICapability; containment/ownership/match edges.", "mg0_full_v1; graph_validation status valid.", "77.340 nodes và 78.210 edges; không tạo dataflow, risk edge hoặc policy claim.", "MG0 là lớp provenance nền; cùng symbol ở hai case không nối chéo.", "graph_nodes.parquet, graph_edges.parquet, coverage, manifest, validation.", "MG1 mở rộng AST; downstream tham chiếu node_id/evidence_ref.", [
            ["Nodes", "77.340", "5.520 case", "results/graph/mg0_full_v1/graph_nodes.parquet"],
            ["Skill / File", "5.520 / 37.720", "all nodes", "cùng nguồn"],
            ["StaticFinding / APICapability", "25.681 / 8.419", "all nodes", "cùng nguồn"],
            ["Edges", "78.210", "5.520 case", "results/graph/mg0_full_v1/graph_edges.parquet"],
        ])

        module_block(r, "MG1 — AST / STRUCTURE", "VERIFIED cho Python v1; artifact full đa ngôn ngữ bị thiếu", "Tạo thực thể cú pháp và quan hệ containment có span/provenance để operation và dataflow bám vào mã nguồn.", "MG0 full và byte Python có hash trong ZIP; nhánh đa ngôn ngữ dùng tree-sitter/SafeLoader/TOML parser theo tài liệu.", "Reparse tĩnh, không import; Python AST entity normalized; FILE_HAS_AST_ROOT và AST_CONTAINS_ENTITY.", "Python full artifact hiện diện. Tài liệu ghi nhận MG1 v2.1 đa ngôn ngữ nhưng thư mục full được tham chiếu không tồn tại trong worktree.", "mg1_full_v1 trên 5.520 case; mg1_multilang_trial_v2 chỉ là trial 59 file.", "Python có 901.558 AST entities. Full multilingual 1.933.219 entities/965.446 callsites chỉ còn bằng chứng tài liệu và integrated downstream, chưa thể revalidate độc lập.", "Không được trộn trial 59 file với full-run. Parse error phải giữ explicit, không biến thành không có hành vi.", "graph nodes/edges/coverage; callsites/parser registry nếu phục hồi v2.1.", "MG2A nối operation vào ast_entity_id và exact span.", [
            ["Python AST entities", "901.558", "10.483 parsed files", "results/graph/mg1_full_v1/graph_nodes.parquet"],
            ["FILE_HAS_AST_ROOT", "10.483", "Python files parsed", "results/graph/mg1_full_v1/graph_edges.parquet"],
            ["Parse error", "140 (1,32%)", "10.623 .py", "results/graph/mg1_full_v1/graph_coverage.csv"],
            ["Multilang trial parsed/unsupported", "33 / 26", "59 files", "results/graph/mg1_multilang_trial_v2/file_coverage.parquet"],
        ])

        module_block(r, "MG2A — API / CAPABILITY", "VERIFIED Python v1; multilingual source artifact missing", "Chuẩn hóa callsite thành operation types phục vụ capability, flow và policy.", "MG1 Python nodes/callsites và catalog API versioned.", "Resolver bảo thủ với trạng thái STATICALLY_RESOLVED, APPROXIMATE_CATEGORY, POSSIBLE_BUT_UNRESOLVED.", "Bảy operation types: file read/write, environment read, network send/receive, process exec, dynamic exec.", "mg2a_full_v1 có validator valid; multilingual delta được giữ gián tiếp trong unified operations.", "13.564 Python operations: 12.683 resolved, 876 approximate, 5 unresolved. Unified table đạt 199.641 operations sau tích hợp.", "Operation candidate không chứng minh call thực sự được chạy; target có thể unresolved.", "operations.parquet, nodes/edges delta, coverage, manifest/validation.", "MG2B dùng operation_id làm source/sink; MG2C đánh giá cùng operation_id.", [
            ["Tổng Python operations", "13.564", "5.520 case", "results/graph/mg2a_full_v1/operations.parquet"],
            ["Resolved / approximate / unresolved", "12.683 / 876 / 5", "13.564", "cùng nguồn"],
            ["File read/write", "3.707 / 2.728", "13.564", "cùng nguồn"],
            ["Dynamic/process exec", "2.636 / 1.354", "13.564", "cùng nguồn"],
            ["Network receive/send", "851 / 30", "13.564", "cùng nguồn"],
        ])

        module_block(r, "MG2B — DATAFLOW", "VERIFIED — multilingual full v2", "Tạo bằng chứng source–sink nội thủ tục, bảo toàn uncertainty và không gọi flow là exfiltration.", "MG1/MG2A non-Python; operation IDs, spans và parser status.", "Def-use cục bộ; Shell redirection/pipeline; JS local def-use; ordered evidence; analysis budgets.", "Flow candidates, evidence rows, coverage, limitations và deterministic review queue.", "mg2b_multilang_full_v2 trên 5.520 case; Shell và JavaScript tạo candidate, TypeScript chưa có flow.", "26.368 flows, 79.937 evidence; 1.297 supported và 25.071 unresolved. 168 hàng review là queue MG2B, không phải MG4 adjudication.", "95,08% unresolved phản ánh phạm vi bảo thủ/alias/function boundary; không phải 95% lỗi hay malicious.", "flow_candidates/evidence/coverage/status distribution/review queue.", "MG2 integration và MG3 dùng flow_id, ordered evidence IDs, source/sink spans.", [
            ["Flows", "26.368", "5.520 input cases", "results/graph/mg2b_multilang_full_v2/flow_candidates.parquet"],
            ["Evidence", "79.937", "26.368 flows", ".../flow_evidence.parquet"],
            ["Supported / unresolved", "1.297 / 25.071", "26.368", ".../flow_status_distribution.csv"],
            ["ENV_READ → NETWORK_SEND", "1.562", "26.368", ".../source_sink_type_distribution.csv"],
            ["Review queue", "168", "sampled flows", ".../flow_review_queue.csv"],
        ])

        module_block(r, "MG2C — POLICY", "VERIFIED infrastructure; no trusted policy", "Đối chiếu operation với policy độc lập, phân biệt allowed/conflict/unresolved.", "MG2A Python operations và optional trusted policy.", "Normalize target, match allow/deny rules, giữ policy/version/evidence refs.", "Builder/validator và no-policy full-run.", "mg2c_full_no_policy_v1 trên 13.564 operations.", "Toàn bộ 13.564 assessment là UNRESOLVED/NOT_EVALUATED; allowed/conflict bằng 0 vì không có policy.", "Thiếu policy nghĩa là chưa đánh giá, tuyệt đối không suy ra compliant.", "policy_assessments, nodes/edges, coverage, manifest/validation.", "MG3 chỉ tạo policy conflict candidate khi có trusted rule; hiện dùng trạng thái unresolved.", [
            ["Assessments", "13.564", "13.564 Python operations", "results/graph/mg2c_full_no_policy_v1/policy_assessments.parquet"],
            ["UNRESOLVED", "13.564 (100%)", "13.564", "cùng nguồn"],
            ["Permitted / prohibited", "0 / 0", "13.564", "cùng nguồn"],
        ])

        module_block(r, "MG2 INTEGRATION", "VERIFIED output; upstream multilingual dirs thiếu", "Hợp nhất Python v1 và non-Python delta thành interface ổn định cho MG3.", "MG1 v2.1, MG2A/B multilingual, MG2A/B/C Python.", "Zero-copy structural base; exact hash, span-based Python AST mapping; provenance/origin fields.", "Unified operations/flows/evidence, merge accounting, 23-check validation theo manifest.", "mg2_unified_multilang_full_v2 cho 5.520 case.", "199.641 operations, 26.478 flows, 81.228 flow evidence. Python bổ sung 110 flows so với 26.368 non-Python.", "Output hiện diện và validator valid, nhưng reproducibility audit trọn vẹn bị hạn chế vì hai upstream full directories bị thiếu.", "unified_* Parquet, graph delta, mapping, interface contract.", "MG3 phải giữ origin/status tách biệt và không coi missing policy là safe.", [
            ["Unified operations", "199.641", "5.520 case", "results/graph/mg2_unified_multilang_full_v2/unified_operations.parquet"],
            ["Unified flows", "26.478", "5.520 case", ".../unified_flows.parquet"],
            ["Unified flow evidence", "81.228", "26.478 flows", ".../unified_flow_evidence.parquet"],
            ["Policy available", "0", "199.641 operations", ".../integration_manifest.json"],
        ])

        module_block(r, "MG3 — CANDIDATE GENERATION", "VERIFIED — full corpus", "Kết hợp operation/flow/policy evidence thành risk-edge candidates minh bạch.", "MG2 integration contract và split manifest.", "Rule-based candidate taxonomy; evidence strength, provenance level, uncertainty reasons; không dùng benchmark labels.", "Ba candidate types; unique IDs; evidence table; validation chống cross-case/orphan.", "mg3_full_v1.", "6.858 candidates, 13.826 evidence; 6.748 unresolved, 107 partial, chỉ 3 supported. Tất cả 6.858 yêu cầu review.", "Candidate ≠ confirmed risk. Tỷ lệ unresolved 98,40% cho thấy MG3 chủ yếu tạo queue có kiểm soát.", "risk_edge_candidates, candidate_evidence, coverage, manifest/validation.", "MG4 lấy mẫu review; MG5 tạo feature theo candidate_id.", [
            ["Candidates", "6.858", "full corpus", "results/graph/mg3_full_v1/risk_edge_candidates.parquet"],
            ["Evidence", "13.826", "6.858 candidates", ".../candidate_evidence.parquet"],
            ["Supported / partial / unresolved", "3 / 107 / 6.748", "6.858", ".../candidate_validation.json"],
            ["Requires human review", "6.858", "6.858", ".../candidate_validation.json"],
        ])

        module_block(r, "MG4 — REVIEW / ADJUDICATION", "VERIFIED infrastructure; chưa có annotation thực", "Tạo hợp đồng review đa chiều, lấy mẫu chống leakage và chuẩn bị đánh giá.", "MG3 candidates + cluster-grouped split.", "Stratified/family-aware sampling; schema cho verdict, evidence validity, authorization và adjudication.", "Full queue và review sample 310 đã tạo; fields reviewer trống.", "mg4_review_310_v1.", "Population 6.858; queue 310; adjudicated_label_count = 0. Precision/Recall/F1 đều null.", "Mốc 168 là MG2B flow review queue, không phải MG4. Chưa được báo cáo độ chính xác.", "annotation_queue/template/schema, sampling manifest, evaluation placeholder.", "Hai reviewer độc lập + adjudicator tạo labels cho MG5; verified negatives phải được định nghĩa riêng.", [
            ["Population", "6.858", "MG3 full", "results/graph/mg4_review_310_v1/mg4_manifest.json"],
            ["Review queue", "310", "stratified sample", ".../annotation_validation.json"],
            ["Real/adjudicated labels", "0 / 0", "310", ".../annotation_validation.json"],
            ["Precision/Recall/F1", "Chưa ước lượng", "0 reviewed", ".../edge_evaluation.json"],
        ])

        module_block(r, "MG5 — FEATURE / BASELINE / EVALUATION GATE", "VERIFIED label-free features; supervised blocked", "Tạo feature có lineage và chỉ train/evaluate khi có nhãn độc lập.", "MG3 candidates, MG2 artifacts, MG4 annotations nếu có.", "33 predictive features; deterministic rule coverage; leakage-aware split; hard gate cho ground truth.", "Feature generation và training eligibility audit.", "mg5_features_full_v1; mg5_baselines_full_v2.", "6.858 feature rows, 33 features, runtime 268,40 s; eligible labels = 0, không model/prediction nào được tạo.", "Đây là hành vi đúng: tránh dựng synthetic labels hoặc báo cáo F1 giả.", "candidate_features, schema, rule coverage, dataset audit, MG6 contract.", "Sau MG4, chạy baseline/rules/ablation trên cùng cluster split và báo cáo CI.", [
            ["Feature rows", "6.858", "6.858 candidates", "results/graph/mg5_features_full_v1/feature_manifest.json"],
            ["Predictive features", "33", "label-free", "cùng nguồn"],
            ["Runtime", "268,40 s", "full feature run", "cùng nguồn"],
            ["Eligible labels / predictions", "0 / 0", "MG4", "results/graph/mg5_baselines_full_v2/training_eligibility.json"],
        ])

        module_block(r, "SEM1–SEM2 — SEMANTIC VIEW", "VERIFIED pilot/live; full corpus chưa hoàn tất", "Trích xuất các claim được mô tả trong SKILL.md bằng LLM, có schema, source anchor, checkpoint/resume và không biến claim thành fact runtime.", "Document segments từ ZIP; endpoint Kaggle vLLM; model Qwen/Qwen2.5-Coder-14B-Instruct-AWQ.", "LangGraph; client content-minimized; guided_json_vllm; JSON Schema; anchor nonblank; deterministic recovery từ line span; fingerprint/checkpoint SQLite.", "SEM1 connectivity, SEM2 claim extraction, validation, batch plan/merge/resume, secret scan.", "SEM1 live v1/v2; SEM2 v3–v6 một case; v6 batch 50 partial; full plans 5.520 chưa có result.", "Live v6: 1 case/1 segment/12 claims, 2.964+1.106 tokens, 55,42 s. Batch 50: 33 success/17 failed, 218 claims, 15 truncation + 2 structured-output unsupported.", "Một case live chứng minh integration, không chứng minh accuracy hoặc full-corpus completion. 218 claims chỉ đến từ 33 case thành công; failure denominator phải giữ nguyên 50.", "semantic_claims, extraction_runs, coverage, manifest/validation, checkpoint database.", "Fusion phải nối claim theo case_id/document_path/span với MG2 evidence; mismatch tạo candidate, chưa phải risk verdict.", [
            ["SEM1 live v1 → v2", "failed → succeeded", "1 request mỗi run", "results/semantic/sem1_qwen14b_live_v*/llm_calls.parquet"],
            ["SEM2 live v6", "1 case; 1 segment; 12 claims", "case_00000", f"{d['sem2_v6_root']}/manifest.json"],
            ["Tokens / latency v6", "2.964 + 1.106; 55,42 s", "1 segment", f"{d['sem2_v6_root']}/extraction_runs.parquet"],
            ["Batch 50 success/fail", "33 / 17", "50", f"{d['sem2_50_root']}/extraction_runs.parquet"],
            ["Batch 50 claims", "218", "33 successful cases", f"{d['sem2_50_root']}/semantic_claims.parquet"],
        ])

        r.heading("LỊCH SỬ LỖI SEMANTIC VÀ CÁCH KHẮC PHỤC", 1)
        r.table("Tiến hóa SEM2 v3–v6", ["Phiên bản", "Triệu chứng", "Bằng chứng", "Xử lý/kết quả"], [
            ["v3", "UNGROUNDED_CLAIM_TEXT", "1 case failed; 2.869/810 tokens", "Ràng buộc source anchor và deterministic text recovery"],
            ["v4", "INVALID_SOURCE_SPAN", "1 case failed; span không hợp lệ", "Validator span + anchor endpoint"],
            ["v5", "OUTPUT_TRUNCATED", "completion chạm 1.024", "Tăng max_tokens; v6 one-case thành công"],
            ["v6 one-case", "COMPLETED", "12 validated claims", "Nonblank anchor + guided_json_vLLM hoạt động"],
            ["v6 batch 50", "15 truncation; 2 unsupported", "17/50 failed", "Cần retry/budget và kiểm tra capability endpoint trước full-run"],
        ], font_size=8)
        r.text("SEM1 v1 trả JSON mô hình không hợp lệ sau 9,25 s; SEM1 v2 thành công sau 1,40 s với 107 prompt + 17 completion tokens. Các artifact chỉ giữ hash/length, không lưu endpoint, credential hoặc full response. Rủi ro còn lại gồm khác biệt phiên bản vLLM, giới hạn output, ungrounded claim, blank-line citation và nguồn upstream MG2 thiếu.")

        r.heading("HAI VÍ DỤ TRUY VẾT BẰNG CHỨNG THỰC TẾ", 1)
        r.table("Ví dụ đã khử nội dung nhạy cảm", ["Ví dụ", "Evidence chain", "Kết luận được phép", "Không được kết luận"], [
            ["A — case_04061", "scripts/slashbot-auth.sh: ENV_READ L9 → NETWORK_SEND L11–13; status POSSIBLE_BUT_UNRESOLVED", "Có candidate source–sink và exact spans để reviewer mở file", "Không gọi là exfiltration; source/sink resolution còn hạn chế"],
            ["B — case_00213", "scripts/srt_sections.mjs: FILE_READ L156 → FILE_WRITE L177; unknown function return", "Có local def-use candidate với ordered evidence", "Không kết luận malicious; read→write có thể là chức năng bình thường"],
        ], font_size=8)
        r.text("Khi đưa vào fusion, claim mô tả và code behavior phải là hai trường độc lập. Ví dụ claim nói 'đọc tệp và ghi phụ đề' có thể phù hợp Ví dụ B; claim không đề cập network trong Ví dụ A chỉ tạo under-declaration candidate. Chỉ sau review/policy/dynamic evidence mới nâng mức kết luận.")

        r.heading("BẢNG KPI TỔNG HỢP TOÀN DỰ ÁN", 1)
        kpi = [
            [x["Module"], x["Metric"], x["Value"], x["Dataset/scope"], x["Artifact source path"], x["Validation status"]]
            for x in metrics if x["Metric"] in {
                "Tổng case", "Tổng file", "Tổng findings", "Tổng edge", "AST entity Python",
                "Tổng operation Python", "Tổng dataflow", "Tổng evidence", "Tổng policy assessment",
                "Unified operations", "Unified flows", "Candidate evidence", "Review sample",
                "Candidate feature rows", "Live v6 claims", "Batch 50 case: succeeded",
                "Test methods được định nghĩa",
            }
        ]
        r.table("KPI toàn dự án", ["Giai đoạn", "Chỉ số", "Giá trị", "Phạm vi", "Artifact", "Xác minh"], kpi, font_size=6.8)

        r.heading("CÁCH TẬN DỤNG KẾT QUẢ ĐỂ HOÀN THIỆN HỆ THỐNG", 1)
        r.text("1) Khóa dataset revision và cluster-grouped split. 2) Phục hồi các artifact multilingual bị thiếu và tái chạy validator theo hash. 3) Tách rõ declared capability (SEM2) và evidenced code operation/flow (MG2). 4) Sinh MG3 candidate chỉ khi có evidence IDs/spans; giữ uncertainty. 5) Review MG4 theo mẫu 310 với hai reviewer. 6) Sau adjudication mới chạy MG5 baseline/ablation. 7) Dynamic verification chỉ cho candidate ưu tiên cao trong lab được phê duyệt.")
        r.table("Thiết kế evaluation sau MG4", ["Chỉ số", "Đơn vị/mẫu số", "Điều kiện hợp lệ"], [
            ["Precision", "TP/(TP+FP) trên reviewed candidates", "Nhãn adjudicated, sampling weights nếu ước lượng population"],
            ["Recall", "TP/(TP+FN) trên reference complete", "Cần verified negatives và sampling ngoài candidate set"],
            ["F1", "harmonic mean P/R", "Chỉ khi P và R cùng hợp lệ"],
            ["Coverage", "supported/(eligible total)", "Báo denominator theo ngôn ngữ/parser"],
            ["Ablation", "Δ metric trên cùng split", "Rule/AST/Semantic/API/Flow/Fusion, seed cố định"],
            ["Runtime/cost", "s, token, memory/case", "Ghi model/tokenizer/endpoint version"],
        ], font_size=8)

        r.heading("HẠN CHẾ HIỆN TẠI", 1)
        for item in [
            "Không có trusted policy: MG2C 100% unresolved.",
            "Không có annotation thực: MG4/MG5 chưa thể đánh giá độ chính xác.",
            "Phần lớn MG2B/MG3 unresolved; alias, function boundary, mutation và cross-file flow chưa bao phủ.",
            "Artifact full MG1 multilingual và MG2A multilingual bị thiếu, làm giảm khả năng tái lập chuỗi build dù integrated output còn.",
            "SEM2 batch 50 có failure rate 34%; full corpus chưa chạy hoàn tất.",
            "Tokenizer EDA là proxy; chưa đo context bằng tokenizer Qwen trên toàn corpus.",
            "Dynamic verification chưa có scope/phê duyệt; chưa có bằng chứng runtime.",
            "License dataset cục bộ chưa được xác minh.",
        ]:
            r.bullet(item)

        r.heading("KẾ HOẠCH TIẾP THEO VÀ MỐC ĐÁNH GIÁ", 1)
        r.table("Kế hoạch đề xuất", ["Ưu tiên", "Công việc", "Tiêu chí hoàn tất", "Trạng thái"], [
            ["P0", "Phục hồi MG1/MG2A multilingual artifacts", "Hash/validator pass; dependency chain đầy đủ", "TBD"],
            ["P0", "MG4 review 310", "2 reviewers + adjudication + agreement", "TBD"],
            ["P1", "SEM2 retry/budget pilot", "≥95% success trên rehearsal có stratification", "PROPOSED"],
            ["P1", "Semantic–MG2 fusion", "claim↔evidence links có spans và uncertainty", "PROPOSED"],
            ["P1", "MG5 baseline/ablation", "metrics + CI trên cluster split", "BLOCKED by MG4"],
            ["P2", "Dynamic lab", "scope được duyệt + canary + audit log", "TBD"],
        ], font_size=8)

        r.heading("PHỤ LỤC A — NGUỒN SỐ LIỆU CHÍNH", 1)
        sources = [
            "results/eda/skilltrustbench_v1_0_p1_static_v1/{dataset_manifest,data_quality_report,static_analysis_report}.json",
            "results/eda/skilltrustbench_v1_0_p15_complete_v1/",
            "results/graph/mg0_full_v1/; mg1_full_v1/; mg2a_full_v1/",
            "results/graph/mg2b_multilang_full_v2/; mg2c_full_no_policy_v1/",
            "results/graph/mg2_unified_multilang_full_v2/; mg3_full_v1/",
            "results/graph/mg4_review_310_v1/; mg5_features_full_v1/; mg5_baselines_full_v2/",
            f"{d['sem2_v6_root']}/",
            f"{d['sem2_50_root']}/",
            "docs/*_methodology.md; docs/research_decisions.md",
        ]
        for src in sources:
            r.bullet(src)

        r.heading("PHỤ LỤC B — LỆNH KIỂM CHỨNG", 1)
        for command in [
            "python scripts/generate_progress_report.py",
            "python -m pytest -q   # hiện cần cài pytest trong môi trường quản lý",
            "python -m auditor.graph mg1-validate --graph-dir results/graph/mg1_full_v1 --mg0-dir results/graph/mg0_full_v1 --archive-path Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip",
            "python -m auditor.graph mg2b-multilang-validate --mg2b-dir results/graph/mg2b_multilang_full_v2 --mg1-multilang-dir results/graph/mg1_multilang_full_v2_1 --mg2a-dir results/graph/mg2a_multilang_full_v2",
            "python -m auditor.graph mg3-validate --candidate-dir results/graph/mg3_full_v1 --integration-dir results/graph/mg2_integration_full_v1",
        ]:
            r.text(command, align=WD_ALIGN_LEFT, after=3)
        r.text("Lưu ý: các lệnh validator nêu để tái kiểm tra; báo cáo này không chạy lại full pipeline hoặc gọi LLM.")

        doc.TablesOfContents(1).Update()
        doc.Fields.Update()
        if DOCX_PATH.exists():
            DOCX_PATH.unlink()
        if PDF_PATH.exists():
            PDF_PATH.unlink()
        doc.SaveAs2(str(DOCX_PATH.resolve()), WD_FORMAT_DOCX)
        doc.ExportAsFixedFormat(str(PDF_PATH.resolve()), WD_FORMAT_PDF)
        pages = doc.ComputeStatistics(WD_STAT_PAGES)
        return {"pages": pages, "tables": r.table_count, "figures": r.figure_count}
    finally:
        doc.Close(False)
        app.Quit()


def main():
    data = collect_data()
    metrics = build_metrics(data)
    write_csv(metrics)
    write_checklist()
    stats = build_word(data, metrics)
    verified = sum(x["Validation status"] == "VERIFIED" for x in metrics)
    print(json.dumps({
        "docx": str(DOCX_PATH), "pdf": str(PDF_PATH), "csv": str(CSV_PATH),
        "checklist": str(CHECKLIST_PATH), "metrics": len(metrics),
        "verified_metrics": verified, **stats,
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
