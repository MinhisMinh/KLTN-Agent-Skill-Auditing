# Codex implementation kickoff — Sprint S0/S1

**Scope:** Inspect first, then implement only the approved vertical slice. Do not train or execute untrusted Skills automatically.

1. Read `AGENTS.md`, `docs/research_context.md`, `docs/eda_methodology.md`, `docs/p15_methodology.md`, `docs/research_decisions.md` and the attached `implementation_blueprint.md`.
2. Inspect `src/eda/static_analysis.py`, `src/eda/pipeline.py`, `case_features.parquet`, `file_features.parquet`, `security_features.parquet`, and P1.5 `split_manifest.csv`. Verify schemas using actual files, not inferred column names.
3. Confirm the exact current repo state. If `src/auditor/` already exists locally, review differences before copying or editing. Don't overwrite user work.
4. Implement `TaskPolicy`, `Evidence`, `ViewResult`, `AuditRequest` schemas; fixture-driven tests; secure ingestion adapter and feature export from P1 Parquet. Always separate ground-truth labels, detector predictions and actions.
5. Produce `static_features.csv` 1 row per case; zero label/source/review metadata columns. Track supported/missing parser coverage separately. Source-P1 findings count reconciles with existing artifacts.
6. Validate grouped split: zero known crossing clusters; report actual partition fractions and source coverage; do not fix by moving individual cases across clusters.
7. Implement research static baseline (rule-only; REVIEW/UNKNOWN triage separately from classifier prediction), evaluation metrics and per-class confusion using train/validation/test. Frozen split and no leakage.
8. Run tests + controlled static artifact export only. No archive Skill execution; no network; no plugin auto-install; no dynamic VM setup in this sprint.
9. Record commands, hashes, tests, outputs, limitations and current implementation state in `docs/auditor_sprint_s0_s1_report.md`. Ask for review before S2 (Semantic/AST/API) or sandbox work.

Success condition: reproducible static feature export on 5,520 recorded case IDs, successful tests, one baseline evaluation only after split decisions confirmed, no claims about verified malicious behavior.
