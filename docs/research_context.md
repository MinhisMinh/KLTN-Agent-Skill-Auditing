# Research Context — AI Agent Skill Auditing

**Updated:** 2026-10-24
**Status:** Working research brief; thesis proposal is authoritative; dataset details require local verification.

## 1. Research identity
- **Topic:** Security auditing of third-party AI Agent Skills (Vietnamese graduation thesis / KLTN).
- **Local workspace:** `D:\UIT\KLTN`.
- **Primary source:** thesis proposal `DeCuongKLTN_23520315_TaoMinhDuc_23520930_MaiNguyenPhucMinh.pdf` supplied in ChatGPT; confirm corresponding local file under `Đề cương/`.
- **Other supplied reading:** SkillScan, SkillProbe, HarmfulSkillBench and `2602.06547v4.pdf`; confirm local filenames and bibliographic details before citing.
- **Authors, advisor, final title:** verify directly from authoritative local proposal; do not infer from filenames.

## 2. Problem and motivation
Agent Skills package instructions (`SKILL.md`), scripts and configuration supplied by third parties. A declared benign purpose can differ from executable capabilities or actual behavior. The project studies how to detect security risks and provide traceable evidence with cost-aware static and selectively dynamic analysis. Skills themselves are untrusted inputs.

## 3. Thesis proposal scope (source-derived)
The proposal sets out:
1. Define threat model, risk categories and labels; curate traceable benchmark cases with evidence and execution conditions.
2. Build static ingestion and a rule-based prefilter; combine **Semantic View**, **Code AST View**, **API/Privilege View** and fusion/distance to identify inconsistencies.
3. Add LLM-based static reasoning for **ASI01 Goal Hijack** and **ASI02 Tool Misuse**, with source evidence.
4. Prioritize risky/uncertain skills for verification in an isolated environment, capturing traces under controlled conditions.
5. Produce audit reports and support safe actions/remediation, with human review and explicit authorization for any modifications.
6. Evaluate against baselines with Precision, Recall, F1, FPR, ablation, latency, cost, multi-model agreement and generalization; prototype a web-facing application.

**Important boundary:** Static signals indicate possible risk; they do not prove successful data exfiltration. A blocked network request is evidence of attempted communication, not completed leakage. The proposal distinguishes canary observation in an isolated lab from static inference.

## 4. Current implementation status: SkillTrustBench EDA and static evidence graph
Selected benchmark: `https://matrix.tencent.com/skilltrustbench/dataset`.
The P0 EDA pipeline has been implemented and executed against the locally hashed `benchmark_full_v1.0.zip`. Recorded artifacts are under `results/eda/skilltrustbench_v1_0_unicode_wordpunct_v1/`. A separate P1 run under `results/eda/skilltrustbench_v1_0_p1_static_v1/` adds Python AST metrics, static API/privilege indicators, encoding indicators and label/source relationship tables. P1.5 Checkpoints 2–4 quantify source bias, leakage, static-signal denominators, token proxies, parser coverage and label quality. The integrated evidence set is under `results/eda/skilltrustbench_v1_0_p15_complete_v1/`.

MG0/MG1 and MG2A/B/C are implemented as evidence-only graph stages. MG1 multilingual v2 adds safe structural parsing for Python, Shell, JavaScript/TypeScript, JSON, YAML, and TOML; binding-aware v2.1 is the current input for separately versioned MG2A and MG2B multilingual non-Python deltas. **OBSERVED (2026-10-23):** MG1 v2.1 independently validates across all 5,520 cases; MG2A multilingual Full independently validates with 186,077 non-Python candidates over 2,168 cases, zero invalid/orphan/cross-case/duplicate output rows, and 162,027 candidates explicitly marked `POSSIBLE_BUT_UNRESOLVED`. Python MG2A-v1 remains authoritative with 13,564 operations. **OBSERVED:** MG2B multilingual Full independently validates with 26,368 non-Python source-to-sink candidates (26,312 Shell, 56 JavaScript, 0 TypeScript), 79,937 source-specific evidence steps, 1,297 supported and 25,071 unresolved statuses, and zero invalid/orphan/cross-case/duplicate rows. **OBSERVED:** MG2 Integration v2 combines these immutable inputs with Python v1 into 199,641 operations, 26,478 flows, and 81,228 ordered evidence records; merge accounting has zero duplicates/conflicts/rejections, the logical zero-copy graph has 2,223,764 nodes and 2,251,112 edges, and all 199,641 operations remain policy unavailable because no trusted Full policy was supplied. The existing MG3/MG4/MG5 v1 artifacts were not regenerated. MG3 Full contains 6,858 unreviewed v1 candidates, and MG4 provides annotation/adjudication infrastructure plus full and sampled review queues. MG5 publishes 6,858 deterministic label-free v1 feature rows, transparent rule coverage, a grouped-split supervised gate, optional classical-model pipelines, evaluation/ablation contracts, and an MG6 feature interface under `results/graph/mg5_features_full_v1/`. **OBSERVED:** MG5 exactly reproduces MG3 candidate/status/evidence distributions, exports no benchmark/review labels as features, finds no trusted-policy binding, and stops real training with `insufficient_ground_truth` because MG4 has zero eligible adjudicated labels. Rule/operation/flow candidates are descriptive static evidence, not confirmed behavior or detector accuracy. **TBD:** MG3 v2, independent dual review and adjudication, verified negatives and both classes in train/validation/test, complete candidate-recall reference sets, actual supervised baselines/ablations, and MG6 comparative evaluation.
**OBSERVED (updated 2026-10-27):** SEM1 provides a sanitized Kaggle vLLM template and deterministic LangGraph smoke workflow. `results/semantic/sem1_qwen14b_live_v2` records one successful, valid Qwen2.5-Coder-14B endpoint request; this is connectivity evidence, not semantic accuracy. SEM2 claim extraction, strict grounding, MG2 retrieval, candidate linking, artifacts, and validation are implemented. Segment-level checkpointing, deterministic full-corpus batch planning, resumable batch execution, plan-aware validation, and offline merging pass deterministic interruption/failure tests. The local 5,520-case list produces a valid 111-batch plan at batch size 50. No live full-corpus extraction occurred. A genuine MG2-linked run remains blocked because two upstream directories referenced by the Full integration manifest are missing. SEM3 has not started.

Do not present website/repository release counts as measured local counts. Freeze dataset version/revision and check schema, labels and available metadata against actual downloaded files.

### Research questions proposed for the EDA
- RQ-EDA1: What are the dataset's completeness, provenance, file structure and label distributions?
- RQ-EDA2: How do size, language, script count, AST/API complexity and encoding vary across judgment and risk categories?
- RQ-EDA3: How much label/source correlation, near-duplication and template/family leakage exist?
- RQ-EDA4: Which data features predict higher parser failure, audit latency, token cost or detection errors?
- RQ-EDA5: When do the three audit views add value over rule-based/individual-view baselines?

These are **proposed questions**, not yet supervisor-approved.

## 5. Proposed conceptual workflow
`Dataset freeze -> integrity/schema validation -> file/case feature extraction -> descriptive EDA -> bias/duplicate checks -> safe static baselines -> multiview auditing -> stratified evaluation -> optional authorized sandbox verification -> reporting`.
Separate descriptive findings from causal claims about auditing difficulty.

## 6. Ground truth and terminology
- Treat labels and taxonomy as dataset-provided ground truth *for benchmark evaluation*, not absolute proof of intent or behavior.
- Keep original labels (`normal`, `suspicious`, `malicious` if present) distinct from pipeline actions (`PASS`, `BLOCK`, `REVIEW`) and any proposal output names (`SAFE`, `SUSPICIOUS`).
- In the observed local `v1.0` ground truth, `risk_labels`, `source`, `base_category`, `attack_pattern` and `vuln_signals` are present for every case. `primary_pattern`, `encoding`, `family_id` and several review/optimization fields are conditional or sparse.
- File count is not case count; one case may contain multiple files.

## 7. Source hierarchy
1. Local authoritative proposal and actual dataset bytes/metadata.
2. Published benchmark documentation and primary papers (record version/URL/date).
3. Reproducible analysis outputs with command, commit and checksum.
4. Working hypotheses and conversation notes, clearly marked as proposed.
Never cite a ChatGPT response as primary experimental evidence.

## 8. Working constraints
- Read-only dataset exploration first; no execution of third-party skills.
- Do not train/test split near-duplicate families across partitions.
- Validate licenses and confidentiality before distribution or remote LLM use.
- No performance figures or difficulty claims until experiments are run.

## 9. Collaboration across ChatGPT and Codex
ChatGPT Project conversation and Codex VS Code extension do **not automatically share chat history**.
Use `AGENTS.md` and `docs/*.md` as the handoff. When a new research decision is approved, update the corresponding document and commit it. Codex can summarize results into `docs/` for subsequent upload/review in ChatGPT.
