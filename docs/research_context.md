# Research Context — AI Agent Skill Auditing

**Updated:** 2026-10-20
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

MG0/MG1 and MG2A/B/C are now implemented as evidence-only graph stages. A deterministic 10-case MG2 pilot and Checkpoint D integration are under `results/graph/`; the integration publishes `mg3_input_interface_v1`. MG3 transparent candidate generation is implemented under `results/graph/mg3_pilot_002/`. MG4 annotation, adjudication, grouped-split export, and metric-validity infrastructure is implemented; its label-free review package is under `results/graph/mg4_pilot_001/`. **OBSERVED:** the MG2 pilot validates end to end; MG3 produces 19 unreviewed, unresolved high-impact candidates with complete endpoints and normalized evidence; MG4 reproducibly queues all 19 across six cases while recording zero real annotations and suppressing precision/recall/F1. Zero MG2 flow candidates, unsupported-construct counts, no-policy assessments, MG3 review candidates, and MG4 queue composition are coverage/worklist observations only. **TBD:** independent dual review and adjudication, a complete recall reference set, full-corpus MG2/MG3 coverage, approved benchmark task-policy bindings, semantic alignment, non-Python structural parsing, model-token counts, and detector performance.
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
