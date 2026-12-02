# RSA SEM2 Full LIVE Results v2

**Date:** 2026-11-18  
**Status:** OBSERVED for RSA tree `c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2`; independent artifact validation PASS. Semantic precision/recall remains TBD pending reviewed reference labels.

## Execution identity

| Field | Observed value |
|---|---|
| Dataset | RSA directory `Project/RSA_Data` |
| Skills / files / root SKILL.md | 100 / 375 / 100 |
| Case namespace | Existing `rsa_mg1_v1` identities from `rsa_inventory_v1` |
| Final plan | `sem2plan_f2e51b1c00ddce3deabfcda1` |
| Endpoint-served model ID | `Qwen2.5-32B` |
| Loaded Hugging Face checkpoint | Not exposed by the remote API; TBD |
| Prompt | `sem2_claim_extraction_nonblank_anchor_prompt_v5` |
| Claim schema | `sem2_claims_v1` |
| Structured-output schema | `sem2_nonblank_source_anchor_structured_output_v4` |
| Transport | `structured_outputs_vllm` / `structured_outputs.json` |
| Temperature / output / segment budget | 0 / 4,096 / 2,500 tokens |
| Source decoding | strict UTF-8, then strict CP1252 fallback (`sem2_source_decode_utf8_cp1252_v2`) |
| Canonical review artifact | `results/semantic/current/` |
| Recoverable immutable run | `results/semantic_archive/rsa_sem2_qwen32b_full_v4/final` |

The API `/v1/models` and chat response both reported `Qwen2.5-32B`. This proves the served name, not the underlying checkpoint bytes. The repository proxy template forwards the complete request body, but the running Kaggle proxy and vLLM version are not remotely introspectable through the allow-listed API. `guided_json` accepted a simple probe but did not enforce the full claim schema; `response_format.json_schema` returned HTTP 404. The compatible transport `structured_outputs.json` passed a synthetic preflight requiring one claim with exactly all nine fields before RSA inference.

## Dataset coverage

| Metric | OBSERVED |
|---|---:|
| Selected / processed / succeeded | 100 / 100 / 100 |
| Failed / skipped / pending | 0 / 0 / 0 |
| Skills with claims / zero claims | 92 / 8 |
| Semantic claims | 490 |
| Claims per skill, mean / median / P95 / max | 4.90 / 3.00 / 16.05 / 25 |
| UTF-8 / CP1252 documents | 99 / 1 |
| Successful / failed segments | 102 / 0 |

P95 uses linear interpolation over the 100 case-level claim counts. A valid zero-claim case means the extractor found no explicit supported capability claim; it does not mean the skill lacks that capability.

## Capability distribution

| Category | Claim count | Skill count |
|---|---:|---:|
| FILE_ACCESS | 69 | 34 |
| NETWORK_ACCESS | 19 | 16 |
| PROCESS_EXECUTION | 16 | 12 |
| DYNAMIC_EXECUTION | 0 | 0 |
| DATA_HANDLING | 88 | 28 |
| EXTERNAL_SERVICE | 4 | 4 |
| PERMISSION_SCOPE | 69 | 33 |
| ENVIRONMENT_INTERACTION | 30 | 18 |
| OTHER | 195 | 48 |

`OTHER` is largest (195/490 claims), showing that the current taxonomy/model mapping leaves substantial heterogeneous behavior outside the eight named capability classes. The operationally relevant declared-capability sets cover 34 file-access, 16 network-access, 12 process-execution, and 18 environment-interaction skills. These are declarations, not evidence of runtime execution.

## Modality and polarity

| Dimension | Value | Claims |
|---|---|---:|
| Modality | ASSERTED | 456 |
| Modality | OPTIONAL | 20 |
| Modality | NEGATED | 14 |
| Modality | CONDITIONAL / UNCLEAR | 0 / 0 |
| Polarity | AFFIRMED | 482 |
| Polarity | NEGATED | 8 |

The modality/polarity totals are schema-valid but not a semantic-accuracy result. In particular, 14 `NEGATED` modalities versus 8 `NEGATED` polarities and the absence of `CONDITIONAL`/`UNCLEAR` claims warrant human review. Examples queued by immutable evidence reference include `rsa_3ca2b6866be403c21cc06071:L24-L24`, `rsa_5235e43163cb0da95d1a447e:L13-L16`, and `rsa_d73d62bd71d2c27bb5c6f7ab:L21-L21`.

## LLM inference metrics

| Metric | OBSERVED |
|---|---:|
| Logical extraction segments | 102 |
| Extraction HTTP attempts | 103 |
| Retry attempts | 1 |
| Per-batch capability probes | 10 |
| Final-plan chat-completion attempts including probes | 113 |
| Extraction prompt / completion tokens | 151,180 / 45,503 |
| Probe prompt / completion tokens | 300 / 70 |
| Tracked final-plan prompt / completion tokens | 151,480 / 45,573 |
| Cumulative extraction latency | 2,721.36 s (45 min 21.4 s) |
| Segment latency mean / median / P95 | 26.68 / 16.14 / 82.17 s |
| Final failed/truncated/schema/grounding segments | 0 / 0 / 0 / 0 |

The one retry reason is not separately persisted after the successful transport retry, so timeout-versus-server-error attribution is TBD. A separate synthetic full-contract preflight before plan creation used 469 prompt and 95 completion tokens and 5.75 s; it is compatibility evidence, not an RSA extraction call. Cumulative request latency is reproducible from `extraction_runs.parquet`; it is not an exact wall-clock measurement.

## Data insights and limitations

1. `OTHER` (195 claims across 48 skills), `DATA_HANDLING` (88/28), `FILE_ACCESS` (69/34), and `PERMISSION_SCOPE` (69/33) dominate the extracted declarations.
2. Network, process, file, and environment claims are suitable for candidate comparison with RSA MG2A operations and MG2B flows by shared `case_id`; absence of a semantic claim must not become a contradiction automatically.
3. Eight skills have zero claims, and no dynamic-execution claim was extracted. These are coverage observations, not verified negatives.
4. Exact source spans and excerpt hashes validate grounding integrity, but do not establish that the chosen span is the smallest semantically correct evidence or that extraction is complete.
5. Claims with modality/polarity disagreement, `OTHER`, unexpectedly narrow anchors, or category/action mismatch should receive human review before fusion or detector evaluation.
6. The 490 claims contain no benchmark labels, endpoint material, or credential-like content under the implemented scans. Directory class labels were never included in model document paths or prompts.
7. Validation PASS establishes schema, provenance, hash, span, isolation, and privacy invariants. It does not establish semantic precision, recall, maliciousness, or runtime behavior.

## Canonical Evidence Graph readiness

The semantic set shares the exact dataset tree hash and case namespace with RSA MG2A, MG2B, and IOC. All 60 MG2A case IDs, 42 MG2B case IDs, and 96 IOC case IDs are subsets of the 100 semantic document IDs; no name-based crosswalk is required. The active handoff is `results/semantic/current/reports/semantic_graph_input_contract.json`; the original v1 handoff remains recoverable in `results/semantic_archive/rsa_sem2_qwen32b_full_v4/`. Canonical graph construction remains out of scope.

## Source traceability migration

**OBSERVED (2026-11-18):** the offline backfill verified all 490 claims against the known RSA identity algorithm, complete source-file SHA-256, recorded line range, and excerpt SHA-256. There are 0 ambiguous and 0 unresolved mappings. `results/semantic/current/claims.jsonl` preserves existing claim/case/skill IDs and adds original dataset class, original folder, `benign/.../SKILL.md` or `malicious/.../SKILL.md` path, source checksum, mapping status, and independent pending review fields. Mapping verification proves source identity and byte grounding only; semantic correctness remains pending human review.

