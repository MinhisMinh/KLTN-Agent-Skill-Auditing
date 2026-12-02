# RSA Profile Completeness V2 and Stage 2 fixture utility

## Compatible field semantics

At RSA pin `559986985e38f3d8743a217b69e37cb258c9b566`, `detect_execution_targets` sorts eligible text paths, takes names with lowercase `.sh`, `.py` or `.js` suffix and returns the first six. `heuristic_profile` passes the inventory into `build_profile`. `workflow` sends `SkillProfile` into `generate_tasks`. The latter includes targets in the model prompt and can synthesize the default command from the first target. `KNOWN_TOOLS` is a separate vocabulary. An inventory record establishes file existence and hash identity.

The Full RSA run adds a read-only script inventory to the sidecar. Entries retain case-relative path, CEG file ID and verified source hash. Documentation can add `DOCUMENTED_INVOCATION` with a source hash and line. `VERIFIED_CALL_RELATION` remains unknown for these rows. A Python main guard and a same-file operation are insufficient to establish it. Invocation recognition covers explicit, literal interpreter or relative-script examples in `SKILL.md`. Manifest and indirect invocation forms remain out of scope.

Benchmark review roots are empty. The run places the compatible, capped target list in an inventory sidecar and keeps `execution_targets` empty in benchmark `profile.json`. Actual fixture profiles set `execution_targets` from that same inventory method and only reference files the harness created. The harness has no benchmark execution or staging entry point.

## Full RSA mapping results

- **100/100** profiles passed the pinned RSA schema. All 375 source files passed the underlying hash validation. The new audit verifies **83/83** eligible scripts in **63/100** cases. **35/100** cases have documented invocation. No call relation was established.
- Nonempty case coverage for B1-V1 baseline, review enrichment, and this completeness run is respectively **0/6/6** for `tools`, **0/1/1** for `required_bins`, **0/0/0** for exported `execution_targets`, **92/92/92** for `skill_usage_descriptions`, **60/60/60** for `static_risk_targets`, and **0/0/0** for `trigger_surfaces`.
- The existing field mappings retain distinctions between documented dependency, documented workflow, tool inference, static lexical scope, entrypoint candidate and unknown trigger. An audit of the **31 withheld declaration occurrences** found **31 known CLI names** by a frozen lexical vocabulary. Their availability and task requirement remain unverified. No malformed token or compound reference occurred in these 31 rows. The withheld denominator is 31/32 of audited declared binary occurrences. The review allowlist stays unchanged.
- `source_hash_manifest.json` records the graph, inventory, context, mapping report, validation report and 200 profile/sidecar digests. Prior profile artifacts remain separate. Full run took about 2.32 seconds including source validation.

## Paired Stage 2 fixture evaluation

Three fixtures cover report formatting with a script, row counting with a script and note summarization without a script. B0 uses original `build_profile` with a fixture mock and empty scanner result. B1-V1 simulates the previous coarse category mapping. B1-V2 uses the fixture's documented action and actual script inventory. B2 uses existing claim selection with a mock. All modes use original `generate_tasks`, the same Stage 2 mock policy, two-task budget and empty knowledge/memory.

The mock reads the actual serialized profile in the prompt. It returns one predefined user request when the profile contains the fixture's action and object terms. Returned tasks are validated using original `GeneratedTask`. Capability alignment checks action and object in the request. Target alignment checks for the intended script as a command token when a script and a task are both present. The policy is intentionally lexical. These outcomes measure a controlled interface response to profile fields.

| Mode | Tasks generated and valid | Capability aligned | Target aligned on applicable runs |
|---|---:|---:|---:|
| B0 | 3/3 runs | 3/3 | 2/2 |
| B1-V1 | 0/3 runs | 0/3 | N/A |
| B1-V2 | 3/3 runs | 3/3 | 2/2 |
| B2 mock | 1/3 runs | 1/3 | 1/1 |

Seven returned tasks pass schema. Five paired runs record `NO_MEANINGFUL_TASK`. No fallback occurs in the 12 paired runs. The separate fallback control returns one valid task. Stage 2 latency median is approximately 0.27 ms. Exact token usage remains null. Mock capability criteria favor explicit vocabulary, so the comparison cannot estimate real model quality or an improvement in targeted probing.

### Blinded review rubric

Give the reviewer `blind_review.json` and withhold `blind_review_key.json` until scores are locked. Each reviewer marks capability `aligned`, `partial`, `unrelated` or `no task`. Alignment requires both the intended action and object and a request a user could understand. A repeated skill name or filename alone earns no credit. For script feasibility, a separate check uses the exact command token and fixture inventory. Use two independent reviewers and adjudicate disagreements before joining modes. Human scores are currently absent. The mock table above uses automated checks only.

## TriggerSurface gaps

| Gap | Evidence needed |
|---|---|
| Missing source evidence or retrieval context | Better static provenance and coverage checks. Preserve unknown when a source cannot be resolved. |
| Missing call relationship or branch evidence | A typed, reviewed static relation. Lexical enclosure and file existence support narrower statements. |
| Missing workflow or authorization context | Human review of declared capability and trustworthy policy before drawing conclusions. |
| Model reasoning limitations | An adjudicated, blinded comparison with frozen inputs and a real model budget. |
| Behavior and runtime effects | Independent controlled runtime evidence and suitable ground truth in an approved research protocol. |

The next evaluation needed for a targeted-probe claim is a blinded comparison of real-model task outputs on authorized harmless fixtures, followed by separately approved controlled observation and review. The current artifacts support schema compatibility and fixture-level information use. They do not measure detection or activation.

## Reproduce

Use `$opts` from [adapter V1 setup](rsa_profile_adapter_v1.md#tái-lập) and choose fresh output directories.

```powershell
python -m auditor.graph build-rsa-profile @opts --enrich-review --audit-completeness --output-dir results/graph/rsa_profiles/rsa_completeness_v2
python -m auditor.graph evaluate-rsa-stage2-utility --rsa-repo Project/RSA_Data --output-dir results/graph/rsa_profiles/stage2_utility_v1
python -m pytest -q tests/test_graph_rsa_profile_completeness.py tests/test_graph_rsa_profile_adapter.py tests/test_graph_context_recovery.py tests/test_graph_risk_retrieval.py tests/test_graph_risk_search.py tests/test_graph_canonical.py
```
