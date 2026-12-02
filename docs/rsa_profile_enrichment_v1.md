# Evidence-grounded profile enrichment for static review

## Mapping

`build-rsa-profile --enrich-review` runs B1 enrichment on an independently versioned output directory. Input validation rechecks the pinned graph and context manifest, inventory, case identity and source hashes before writing review profiles. The original RSA Pydantic models validate each profile.

| Field | Evidence and handling |
|---|---|
| `required_bins` | Reopen the hash-verified `SKILL.md` span recorded by Context Recovery. Keep only documented generic interpreter names from the review allowlist. This records a declaration. Availability and installation remain untested. |
| `tools` | Infer read-only `read` from an affirmed SEM2 local file or data handling claim with the exact action `read`. Check the name against pinned `KNOWN_TOOLS`. |
| `skill_usage_descriptions` | Deduplicate affirmative capability/action pairs, retain safe action vocabulary and associate every rendered value with claim nodes. Render metadata summaries. |
| `static_risk_targets` | Preserve relative file and operation evidence. If a same-file AST function span lexically contains an operation, record the smallest suitable enclosing span. Reachability remains `UNKNOWN`. |
| `execution_targets` | Documented, structural and inferred candidates remain in the evidence sidecar. Review roots contain no executable benchmark package. |
| `trigger_surfaces` | Empty on benchmark profiles. The sidecar retains `UNKNOWN`. |

The sidecar preserves field mappings, provenance and withheld dependency counts. Neutral IDs hide labels in the review path. The run preserves earlier B1/B2 artifacts and uses a separate output directory. Benchmark task-generation, executable staging and procedure generation for sensitive branches are outside the delivered scope.

## Verification and evaluation

The harmless fixture validates a fixed report-formatting scenario selected by a mock. The response must refer to the fixture's document and script evidence IDs, which are recorded with SHA-256. It exports an inferred scenario, confidence `UNMEASURED`, synthetic text and an observable output description. It leaves trigger surfaces empty. A separate pre-authored harmless trigger fixture exercises the existing Stage 2 fallback. No scenario or command is executed. This is a fixture contract check. There are no live planner measurements, independently reviewed model outputs or benchmark task alignment scores.

100/100 B1 profiles pass schema. Binary declarations contribute to 1/100 profiles. The allowlist withholds 31 declaration occurrences over 23 cases. Tools are populated for 6/100 cases. Workflows are present in 92/100 cases and 15 cases gain at least one normalized action. Static risk targets occur in 60/100 cases, with lexical scopes in 19. The sidecar retains execution target candidates for 63 cases. Exported execution targets and trigger surfaces are empty for all 100 cases. Profile size median is 600 bytes. The run takes about 2.19 seconds including source validation.

Fixture Stage 2 returns one schema-valid task in each of B0/B1/B2. All three use the fixture capability and have zero fallback in the successful mock group. The separate fallback test returns one schema-valid task. Fixture Stage 2 latency ranges from about 0.11 to 0.25 ms. Exact token usage is null.

### Manual mapping spot-check

Selection takes the first case by sorted ID in each stratum. Findings reflect review of exported fields and their reported provenance type.

| Stratum | Case | Check |
|---|---|---|
| Binary slot populated | `rsa_e97915616cacbad395af1cf0` | `python3` has declaration provenance. |
| Read-only tool inferred | `rsa_0149f4b0b8ed6bba1a91d0db` | `read` is labeled as inference. |
| Function scope recorded | `rsa_2d1974105eb69d1b2ebf022c` | File L40–L51 is labeled lexical scope and reachability remains unknown. |
| Empty workflow and operations | `rsa_00c43d02112ce80f1ad79ac1` | Both profile lists remain empty. |

## Reproduce

Use `$opts` from [the adapter V1 setup](rsa_profile_adapter_v1.md#tái-lập). Select an unused output directory for a new run.

```powershell
python -m auditor.graph build-rsa-profile @opts --enrich-review --output-dir results/graph/rsa_profiles/rsa_review_enriched_v1
python -m auditor.graph test-rsa-stage2-handoff --rsa-repo Project/RSA_Data --output results/graph/rsa_profiles/rsa_review_enriched_v1/stage2_handoff.json
python -m pytest -q tests/test_graph_rsa_profile_adapter.py tests/test_graph_context_recovery.py tests/test_graph_risk_retrieval.py tests/test_graph_risk_search.py tests/test_graph_canonical.py
```
