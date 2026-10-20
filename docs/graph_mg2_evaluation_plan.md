# MG2 Evaluation Plan

**Date:** 2026-10-20  
**Status:** PROPOSED protocol; not yet an executed detector-performance study.

## Questions

1. How accurately does MG2A identify cataloged security operations and their static resolution/target status?
2. How accurately does MG2B recover supported source-to-sink dependencies without linking mere co-occurrence?
3. Given an independently approved policy, how accurately does MG2C reproduce an adjudicated policy decision?
4. Where do language constructs, uncertainty states, source, size, and analysis budgets change coverage, errors, runtime, memory, or storage?

These questions concern evidence extraction and policy matching. They do not measure maliciousness detection unless a later, separately defined MG3 experiment uses leakage-safe benchmark labels.

## Evaluation units and gold data

Use harmless, immutable fixtures reviewed independently by two annotators. Freeze fixture bytes, annotations, adjudication notes, schema versions, and SHA-256 values before scoring. Keep development fixtures separate from the final evaluation fixtures.

- MG2A unit: an exact call span plus operation type, resolved symbol, resolution status, target summary class, and analysis status.
- MG2B unit: an ordered source-operation/sink-operation pair within a case/file/scope, with expected `STATICALLY_SUPPORTED`, `POSSIBLE_BUT_UNRESOLVED`, or no emitted edge.
- MG2C unit: operation-policy pair with assessment state, target status, normalized target, and matched rule references.

Annotations must include explicit negative cases: comments/strings, shadowed names, unrelated source/sink co-occurrence, killed definitions, cross-scope and cross-file non-links, and unavailable policy. Record disagreements and report inter-annotator agreement before adjudication.

## Required construct strata

MG2A fixtures should cover direct and aliased imports, `open` modes, `pathlib` methods, nested scopes, shadowing/rebinding, qualified unbound names, dynamic attributes, comments/strings, parse failure, and unsupported non-Python input.

MG2B fixtures should cover direct and multistep assignment, nested expressions, reassignment kills, branches, loops, receiver/unknown-call returns, function boundaries, container/attribute mutation, destructuring, exception paths, missing source/sink, and source/sink co-occurrence without dependency.

MG2C fixtures should cover exact and glob allow rules, lexical path normalization, environment secret rules, process executable matching, URL credential/query removal, approximate network categories, unresolved targets, dynamic execution, default actions, invalid policy schemas, and missing policy.

Unsupported Python constructs remain explicit coverage outcomes. They must never be silently counted as true negatives.

## Metrics

For MG2A, report micro and macro precision/recall/F1 for exact `(span, operation_type)` matches, plus separate accuracy for resolution status and target-status class. Also report per-operation-type results and unsupported/parse-unavailable coverage.

For MG2B, report edge precision/recall/F1 on exact source/sink pairs, status accuracy conditional on a correct pair, false-link rate on negative co-occurrence fixtures, and no-edge recall. Stratify by construct and uncertainty source. Do not count an unsupported fixture as a correct negative.

For MG2C, report assessment-state and target-status accuracy, normalized-target exact match, matched-rule-reference accuracy, and calibration tables by operation type and resolved/unresolved target. Report no-policy behavior separately from policy-bound behavior.

Every table must state unit, numerator, denominator, sample size, filters, schema/catalog/policy version, and 95% bootstrap confidence intervals at fixture level. If a class has zero support, report `not estimable`, not zero.

## Ablations

Run paired ablations while keeping fixture splits fixed:

- MG2A: lexical binding/shadow analysis off; direct-receiver rules off; approximate network categorization excluded.
- MG2B: branch/loop uncertainty merge off; reassignment kill off; unknown-return propagation off; only direct assignments retained.
- MG2C: normalization off; secret-key special handling off; explicit matched rules replaced by default action.

Compare metric deltas with paired fixture-level bootstrap intervals. An ablation that increases recall while inventing unsupported edges must be reported with its precision and false-link effects.

## Benchmark coverage study

On SkillTrustBench, report descriptive coverage only unless call/edge/policy gold annotations are added independently. Required outputs include:

- per-file and per-case eligible/analyzed/unavailable counts;
- operation and status distributions;
- source/sink and flow-status distributions;
- unsupported-construct and budget-exceeded counts;
- policy availability and assessment-state distributions;
- strata by language, source, code size, and leakage-safe split.

Never use benchmark judgments, sources, families, review metadata, or split assignments as MG2 extraction inputs. Keep descriptive benchmark observations distinct from validated extraction accuracy.

## Performance, cost, and reproducibility

Measure wall time, peak resident memory, input/output bytes, rows per second, and bytes per case for each stage and integration. Use at least three warm and three cold-cache runs when feasible and report the environment and variation. Static MG2 makes no external model/API calls, so external inference cost is zero; CPU, memory, and storage costs still require measurement.

Record archive and P1/MG1 hashes, Git commit/dirty state, OS, Python, PyArrow, schema/catalog/policy versions, seed, case selection, budgets, exclusions, failures, and exact commands. Random fixture partitioning, bootstrap resampling, or sampling must use a recorded seed. Builders themselves are deterministic and use no random sampling.

## Acceptance gates before MG3

- All schema, provenance, endpoint, uniqueness, case-isolation, leakage, and tamper checks pass.
- Synthetic gold metrics and confidence intervals are published; acceptance thresholds remain **TBD pending supervisor approval**.
- Unsupported and unavailable rates are reported separately and reviewed.
- No MG2 artifact contains benchmark malicious labels or a predicted risk edge.
- The `mg3_input_interface_v1` hash contract validates against the exact upstream artifacts.
- Any policy-bound benchmark experiment has documented authorization and task-policy provenance.

## Current evidence

**OBSERVED:** 79/79 repository tests pass, including reviewed harmless scenario assertions for MG2A, MG2B, MG2C, and Checkpoint D. The 10-case integration pilot validates with 27 operations, 0 flow candidates, 27 no-policy unresolved assessments, 203 unsupported-construct occurrences, and no cross-case or duplicate delta IDs.

**TBD:** independently adjudicated holdout fixtures, precision/recall/F1 and confidence intervals, repeated performance runs, full-corpus coverage, approved policy-bound benchmark evaluation, and supervisor-approved acceptance thresholds.
