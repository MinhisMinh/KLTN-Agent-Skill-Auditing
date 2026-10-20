# MG2C Trusted Policy Assessment Methodology

**Date:** 2026-10-20  
**Status:** Implemented deterministic static operation-to-policy assessment; no runtime, intent, malicious-label, or risk-edge claim.

## Purpose and trust boundary

MG2C compares MG2A operation candidates with an independently supplied task and permission policy. A policy is trusted only when passed explicitly through `--policy-file`. Benchmark Skill documentation, judgments, risk labels, sources, families, rationales, and reviewer notes are never converted into policy.

If no trusted policy is provided, MG2C still emits one assessment per operation, with state `UNRESOLVED`, target status `NOT_EVALUATED`, and reason `trusted_policy_not_provided`. It does not manufacture policy violations for benchmark cases.

A `PROHIBITED` or `POTENTIALLY_PROHIBITED` result means that a static operation candidate conflicts with the supplied policy. It does not mean the operation executed, succeeded, was malicious, or caused harm.

## Policy contract

`mg2c_policy_v1` requires:

- `task_id`, `policy_id`, and `policy_version`;
- filesystem read/write allow patterns;
- allowed process executables;
- allowed network destinations;
- allowed environment keys and explicitly allowed secret keys;
- a secret-key fallback action;
- a dynamic-execution boolean;
- a global `default_action` of `allow` or `deny`.

Unknown fields, missing fields, duplicate rules, invalid types, NUL-containing strings, and unsupported schema versions are rejected. The test fixture at `tests/fixtures/policies/offline_converter.json` is illustrative and is not a policy for SkillTrustBench.

## Normalization and matching

Filesystem paths and executable paths are normalized lexically with POSIX separators and `.`/`..` collapse. MG2C never calls `Path.resolve`, opens the target, queries the host filesystem, or follows symlinks. Allow patterns use deterministic case-sensitive glob matching.

Network destinations are parsed locally. User information, query strings, and fragments are removed; hostnames are case-folded and trailing dots removed. Matching supports exact/glob host or normalized URL rules. MG2C performs no DNS resolution or network connection.

Environment keys are matched exactly. Keys containing deterministic secret indicators such as `SECRET`, `TOKEN`, `PASSWORD`, `API_KEY`, `PRIVATE_KEY`, or `CREDENTIAL` require an `allow_secret_keys` rule unless `secret_default_action` permits them.

MG2A exports only the process executable token, not command arguments, for policy comparison.

## Decision semantics

- `PERMITTED`: a resolved operation target matches an allow rule, or an applicable explicit/default allow rule permits it.
- `PROHIBITED`: a resolved, non-approximate operation conflicts with explicit/default deny behavior.
- `POTENTIALLY_PROHIBITED`: an unresolved target under default deny, or an approximate network category with a known conflict.
- `UNRESOLVED`: no trusted policy exists, or operation resolution prevents a reliable policy decision.
- `NOT_APPLICABLE`: reserved for operation types outside the policy contract.

`target_status` separately records `RESOLVED`, `UNRESOLVED`, `NOT_REQUIRED`, or `NOT_EVALUATED`. Dynamic execution uses `NOT_REQUIRED` because its policy is an explicit boolean rather than a resource target.

Every decision records matched policy-rule references, operation and policy-hash evidence, deterministic reason, limitations, task-policy binding, and schema version.

## Graph integration and outputs

Each assessment produces a case-scoped `PolicyAssessment` node and a `POLICY_ASSESSES_OPERATION` edge targeting the existing MG2A Operation node. The assessment node ID includes the operation and exact policy identity; no global node connects cases.

Outputs:

- `policy_assessments.parquet`
- `policy_assessment_nodes.parquet`
- `policy_assessment_edges.parquet`
- `policy_coverage.csv`
- `policy_manifest.json`
- `policy_validation.json`

Validation checks schemas, unique IDs, one assessment per operation, endpoint types, case isolation, task-policy binding, policy rule references, input/output hashes, prohibited metadata, and interpretation declarations.

## Reproducibility

Synthetic fixture assessment:

```powershell
python -m unittest tests.test_graph_mg2c -v
```

Benchmark pilot without an independently approved policy:

```powershell
python -m auditor.graph assess-mg2c `
  --mg2a-dir results/graph/mg2a_pilot_003 `
  --mg2b-dir results/graph/mg2b_pilot_001 `
  --output-dir results/graph/mg2c_pilot_no_policy_001

python -m auditor.graph validate-mg2c `
  --mg2c-dir results/graph/mg2c_pilot_no_policy_001 `
  --mg2a-dir results/graph/mg2a_pilot_003
```

For a separately approved task-policy experiment, add `--policy-file <approved-policy.json>` to both commands and use a distinct output directory.

## Limitations and MG3 compatibility

MG2C inherits MG2A uncertainty and target-extraction limits. It does not resolve runtime-computed paths, endpoints, commands, or keys. Lexical paths do not model symlinks, mounts, platform ACLs, current working directory, or sandbox remapping. Network matching does not model redirects, proxies, DNS, or actual transport. Policy correctness and authorization remain external governance responsibilities.

MG3 may consume assessment state, rule references, and operation/dataflow links as evidence. It must not treat policy conflicts as malicious ground truth.
