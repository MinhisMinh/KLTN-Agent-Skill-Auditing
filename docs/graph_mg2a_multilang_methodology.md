# MG2A Multilingual Security Operation Extraction v2

**Date:** 2026-10-23  
**Status:** Versioned implementation, four-language integration trial, Full execution, and independent Full validation complete.

## Observed Full run

**OBSERVED (2026-10-23):** `results/graph/mg2a_multilang_full_v2/` independently validates as `valid`. From 4,918 eligible Shell/JS/TS files, 4,817 were parsed/analyzed, 3,962 had at least one candidate, and 101 parse failures were retained explicitly (70 Shell, 19 JavaScript, 12 TypeScript). The 349,625 callsite denominator contains 185,487 catalogued and 164,138 not-catalogued callsites.

The non-Python delta has 186,077 candidates: 184,532 Shell, 1,449 JavaScript, and 96 TypeScript. Operation counts are 111,302 `ENV_READ`, 33,462 `PROCESS_EXEC`, 16,986 `FILE_WRITE`, 16,779 `DYNAMIC_EXEC`, 5,279 `FILE_READ`, 1,333 `NETWORK_RECEIVE`, and 936 `NETWORK_SEND`. Resolution counts are 1,277 `RESOLVED_IMPORT`, 186 `RESOLVED_GLOBAL`, 55,786 `SYNTACTIC_LITERAL`, 82 `SHADOWED`, 17,453 `UNRESOLVED_DYNAMIC`, and 111,293 `UNSUPPORTED_RESOLUTION`; 162,027 candidates are `POSSIBLE_BUT_UNRESOLVED`. The dominant 111,293 unsupported rows are Shell variable expansions and do not claim secret sensitivity or even that a shell variable was exported from the process environment.

The delta covers 2,168 cases; 1,676 cases contain unresolved candidates, while 3,164 cases lack supported non-Python operation analysis. Validation found zero invalid operations/nodes/edges, duplicate IDs, orphan endpoints, cross-case edges, or forbidden fields. The deterministic review queue has 159 unannotated rows across Python, Shell, JavaScript, and TypeScript. Build runtime was 195.54 seconds; peak memory was not instrumented.

Python v1 remains authoritative with 13,564 operations. V2 contains zero Python operations, has zero cross-version ID duplicates/conflicts, and yields 199,641 unique operations under the documented merge contract. These are coverage observations, not precision, recall, risk, or behavior measurements.

## Scope and scientific boundary

MG2A multilingual converts validated MG1-v2.1 syntax/callsite evidence into non-Python security-operation candidates for Shell, JavaScript, and TypeScript. Python operations remain authoritative in validated `mg2a_operations_v1`; the multilingual artifact is an explicit non-Python delta.

An operation candidate describes a possible static capability. It does not establish execution, success, intent, authorization, exfiltration, received data, source-to-sink flow, policy conflict, maliciousness, or risk. Zero candidates does not mean a Skill is safe.

## Input gate

The builder first runs the independent MG1 multilingual validator and MG2A-v1 validator. It checks schemas, validation state, output/source hashes, AST/callsite joins, spans, case/file identity, cross-case edges, and prohibited metadata. Incomplete or incompatible inputs are rejected; the 10-case trial is never substituted for Full.

## Python compatibility strategy

`mg2a_full_v1` remains the sole Python operation table. V2 emits only `shell`, `javascript`, and `typescript` rows. The merge contract records both input hashes and uses semantic mapping keys `(case_id, relative_path, exact span, operation_type, normalized catalog identity)` for future comparisons. It reports v1 count, non-Python delta count, ID collisions, conflicts, unmatched v1 rows, and final combined unique count. It never concatenates a second Python extraction.

## Resolution model

Resolution statuses are:

- `RESOLVED_IMPORT`: exact ESM/CommonJS module binding supports the canonical API.
- `RESOLVED_GLOBAL`: an unshadowed supported JS global is identified.
- `SYNTACTIC_LITERAL`: a literal Shell command or redirection operator is present; runtime command identity is still limited.
- `SHADOWED`: a lexical declaration, parameter, or Shell function shadows security-API spelling.
- `UNBOUND_NAME`: no supporting binding was found.
- `UNRESOLVED_DYNAMIC`: computed/dynamic callee or command name.
- `UNSUPPORTED_RESOLUTION`: syntax exists but the required semantic distinction is unsupported.

Analysis statuses are `STATICALLY_RESOLVED`, `APPROXIMATE_CATEGORY`, and `POSSIBLE_BUT_UNRESOLVED`. Every operation retains sorted uncertainty flags.

`NOT_CATALOGUED` is a callsite disposition, not an operation-resolution claim: no operation row is invented for it. File/language coverage records catalogued and not-catalogued callsite denominators explicitly.

## Shell rules

Builtins are excluded from external-process rules. The bounded literal target of `command`, `env`, and `nohup` wrappers is interpreted separately; `command -v/-V` remains a query rather than execution. File commands and redirections preserve read/write direction where syntax supports it; here-documents and here-strings are inline data and are not invented as file reads. Shell functions shadow same-named utilities. Dynamic command names remain unresolved. Unknown literal non-builtin commands are possible `PROCESS_EXEC` candidates with alias/runtime uncertainty.

`wget` is an approximate receive candidate. `curl` direction uses bounded option flags; ambiguous method flags produce explicit send/receive possibilities with `NETWORK_DIRECTION_UNRESOLVED`. `nc`, `ncat`, `socat`, `scp`, and `sftp` remain direction-ambiguous. `ssh` is represented as remote-session process execution without inventing data transfer. Variable expansion is a possible `ENV_READ` with unknown shell/environment scope and no sensitivity claim. `eval`, `source`, interpreter `-c`, and command substitution retain dynamic-execution uncertainty.

## JavaScript and TypeScript rules

Exact module bindings support Node `fs`, `fs/promises`, `child_process`, `http`, and `https` APIs, plus imported Axios methods. ESM defaults/namespaces/named aliases and CommonJS whole-module/destructured bindings are supported. Type-only imports are ignored. Function parameters, declarations, and local assignments conservatively shadow imports/globals.

Supported globals include `fetch`, dotted or string-literal-indexed `process.env`, `eval`, `Function`, and syntactic `XMLHttpRequest`. Network categories remain approximate. Arbitrary `.get()`, `.post()`, `.put()`, `.patch()`, dynamic member access, a local object named `fs`, and a user function named `exec` are not resolved security APIs. Type-only bindings are excluded, and assignments conservatively shadow imported identities. Dynamic `import()` is not classified as arbitrary code execution.

## Outputs and validation

The delta contains `operations.parquet`, compact Operation nodes, and `AST_REPRESENTS_OPERATION` edges. Coverage is exported by file, language/extension, case, operation type, resolution, analysis status, catalog rule, source parser, and parse status. A deterministic stratified review queue contains Python-v1 and non-Python candidates with empty human fields. No precision/recall/F1 is reported without real reviews.

Validators enforce exact schemas/hashes, unique IDs, valid source spans, catalog/status enums, callsite/AST joins, one operation edge per operation, no orphan or cross-case endpoints, no labels/source/family/split/reviewer fields, and no behavioral/dataflow/risk claims.

## Commands

```bash
python -m auditor.graph build-mg2a-multilang \
  --mg1-multilang-dir results/graph/mg1_multilang_full_v2_1 \
  --mg2a-v1-dir results/graph/mg2a_full_v1 \
  --output-dir results/graph/mg2a_multilang_full_v2

python -m auditor.graph validate-mg2a-multilang \
  --mg2a-dir results/graph/mg2a_multilang_full_v2 \
  --mg1-multilang-dir results/graph/mg1_multilang_full_v2_1 \
  --mg2a-v1-dir results/graph/mg2a_full_v1
```

The same commands work in Git Bash using `/` paths. No MG2B, MG2C, MG3, MG4, or MG5 artifact is regenerated by these commands.
