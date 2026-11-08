# RSA Static Evidence Error and Quality Analysis

**VERIFIED:** all MG1/MG2A/MG2B inputs independently validate and share one dataset tree hash.

## MG1

- Parser errors: 2 / 375 files.
- Argument facts: 3,530; target facts: 1,099; bindings: 2,857; references: 253.
- Missing argument/target evidence is explicit and is not converted to a resolved value.

## MG2A

- Unresolved operations: 1,044 / 1,285.
- Unresolved Shell variable-expansion candidates: 629.
- Shadowed operation candidates: 0.
- Network direction and command identity uncertainty remain catalog/status evidence, not runtime claims.

## MG2B

- Supported/unresolved flows: 22 / 321.
- Reassignment and unrelated source/sink controls are covered by regression tests; no flow is created from co-occurrence alone.
- Alias, heap/property, callbacks/promises, interprocedural, cross-file, and runtime propagation remain incomplete.

## Evaluation boundary

Precision, recall, F1, candidate recall, vulnerability prevalence, runtime success, and maliciousness are NOT EVALUATED without independent review ground truth.
