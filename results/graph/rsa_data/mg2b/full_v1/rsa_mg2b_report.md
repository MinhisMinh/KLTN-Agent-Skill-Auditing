# RSA Full MG2B Conservative Static Dataflow

**Status:** OBSERVED for the input hashes in `rsa_mg2b_manifest.json`.

Flow candidates are conservative static relationships, not confirmed execution, exfiltration, remote-code execution, maliciousness, or safety judgments.

## Coverage

- Skills: 100
- Files: 375
- Eligible source operations: 737
- Eligible sink operations: 548
- Files containing both a source and sink: 58
- Flow candidates: 343
- STATICALLY_SUPPORTED: 22
- POSSIBLE_BUT_UNRESOLVED: 321

## Source-to-sink pairs

- `ENV_READ->PROCESS_EXEC`: 135
- `ENV_READ->NETWORK_SEND`: 81
- `NETWORK_RECEIVE->FILE_WRITE`: 75
- `ENV_READ->FILE_WRITE`: 34
- `FILE_READ->FILE_WRITE`: 16
- `NETWORK_RECEIVE->NETWORK_SEND`: 1
- `FILE_READ->NETWORK_SEND`: 1

## Flow kinds

- `LOCAL_DEF_USE`: 235
- `SHELL_REDIRECTION`: 108

## Coverage outcomes

- `UNSUPPORTED_LANGUAGE_OR_FILE`: 291 files
- `ANALYZED_WITH_FLOW`: 50 files
- `NO_ELIGIBLE_SOURCE_SINK_PAIR`: 24 files
- `ANALYZED_NO_FLOW_FOUND`: 8 files
- `PARSE_ERROR`: 2 files

## Evidence quality and hypotheses

- 250 flows depend on an unresolved `SHELL_VARIABLE_EXPANSION` source; these do not establish environment-secret access.
- 83 flows end at `NETWORK_SEND`; none establishes successful transfer or exfiltration.
- `NETWORK_RECEIVE->PROCESS_EXEC` supported propagation paths: 0; co-occurrence is not counted.
- The supported redirection flows establish a bounded syntactic propagation relation only; endpoint execution and transfer success remain unevaluated.

## Highest-frequency limitations

- `source_operation_unresolved`: 318
- `sink_operation_unresolved`: 218
- `special_or_positional_parameter_origin`: 160
- `sink_operation_category_approximate`: 124
- `shell_command_output_semantics_unresolved`: 68
- `unsupported_shell_expansion:concatenation`: 52
- `source_operation_category_approximate`: 24
- `exception_path`: 1
- `unknown_function_return`: 1

## Interpretation boundaries

- Co-occurrence alone never creates a flow.
- Unresolved MG2A endpoints cannot produce a STATICALLY_SUPPORTED flow.
- Shell variable expansion remains uncertain and is not a confirmed secret/environment access.
- NETWORK_SEND is not confirmed exfiltration; NETWORK_RECEIVE to PROCESS_EXEC is not automatically remote-code execution.
- Missing flows and unsupported files do not establish safety.
- Labels are joined only in a separate descriptive EDA artifact after extraction.

## Remaining gaps

- No interprocedural, cross-file, promise/callback, whole-program, runtime, policy, taxonomy, or Risk Auditor inference is performed.
- Precision, recall, F1, candidate recall, and vulnerability prevalence are NOT EVALUATED without independently reviewed flow ground truth.
