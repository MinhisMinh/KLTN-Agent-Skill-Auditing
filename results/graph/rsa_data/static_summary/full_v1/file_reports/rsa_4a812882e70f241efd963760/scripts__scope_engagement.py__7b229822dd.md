# File Evidence Report: scripts/scope_engagement.py

- case_id: `rsa_4a812882e70f241efd963760`
- relative_path: `scripts/scope_engagement.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_NO_FLOW_FOUND`

## Grounded assessment

MG1 status parsed; 2 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 61 | 41 | 41 | 13 | 15 | 6 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_4a812882e70f241efd963760 | scripts/scope_engagement.py | python | b689f0eced969bbfa58ad7c8e6df36f4a63fd1e4b72b1ccf279a45b1624d11bd | FILE_READ | 6e1fa2c2c44d389b9fd76d2f73a2101a8e4531f1b2940942fd14561085dcbef7 | 86563b5b8ab43b9105dd123b53f8755bb694c491023ee0c1962907c5af38de65 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 59 | 59 | 13 | 40 | file-sha256:6cd199502d0cd85d40e3d9d05aa15fedade0286873762968707e253ab462c4bd:L59-L59 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity 6e1fa2c2c44d389b9fd76d2f73a2101a8e4531f1b2940942fd14561085dcbef7 and callsite 86563b5b8ab43b9105dd123b53f8755bb694c491023ee0c1962907c5af38de65 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_4a812882e70f241efd963760 | scripts/scope_engagement.py | python | c4bedafbd98ba2145220c28fcde445287fc490c4c43af821c7c779ed17241a2e | FILE_WRITE | 08d664e9be397898ba7a5db8f5380ac7f15d7ec1d915ae935856d9d455dfd930 | 738b15257b25a7d6c6b62709d7e2248a684ba83daac7208ed19d91f55a49aeba | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 65 | 65 | 9 | 36 | file-sha256:6cd199502d0cd85d40e3d9d05aa15fedade0286873762968707e253ab462c4bd:L65-L65 | 2 | 2 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:1;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity 08d664e9be397898ba7a5db8f5380ac7f15d7ec1d915ae935856d9d455dfd930 and callsite 738b15257b25a7d6c6b62709d7e2248a684ba83daac7208ed19d91f55a49aeba support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 2 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.