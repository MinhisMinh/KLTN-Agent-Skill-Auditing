# File Evidence Report: scripts/energy.py

- case_id: `rsa_71a52005cb6c4b69aa2f8721`
- relative_path: `scripts/energy.py`
- language: `python`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_NO_FLOW_FOUND`

## Grounded assessment

MG1 status parsed; 2 operation candidate(s) and 0 flow candidate(s). No emitted dependency was found; this does not prove absence of runtime behavior.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 69 | 29 | 31 | 17 | 15 | 5 |

## Actions

| case_id | relative_path | language_id | operation_id | operation_type | source_ast_entity_id | callsite_id | syntactic_symbol | resolved_api_symbol | catalog_rule_id | resolution_status | analysis_status | uncertainty_flags | line_start | line_end | column_start | column_end | evidence_ref | argument_count | target_count | target_types | value_resolution_summary | associated_flow_count | used_as_source_count | used_as_sink_count | statically_supported_flow_count | unresolved_flow_count | flow_ids | analysis_limitations | grounded_assessment | cannot_conclude |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rsa_71a52005cb6c4b69aa2f8721 | scripts/energy.py | python | 4041a11a2a39cefd2fb2d9b8e5e5fe77c98a3bea7f07ceb58bf7e414639b145f | FILE_READ | 48b78c9268b7b82c1ce88fa07a35eb53a78821e34756884b1306985bde581eb3 | 6f6ccaee19f47dc0927942a8589d3b23a4462cfe039b6f4b216b274b056f73f1 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 23 | 23 | 21 | 67 | file-sha256:8297adf42983c69acbbf5ca671fc5c5a4a4b841ba491175917f9b55ad52bf80d:L23-L23 | 3 | 3 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:2;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_READ candidate classified from a catalogued call, command, or redirection. MG1 AST entity 48b78c9268b7b82c1ce88fa07a35eb53a78821e34756884b1306985bde581eb3 and callsite 6f6ccaee19f47dc0927942a8589d3b23a4462cfe039b6f4b216b274b056f73f1 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 3 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |
| rsa_71a52005cb6c4b69aa2f8721 | scripts/energy.py | python | f8cfd862b289b4b72ea6e30845d276a4f3251216a3e840e72e412c9c896daaa3 | FILE_WRITE | da70118b702f39469d4cd99beea69f8993dbbdcd33b47cbec001e7c2bf972d55 | 892bfe038c54e4aa986807b5721f34d6f635eb999a419bdb591dc02b812ee3f0 | open | builtins.open | PYTHON_V1::builtins.open | RESOLVED | STATICALLY_RESOLVED | NONE | 42 | 42 | 13 | 59 | file-sha256:8297adf42983c69acbbf5ca671fc5c5a4a4b841ba491175917f9b55ad52bf80d:L42-L42 | 3 | 3 | FILE_PATH;VARIABLE_REFERENCE | LITERAL:2;VARIABLE:1 | 0 | 0 | 0 | 0 | 0 | NONE | NONE | FILE_WRITE candidate classified from a catalogued call, command, or redirection. MG1 AST entity da70118b702f39469d4cd99beea69f8993dbbdcd33b47cbec001e7c2bf972d55 and callsite 892bfe038c54e4aa986807b5721f34d6f635eb999a419bdb591dc02b812ee3f0 support the classification; the syntactic symbol is open and the resolved API symbol is builtins.open. Analysis status is STATICALLY_RESOLVED. 3 sanitized target fact(s) are linked. No emitted MG2B flow references this action. | No runtime execution, intent, successful access/transfer, sensitivity, maliciousness, or policy violation is established. |

## Flows

_No rows._

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.