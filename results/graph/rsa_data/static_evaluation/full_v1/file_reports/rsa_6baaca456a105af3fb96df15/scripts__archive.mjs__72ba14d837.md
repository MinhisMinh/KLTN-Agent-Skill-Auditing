# File Evidence Report: _scripts/archive.mjs

- case_id: `rsa_6baaca456a105af3fb96df15`
- relative_path: `_scripts/archive.mjs`
- language: `javascript`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 8 operation candidate(s) and 1 flow candidate(s). 1 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 285 | 85 | 173 | 51 | 112 | 5 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 429833306a4fa5ee162162c364b2e23f07112c7d411469f9b201ccbc2fbf6c9b | PROCESS_EXEC | JS_CHILD_PROCESS_EXECSYNC | STATICALLY_RESOLVED | NONE | 0 |
| 5760b2387c297a9ad59c4fe3da2ec0029186ccb9128f5cc4402303c32a7b826b | FILE_READ | JS_FS_READFILESYNC | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |
| 5d056c4674030d133286ead2433a32da37476f3f371fc50b3f2d57944751606f | FILE_WRITE | JS_FS_WRITEFILESYNC | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 1 |
| 6713500c1c039e1d0309ca5ebde91cd53ee893b5ec81cedbd0a34313c6979afd | PROCESS_EXEC | JS_CHILD_PROCESS_EXECSYNC | STATICALLY_RESOLVED | NONE | 0 |
| 67edbebccdd872185f3beb02019735975745f859d06c7fd9c0805f7bff32c0d6 | FILE_READ | JS_FS_READFILESYNC | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 1 |
| c788df86f499cf1936080e9db75b9a1f2f8214d44b838f393869a011e1905bee | PROCESS_EXEC | JS_CHILD_PROCESS_EXECSYNC | STATICALLY_RESOLVED | VARIABLE_REFERENCE | 0 |
| d323bb575d46afe70bba3c02f607c7586dfb94de9a520cba75f300a882869d16 | PROCESS_EXEC | JS_CHILD_PROCESS_EXECSYNC | STATICALLY_RESOLVED | NONE | 0 |
| d7d8ac132929a3fa29dd2f2c960fe77fda5104345b269de25457e2f407058074 | FILE_WRITE | JS_FS_WRITEFILESYNC | STATICALLY_RESOLVED | FILE_PATH;VARIABLE_REFERENCE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| bf452e19ed298f233170b9b39ebce2e205948340a40ead566f9d970857f1e4e5 | FILE_READ | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 4 | ["exception_path","unknown_function_return"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.