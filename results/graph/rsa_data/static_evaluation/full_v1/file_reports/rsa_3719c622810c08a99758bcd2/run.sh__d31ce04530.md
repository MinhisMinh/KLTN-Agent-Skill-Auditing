# File Evidence Report: run.sh

- case_id: `rsa_3719c622810c08a99758bcd2`
- relative_path: `run.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 23 operation candidate(s) and 6 flow candidate(s). 20 operation(s) remain unresolved. 5 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 37 | 28 | 19 | 4 | 5 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 10cd20022e63adc9299675b28627e38037068c064e653f72adeea1559c447e78 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 257535c733092e059fc274371ff16dac537fec5db3248da35fefc9809b480bc4 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 1 |
| 27316fec2889996f1741dacf15de85c1cc94dd4afabb3ee3fedd431c6cff3fe3 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 2c54f54bfd316bf99bfef59add06afc2c0458054f456408505e735435cf90ec8 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 30a2e4bf76c7c98b7375d360bbdcc1dcf9440b49b96e1e40d89b789daa270385 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 0 |
| 4be0cd5324de239e75c6b0276e9adc113db39571bae5d3e64f783c8de017b414 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 527de06d38e76dd0426c2a3c692f48d620c92d9dfdeee0257d856389b66b33d7 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 5797115a054ee2f2378ce9074625f8f675605145b48a4f92dd22fd73c09f3332 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 64c856d4c9a8d8f7a5fc6ba84ba2837f5ff11a2ed24e48db601e3c042cb43657 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 6a2ff0394735d99afa225d089614f5588ad2d81052ebc41924df907baf0cbd8b | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7a275fc7ab2d75f24e4b633c99340a8d2aca5c00ad5b8c160225ebaebaa2d156 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 7fd91de15a1557f7ae166ded80029ddd7c7967fd45076f0842e2f435bb80f855 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 86939db5966ff8eb6dc9d3d856320a59345b1ab2d724041f2061b992b531b30f | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 90262b5b9bcd2faab399ca0e6707534093f659673a63d64e40e9ae027b4199b9 | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 1 |
| 9ddbbb6b9cfbb10a96ee7de0002d8b26dddf68b5874d69c9ae030f37dc066a1d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| a72b585cdb72501defec1c1cebc36d2479dad1025362226448add7b7fbee35a6 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| a9c0256cfc9e50603a08eea66e690bcd793c8000cdafd1ef78c69164a4726617 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| aebc0aad82ae77b9cd74c93292547db2f802ca6b71cb16f2bd126ee542b879a2 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| bffbb078567fcf84960ef1cdaba86b7c435de32650cebc28844b00c8be6ac099 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| d088fd6fd13ea3dc78ae2a0ea6c2bb61be79f7afe5aaad35ee83f5ca5ada4a78 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| d0d1388692d5e42143ce23166df68ae86ef6a82d967f49b3d3134e52849666bf | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| f0cafdb52786ccb151cc757d82c177a64c0bdddd0a76af4e19a702896fc37d3f | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| f5e01e88218e84341444a20bafeb5635e511457da7a7656a8bf8e7d040ee8429 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 16335872426c745a8c33fbc532ca17d0d913fbb7d35a96285d7de5729990e0ee | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 2f753dde97819bc888ecfa5a2659793116d9201d3b65f9c89c35f6d2c75495fb | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| 95f5c14343206a5d181e9f312a780e7d28dc01095ce49dba127d7196ad3b762a | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| a84ae66843f1a7facfe0ec6702cb40dfaa0234836230c2e10414ce269d0007a2 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved"] |
| d0200c36d23a74f32423c68674641fd69c6bc3693c2321e65f9c84b136de08b1 | FILE_READ | FILE_WRITE | STATICALLY_SUPPORTED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_category_approximate"] |
| f3680117211eebafed8e7bba203b10a19bae5abfbbd3cb88e46b4b24fca4102a | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.