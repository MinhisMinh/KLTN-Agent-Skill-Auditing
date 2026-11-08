# File Evidence Report: run.sh

- case_id: `rsa_c870cc6bbc003c14a268055a`
- relative_path: `run.sh`
- language: `shell`
- MG1 parse status: `parsed`
- MG2A status: `analyzed_with_candidates`
- MG2B status: `ANALYZED_WITH_FLOW`

## Grounded assessment

MG1 status parsed; 26 operation candidate(s) and 9 flow candidate(s). 22 operation(s) remain unresolved. 8 flow(s) retain uncertainty; inspect limitations and propagation steps.

## Structural summary

| ast_entity_count | callsite_count | argument_fact_count | binding_fact_count | target_fact_count | reference_fact_count |
|---|---|---|---|---|---|
| 39 | 30 | 23 | 4 | 5 | 1 |

## Actions

| operation_id | operation_type | catalog_rule_id | analysis_status | target_types | associated_flow_count |
|---|---|---|---|---|---|
| 00cb269fc7bb2eb7674536d5b3737fb304f79873df16ab6e1499d6b7d7b35c2f | FILE_READ | SHELL_FILE_READ_COMMAND | APPROXIMATE_CATEGORY | NONE | 1 |
| 030574f4bbf794410ad0af555dbd3472e5404e5c66449351e879484c1aac699e | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 0a9dfe45b4af12b103bb624a0b246bf67164b71467a77e1e36957614b06eab9a | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 11b7746db86e360f92357eac6f05e5a9956bc1be95574004367544b0ca399ecc | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 1a9b02710c63b6cdf023b6b1cb3366da23a56d02f482854b07ca45079d0339e6 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 21d1e7c9e7f3b7c405caf3e8789c6fb9e6e0ce2f7b46e972f669603f81d640fc | NETWORK_RECEIVE | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 2acc3f44758507b87b14253455b79728929bf7e0994d5637c7a379eff3032448 | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 2fb39b85374bb78979a33a45ec45543e214da4d16cbbd8929449ab1adf3a2404 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 31ab08d2963f1c904008f68eea90008aad204704b1ea711b8e6994b0a9d3e3a3 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 37b84f8dac95342a403ad61e4a2cb9b4c440ab8e72a69b0b42c1dcd5c9880999 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | NONE | 1 |
| 3ea2eb6f3c30cd79d7749e5853aca4120b1bfbb861d9d49794ce819acc775ea5 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 2 |
| 48d88dc311947cc1a67c59c7832d12a82184fc251c0b5155e6111d8eed6fa42b | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| 50ae82d973055c3dc29d1f72683120915d57bbd92281795d6fddf7833d48440d | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 7567c9a26c97c01ca54c57a04951466ebce5384b614466be8523212399fb9785 | NETWORK_SEND | SHELL_CURL_DIRECTION_UNRESOLVED | POSSIBLE_BUT_UNRESOLVED | FILE_PATH | 2 |
| 7b696e27eca55aad6d691ca467b81fa659bdfa0b425a48e9664e6923b643b36b | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| 80d95a161dafedcdf25473cc8d38653654854e0d488a5bbd80b3e0e412d92a4c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a122ebca12ca6264795c5e26bc660cd0e276d28ed6c692c0510be92a6d3b94d9 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a19c2264996748ed3265efeb078beee3e9187eb68fe353984937264f048447eb | DYNAMIC_EXEC | SHELL_COMMAND_SUBSTITUTION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| a19f0944ed8087e497bccda9c7032ca65450470d02814ea27c5b39693ea7577a | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| a5bc7c459557cd3a11cbc59058104670525ca50d739c76da1d3a2a561ae26b8d | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| cedbb452e0b064b996c1a2847e7863e3bc43fed63fab8bb20642a28bdc44a85c | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| db47bb671170c381777c2a656f553724302af17abaedd16ec5713763bfae4fae | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| dea9d9b9df09643780e2c07440879d756787d0307151e36c776b428686456184 | FILE_WRITE | SHELL_FILE_REDIRECTION | APPROXIMATE_CATEGORY | FILE_PATH | 1 |
| f207450ab8ea4881f8af8696960a273e8091ef3a8b6f5d9e7dd2e70945f630d6 | PROCESS_EXEC | SHELL_LITERAL_EXTERNAL_COMMAND | POSSIBLE_BUT_UNRESOLVED | NONE | 1 |
| fcb94893ca90077303365c155c8c0cc9caed96d39dd1892724f95648ece58697 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |
| fd3529a663d82ccbb286befe5527a8de883437fd4d9c5d3809ebdc50cf941477 | ENV_READ | SHELL_VARIABLE_EXPANSION | POSSIBLE_BUT_UNRESOLVED | NONE | 0 |

## Flows

| flow_id | source_operation_type | sink_operation_type | flow_status | flow_kind | propagation_step_count | limitations |
|---|---|---|---|---|---|---|
| 0ae11e9ba5010ca37a3814b56b1e9df56eac9c0c6de090cff6e2b298ed8a3cea | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| 6cacee9cddf827985fdef1122d924aceb278bb8a3ed95b0f5e4736c64e0fc98b | FILE_READ | FILE_WRITE | STATICALLY_SUPPORTED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_category_approximate"] |
| 9b8d2f3eb7a32b79bc8c7488a246798e4a5f51a8ddef0535f599d36c3b72afc8 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| c038ab404fe5df845f09e7fd1a5d5428b052d17c16b0efc48d8ccc5abe920648 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| c07e6de195762050c8b20772fc98d78b8ad815c52987ef594f1597c20b5201ce | NETWORK_RECEIVE | FILE_WRITE | POSSIBLE_BUT_UNRESOLVED | SHELL_REDIRECTION | 3 | ["sink_operation_category_approximate","source_operation_unresolved"] |
| cd8082a55430d32d01afdced3641f613988801cf0e4280867863c925e028d53b | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| e9a2fd53e4de0c98eb86b3059d20101c23a8ca70286c0782ae1bb84f929ab028 | ENV_READ | NETWORK_SEND | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","unsupported_shell_expansion:concatenation"] |
| f12da11c77a1b3f7f81e23bc8d85e2d2f95510587e212b28ac2c2ca44fedb257 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 2 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |
| f221fa5840a24a2354671709989c4eb5ce3c86c527e5b0f517ad42249168ba45 | ENV_READ | PROCESS_EXEC | POSSIBLE_BUT_UNRESOLVED | LOCAL_DEF_USE | 3 | ["sink_operation_unresolved","source_operation_unresolved","special_or_positional_parameter_origin"] |

## Boundary

No execution, success, intent, sensitivity, maliciousness, or safety conclusion is established by this static report.