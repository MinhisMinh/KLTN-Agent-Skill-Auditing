# RSA Full MG2A Security Operation Statistics

Status: **OBSERVED** for the input hashes recorded in `rsa_mg2a_manifest.json`.

Operation rows are static candidates, not confirmed execution, maliciousness, successful transfer, or dataflow.

## Corpus and coverage

- Skills: 100
- Files: 375
- Operation candidates: 1285
- `analyzed_with_candidates` files: 73
- `analyzed_with_no_candidate` files: 9
- `parse_error` files: 2
- `unsupported` files: 291

## Operation counts

- `ENV_READ`: 639
- `FILE_READ`: 48
- `FILE_WRITE`: 164
- `PROCESS_EXEC`: 234
- `NETWORK_SEND`: 38
- `NETWORK_RECEIVE`: 50
- `DYNAMIC_EXEC`: 112

## Critical interpretation boundaries

- Shell variable expansions: 629; all remain separately catalogued as unresolved environment-read possibilities.
- `NETWORK_SEND` is not proof of exfiltration or successful transfer.
- FILE_READ/NETWORK_SEND co-occurrence is not represented as dataflow.
- Binding-aware Python and JavaScript resolution is reused; shadowed/unbound spellings remain unresolved.
- Unsupported and parse-error files are coverage gaps, not safe negatives.
- Dataset labels are joined only in the separate descriptive EDA CSV and never used for extraction.
