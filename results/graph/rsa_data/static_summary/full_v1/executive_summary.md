# RSA Full Static Analysis — Executive Summary

**VERIFIED:** 100 skills and 375 files share dataset hash `c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2`; Baseline MG1, Extended MG1, MG2A, MG2B and the reporting input all independently validate.

**OBSERVED:** MG1 Baseline→Extended AST entities 6,418→8,893 (+2,475 extension syntax anchors), with 3,286 callsites and 7,739 structural facts.
**OBSERVED:** MG2A operations=1,285 (50 resolved, 191 approximate, 1044 unresolved). MG2B flows=343 (22 supported, 321 unresolved).

**INFERRED from implementation and artifacts:** the MG1 increase represents fine-grained syntax anchors for Extended facts, not additional runtime behavior or measured detection accuracy.

**NOT EVALUATED:** runtime behavior, malicious intent, successful exfiltration, precision, recall and F1.
