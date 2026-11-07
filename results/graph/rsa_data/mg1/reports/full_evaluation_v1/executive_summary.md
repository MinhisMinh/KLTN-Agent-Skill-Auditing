# Executive Summary — RSA MG1 Full Evaluation

**VERIFIED:** Baseline `mg1_security_structure_v1` and Extended `mg1_security_structure_v2` independently validate against dataset tree `c0b9ce8e58e08a6eb97fbb0c85bf28bdd8184c0f4bcddd33e666ed3da40382b2`. Both cover 100 skills and 375 files.

**OBSERVED:** AST entities increase from 6,418 to 8,893 (+2,475); callsites remain 3,286 with 3,286 retained IDs. Extended exports 7,739 structural facts: 3,530 arguments, 2,857 bindings, 1,099 targets, and 253 references.

The +2,475 AST growth is a representation change: added entities are {"security_structure_evidence": 2475} and provide syntax anchors for facts not retained by baseline MG1. They are not parser-native AST kinds, parser-language expansion, or evidence of higher detection accuracy. Baseline callsite rows are byte-semantically identical in Extended (mismatched retained rows: 0).

Of 3,286 callsites, 2,166 have at least one argument fact and 836 have at least one target. Absence of a target is not automatically a failure because many calls are non-resource operations or remain unsupported/unresolved.

**Recommendation:** MG1 v2 is ready as validated structural input for a bounded MG2A integration experiment, provided MG2A preserves uncertainty, ignores RSA labels during extraction, and does not interpret fact volume as risk. MG2B/Semantic/Runtime remain required for flow, intent, authorization, and outcome claims.
