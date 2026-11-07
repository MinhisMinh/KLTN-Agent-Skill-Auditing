# RSA Dataset Bias Analysis

**Status:** OBSERVED descriptive EDA plus INFERRED validity threats; no predictive evaluation was performed.

## Group composition

The frozen inventory contains 100 skills: benign=50, malicious=50. Labels were loaded from `evaluation_metadata.parquet` only after MG1 features had been extracted.

## Shortcut and validity risks

- RSA directory classes are perfectly exposed by the upstream path layout; evaluation joins labels only after extraction. Any model using dataset-relative paths, case construction inputs, _meta.json, filenames, or directory classes would leak the benchmark label.
- The benchmark is class-balanced at skill level, but file counts, language mix, package size, parser applicability, and template reuse can differ by class. These are descriptive associations, not maliciousness evidence.
- `SKILL.md`, documentation, filenames, package names, and `_meta.json` must remain excluded from predictive shortcuts unless a separately justified semantic protocol is evaluated.
- Facts are correlated within skills and files; treating individual facts as independent samples would inflate effective sample size.
- More callsites, targets, or scripts do not imply maliciousness. Group differences require source/family controls and independent evaluation before predictive use.
- The current analysis does not measure duplicate families across RSA packages, causal effects, detection accuracy, or generalization.

See `rsa_group_descriptive_eda.csv` for denominators and distribution summaries.
