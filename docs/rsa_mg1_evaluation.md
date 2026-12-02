# RSA MG1 Read-only Evaluation

**Date:** 2026-11-05  
**Status:** Adapter IMPLEMENTED and TESTED; RSA Full v2 independently validates on the locally frozen checkout. Extraction correctness beyond tested contracts still requires independent annotation.

## Dataset boundary

The adapter expects `data/skills/benign/` and `data/skills/malicious/`, with one skill package per child directory. It does not force RSA into SkillTrustBench archive naming. Inventory uses stable hashed `skill_id`/`case_id`, does not follow symlinks, hashes every regular file, verifies `SKILL.md`, and distinguishes code, config, document, and other files.

Class labels are written only to `evaluation_metadata.parquet`. They are used solely to select a balanced pilot when `--limit-per-class` is supplied; the selected class value is never passed to parsers or feature extraction. `_meta.json` is explicitly excluded from extraction. Directory labels, grouping filenames, and class metadata are not feature signals.

## Exact commands

Pilot (10 skills per class):

```bash
python -m auditor.graph inventory-rsa \
  --dataset-root /path/to/Runtime-Skill-Audit \
  --output-dir results/graph/rsa_inventory_v1

python -m auditor.graph build-mg1-rsa \
  --inventory-dir results/graph/rsa_inventory_v1 \
  --mode baseline \
  --limit-per-class 10 \
  --output-dir results/graph/rsa_mg1_pilot_baseline_v1

python -m auditor.graph build-mg1-rsa \
  --inventory-dir results/graph/rsa_inventory_v1 \
  --mode extended \
  --limit-per-class 10 \
  --output-dir results/graph/rsa_mg1_pilot_extended_v1

python -m auditor.graph validate-mg1-rsa \
  --run-dir results/graph/rsa_mg1_pilot_extended_v1 \
  --inventory-dir results/graph/rsa_inventory_v1

python -m auditor.graph compare-mg1-rsa \
  --baseline-dir results/graph/rsa_mg1_pilot_baseline_v1 \
  --extended-dir results/graph/rsa_mg1_pilot_extended_v1 \
  --output-dir results/graph/rsa_mg1_pilot_comparison_v1
```

Full run: repeat the two build commands without `--limit-per-class`, using new output directories such as `rsa_mg1_full_baseline_v1` and `rsa_mg1_full_extended_v1`, then validate both runs and compare them. Outputs are immutable: an existing output directory is rejected.

Windows PowerShell uses the same options and Windows paths. Windows Git Bash can use `/d/UIT/KLTN/...` paths.

## Evaluation interpretation

Report parse coverage by language, AST/callsite counts by file and skill, argument/target coverage, binding resolution, unsupported/unresolved states, and baseline-versus-extended differences. Runtime is recorded in the manifest; peak memory is currently `null` and therefore NOT VERIFIED.

Do not use benign/malicious accuracy as evidence that AST extraction is correct. Precision/Recall require independent annotations. `annotation_template.csv` is supplied for evidence review.

## OBSERVED Full v2 run

The inventory under `results/graph/rsa_inventory_v1/` contains 100 skills and 375 package files. `results/graph/rsa_mg1_full_extended_v2/` validates as `mg1_security_structure_v2` with 3,530 unique argument facts, 2,857 unique binding facts, 1,099 targets, 253 references, zero duplicate IDs, zero invalid spans, zero foreign-key errors, and zero case-isolation errors. `results/graph/rsa_mg1_full_comparison_v2/` records the descriptive comparison against the immutable Full baseline v1.

## Remaining limitations

- General symbolic execution, interprocedural resolution, runtime aliases, and dataflow are out of scope.
- Shell environment origin and positional/function parameter analysis are conservative and incomplete.
- Config key spans are exact where parser marks or bounded key-token matching are available; unusual JSON/TOML key encodings can fall back to an explicitly uncertain file-level span.
- RSA license/distribution conditions still require explicit review before publication; the dataset remains ignored and uncommitted.
- Full runtime is recorded locally; peak memory remains unmeasured.
