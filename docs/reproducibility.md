# Reproducibility and Validation

**Recorded:** 2026-11-29 (Asia/Saigon)
**Boundary:** all validation is read-only over source, harmless fixtures, or existing derived artifacts. Do not import or execute benchmark skill packages.

## Environment

- OS recorded by the canonical EDA manifest: Windows 11.
- Python: 3.12.0.
- Project metadata: `pyproject.toml`; package source under `src/`.
- Required base dependency: PyArrow. Optional groups are `dev`, `figures`, `model-tokens`, `ml`, `multilang`, and `semantic`.
- Dataset archive: `Project/Dataset/SkillTrustBench/skilltrustbench_data/benchmark_full_v1.0.zip`.
- Archive SHA-256: `e1d8950ef01c3b24fa80e32101844abc8c5ab3a0a38525427e8b16f00a414ae4`.
- Ground truth SHA-256: `46009af2edd1119901d4e0a1e139f5bf555c769b28b1a2fe2235051f6a902660`.
- Seed for recorded EDA/split/MG5 protocols: 42.
- P0 tokenizer: `unicode_wordpunct_v1`; it is a lexical proxy, not an LLM tokenizer.

Install only the trusted project dependencies needed for the intended validator. Never install dependencies declared inside benchmark cases.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,multilang]"
$env:PYTHONPATH = "src"
```

## Safe validation commands

```powershell
$env:PYTHONPATH = "src"
python -m pytest -q

$env:PYTHONPATH = "KLTN_Auditor_Starter/src"
python -m pytest -q KLTN_Auditor_Starter/tests
$env:PYTHONPATH = "src"

python -m eda --help
python -m eda.p15 --help
python -m auditor.graph --help

python -m auditor.graph validate --graph-dir results/graph/mg0_full_v1
python -m auditor.graph validate --graph-dir results/graph/mg1_full_v1
python -m auditor.graph validate-mg1-multilang --graph-dir results/graph/mg1_multilang_trial_v2
python -m auditor.graph validate-mg2a --mg2a-dir results/graph/mg2a_full_v1 --mg1-dir results/graph/mg1_full_v1
python -m auditor.graph validate-mg2b --mg2b-dir results/graph/mg2b_full_v1 --mg2a-dir results/graph/mg2a_full_v1
python -m auditor.graph validate-mg2c --mg2c-dir results/graph/mg2c_full_no_policy_v1 --mg2a-dir results/graph/mg2a_full_v1
python -m auditor.graph validate-mg2 --integration-dir results/graph/mg2_integration_full_v1
python -m auditor.graph validate-mg3 --mg3-dir results/graph/mg3_full_v1 --mg2-integration-dir results/graph/mg2_integration_full_v1
python -m auditor.graph validate-mg4 --mg4-dir results/graph/mg4_full_v1 --mg3-dir results/graph/mg3_full_v1 --mg2-integration-dir results/graph/mg2_integration_full_v1
python -m auditor.graph validate-mg5 --mg5-dir results/graph/mg5_features_full_v1 --mg3-dir results/graph/mg3_full_v1 --mg2-integration-dir results/graph/mg2_integration_full_v1
python -m auditor.graph validate-mg5 --mg5-dir results/graph/mg5_baselines_full_v2 --mg3-dir results/graph/mg3_full_v1 --mg2-integration-dir results/graph/mg2_integration_full_v1
```

## Multilingual Full-chain blocker

Do not run or claim a successful fresh validation for `mg2b_multilang_full_v2` or `mg2_unified_multilang_full_v2` until these exact upstream paths are restored:

```text
results/graph/mg1_multilang_full_v2_1/
results/graph/mg2a_multilang_full_v2/
```

They exist in local Git history at commit `28055ea`, but several files exceed ordinary GitHub blob limits. Select a reviewed storage approach before restoration/publication. Once restored, use the exact validator commands in `docs/graph_mg2b_multilang_methodology.md` and `docs/graph_mg2_integration.md`.

## Interpretation constraints

- MG2 operations and flows are static candidates, not runtime behavior or maliciousness labels.
- MG2C Full has no trusted policy; every assessment is unresolved/not evaluated.
- MG3 candidates require human review.
- MG4 currently has zero real adjudicated labels.
- MG5 baseline v2 must report `insufficient_ground_truth`. It is not a trained or validated malicious-skill detector.
- Undefined metrics must remain null; never create synthetic labels or performance values.
