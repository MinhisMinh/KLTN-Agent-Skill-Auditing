# KLTN Auditor Starter (static-only, research scaffold)

This archive is an optional additive starter for the existing KLTN repository. It has **not** implemented Semantic View, complete AST/Dataflow View, dynamic sandbox, calibrated classifier, fusion MLP, LLM judge, GNN, actions or web UI. None of this code executes Skill packages.

## Integrate

Copy `src/auditor/` into the existing repository's `src/` and `tests/test_auditor_starter.py` to `tests/`. Do not overwrite `src/eda/`, P0/P1/P1.5 datasets or results. Existing project `pyproject.toml` discovers packages from `src` and already requires PyArrow.

From VS Code PowerShell in `D:\UIT\KLTN`:

```powershell
.\.venv\Scripts\Activate.ps1
python -m unittest discover -s tests -v
python -m auditor extract --p1-dir results/eda/skilltrustbench_v1_0_p1_static_v1 --out-dir results/experiments/static_features_trial_v1
python -m auditor triage --features results/experiments/static_features_trial_v1/static_features.csv --out results/experiments/static_features_trial_v1/triage.csv
```

This creates a case-level feature table and **provisional REVIEW/UNKNOWN** triage output. They are not ground-truth labels or detector performance metrics. Input schema must be checked against the local P1 artifacts before use.

## Validation

`python -m unittest discover -s tests -p 'test_auditor_starter.py' -v` from the repository root, or run the archive's test with PYTHONPATH set to `src`.

## Next tasks

Implement a well-defined allowed-task/permission policy, semantic capability extraction, Python AST and multi-language structural analysis, source-to-sink candidate graph, evaluation harness, and dynamic sandbox, in that order. Follow the detailed implementation blueprint.
