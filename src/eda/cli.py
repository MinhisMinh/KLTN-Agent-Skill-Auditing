from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import PipelineConfig
from .pipeline import run_pipeline


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        prog="skilltrustbench-eda",
        description="Read-only EDA of a SkillTrustBench ZIP archive. Benchmark files are never imported or executed.",
    )
    result.add_argument("--config", type=Path, help="Optional JSON configuration file")
    result.add_argument("--archive", type=Path, dest="archive_path")
    result.add_argument("--ground-truth", type=Path, dest="ground_truth_path")
    result.add_argument("--output-dir", type=Path)
    result.add_argument("--extracted-root", type=Path)
    result.add_argument("--cache-metadata", type=Path, dest="cache_metadata_path")
    result.add_argument("--protected-dataset-root", type=Path)
    result.add_argument("--tokenizer")
    result.add_argument("--context-budget", type=int)
    result.add_argument("--max-text-bytes", type=int)
    result.add_argument("--near-duplicate-threshold", type=float)
    result.add_argument("--shingle-size", type=int)
    result.add_argument("--seed", type=int)
    result.add_argument(
        "--static-analysis",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable versioned AST/API/encoding static analysis",
    )
    result.add_argument("--max-findings-per-rule-per-file", type=int)
    return result


def config_from_args(args: argparse.Namespace) -> PipelineConfig:
    values = vars(args).copy()
    config_path = values.pop("config")
    if config_path is not None:
        config = PipelineConfig.from_json(config_path)
        return config.with_overrides(**values)
    required = ("archive_path", "ground_truth_path", "output_dir")
    missing = [name for name in required if values.get(name) is None]
    if missing:
        raise ValueError(f"Missing required arguments without --config: {', '.join(missing)}")
    return PipelineConfig(**{key: value for key, value in values.items() if value is not None})


def main(argv: list[str] | None = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        config = config_from_args(arguments)
        result = run_pipeline(config, argv=argv if argv is not None else sys.argv[1:])
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result["counts"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

