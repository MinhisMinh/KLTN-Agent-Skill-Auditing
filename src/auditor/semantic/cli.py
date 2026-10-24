"""Command-line interface for SEM0/SEM1 infrastructure checks."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from dotenv import load_dotenv

from .config import ConfigError, load_config
from .health import check_endpoint
from .llm_client import MockSemanticClient, OpenAICompatibleClient
from .validation import validate_run
from .workflow import run_smoke_test


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m auditor.semantic")
    sub = parser.add_subparsers(dest="command", required=True)
    health = sub.add_parser("check-health", help="check endpoint readiness without inference")
    health.add_argument("--mock", action="store_true")
    health.add_argument("--mock-outcome", choices=("success", "timeout", "auth", "unreachable", "model"), default="success")
    smoke = sub.add_parser("smoke-test", help="run the bounded benign SEM1 workflow")
    smoke.add_argument("--output-dir", type=Path, default=Path("results/semantic/sem1_infrastructure_pilot_v1"))
    smoke.add_argument("--mock", action="store_true")
    smoke.add_argument("--mock-outcome", choices=("success", "timeout", "auth", "unreachable", "model"), default="success")
    smoke.add_argument("--run-id")
    smoke.add_argument("--checkpoint", type=Path)
    validate = sub.add_parser("validate-run", help="independently validate a SEM1 result directory")
    validate.add_argument("--run-dir", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    load_dotenv(override=False)
    args = build_parser().parse_args(argv)
    try:
        if args.command == "validate-run":
            result = validate_run(args.run_dir)
            code = 0 if result["status"] == "valid" else 1
        elif args.command == "check-health":
            config = load_config(mock=args.mock)
            client = MockSemanticClient(config, args.mock_outcome) if args.mock else OpenAICompatibleClient(config)
            result = check_endpoint(client, config)
            code = 0 if result["endpoint_reachable"] and result["authenticated"] and result["model_loaded"] else 1
        else:
            config = load_config(mock=args.mock)
            result = run_smoke_test(
                config, args.output_dir, mock_outcome=args.mock_outcome,
                run_id=args.run_id, checkpoint_path=args.checkpoint,
            )
            code = 0 if result["status"] == "succeeded" else 1
    except (ConfigError, FileExistsError, ValueError) as exc:
        result = {"status": "error", "error_category": type(exc).__name__, "message": str(exc)}
        code = 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return code
