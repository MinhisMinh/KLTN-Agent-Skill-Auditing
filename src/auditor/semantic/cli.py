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
from .sem2.loader import load_case_ids
from .sem2.validation import validate_sem2_run
from .sem2.workflow import retrieve_from_claims, run_sem2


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
    extract = sub.add_parser("extract-claims", help="extract grounded SEM2 claims for selected cases")
    extract.add_argument("--benchmark-root", type=Path, required=True)
    extract.add_argument("--case-ids-file", type=Path, required=True)
    extract.add_argument("--output-dir", type=Path, required=True)
    extraction_mode = extract.add_mutually_exclusive_group(required=True)
    extraction_mode.add_argument("--mock", action="store_true")
    extraction_mode.add_argument("--live", action="store_true")
    extract.add_argument("--max-document-tokens", type=int, default=24000)
    extract.add_argument("--max-segment-tokens", type=int, default=5000)
    extract.add_argument("--run-id")
    extract.add_argument("--checkpoint", type=Path)
    retrieve = sub.add_parser("retrieve-evidence", help="retrieve validated MG2 evidence for an SEM2 claims bundle")
    retrieve.add_argument("--mg2-integration-dir", type=Path, required=True)
    retrieve.add_argument("--claims-dir", type=Path, required=True)
    retrieve.add_argument("--output-dir", type=Path, required=True)
    retrieve.add_argument("--top-k", type=int, default=10)
    sem2 = sub.add_parser("run-sem2", help="run the complete grounded SEM2 workflow")
    sem2.add_argument("--benchmark-root", type=Path, required=True)
    sem2.add_argument("--mg2-integration-dir", type=Path, required=True)
    sem2.add_argument("--case-ids-file", type=Path, required=True)
    sem2.add_argument("--output-dir", type=Path, required=True)
    sem2_mode = sem2.add_mutually_exclusive_group(required=True)
    sem2_mode.add_argument("--mock", action="store_true")
    sem2_mode.add_argument("--live", action="store_true")
    sem2.add_argument("--top-k", type=int, default=10)
    sem2.add_argument("--max-document-tokens", type=int, default=24000)
    sem2.add_argument("--max-segment-tokens", type=int, default=5000)
    sem2.add_argument("--run-id")
    sem2.add_argument("--checkpoint", type=Path)
    validate_sem2 = sub.add_parser("validate-sem2", help="independently validate SEM2 artifacts")
    validate_sem2.add_argument("--run-dir", type=Path, required=True)
    validate_sem2.add_argument("--benchmark-root", type=Path)
    validate_sem2.add_argument("--mg2-integration-dir", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    # Load only the explicit working-directory file; do not walk parent/source
    # directories and accidentally absorb another operator's credentials.
    load_dotenv(dotenv_path=Path.cwd() / ".env", override=False)
    args = build_parser().parse_args(argv)
    try:
        if args.command == "validate-run":
            result = validate_run(args.run_dir)
            code = 0 if result["status"] == "valid" else 1
        elif args.command == "validate-sem2":
            result = validate_sem2_run(args.run_dir, benchmark_root=args.benchmark_root, mg2_integration_dir=args.mg2_integration_dir)
            code = 0 if result["status"] == "valid" else 1
        elif args.command == "extract-claims":
            config = load_config(mock=args.mock)
            result = run_sem2(
                benchmark_root=args.benchmark_root, case_ids=list(load_case_ids(args.case_ids_file)),
                output_dir=args.output_dir, config=config, mode="claims_only",
                max_document_tokens=args.max_document_tokens, max_segment_tokens=args.max_segment_tokens,
                run_id=args.run_id, checkpoint_path=args.checkpoint,
            )
            code = 0
        elif args.command == "retrieve-evidence":
            config = load_config(mock=True)
            result = retrieve_from_claims(
                claims_dir=args.claims_dir, mg2_integration_dir=args.mg2_integration_dir,
                output_dir=args.output_dir, config=config, top_k=args.top_k,
            )
            code = 0
        elif args.command == "run-sem2":
            config = load_config(mock=args.mock)
            result = run_sem2(
                benchmark_root=args.benchmark_root, mg2_integration_dir=args.mg2_integration_dir,
                case_ids=list(load_case_ids(args.case_ids_file)), output_dir=args.output_dir,
                config=config, mode="full", top_k=args.top_k,
                max_document_tokens=args.max_document_tokens, max_segment_tokens=args.max_segment_tokens,
                run_id=args.run_id, checkpoint_path=args.checkpoint,
            )
            code = 0
        elif args.command == "check-health":
            config = load_config(mock=args.mock)
            client = MockSemanticClient(config, args.mock_outcome) if args.mock else OpenAICompatibleClient(config)
            result = check_endpoint(client, config)
            code = 0 if result["endpoint_reachable"] and result["authenticated"] and result["model_loaded"] else 1
        elif args.command == "smoke-test":
            config = load_config(mock=args.mock)
            result = run_smoke_test(
                config, args.output_dir, mock_outcome=args.mock_outcome,
                run_id=args.run_id, checkpoint_path=args.checkpoint,
            )
            code = 0 if result["status"] == "succeeded" else 1
        else:
            raise ValueError(f"unsupported command: {args.command}")
    except (ConfigError, FileExistsError, ValueError) as exc:
        result = {"status": "error", "error_category": type(exc).__name__, "message": str(exc)}
        code = 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return code
