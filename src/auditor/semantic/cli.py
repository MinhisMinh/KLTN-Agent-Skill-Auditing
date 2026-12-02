"""Command-line interface for SEM0/SEM1 infrastructure checks."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Sequence

from dotenv import load_dotenv

from .config import (
    ConfigError, DEFAULT_MODEL, DEFAULT_STRUCTURED_OUTPUT_MODE,
    STRUCTURED_OUTPUT_MODES, load_config,
)
from .health import check_endpoint
from .llm_client import ClientFailure, MockSemanticClient, OpenAICompatibleClient
from .validation import validate_run
from .workflow import run_smoke_test
from .sem2.loader import load_case_ids
from .sem2.preflight import full_contract_preflight
from .sem2.validation import validate_sem2_run
from .sem2.workflow import retrieve_from_claims, run_sem2
from .sem2.full_run import (
    inspect_sem2_progress, merge_sem2_claims, plan_sem2_batches, run_sem2_batch, validate_batch_plan,
    validate_sem2_batch,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m auditor.semantic")
    sub = parser.add_subparsers(dest="command", required=True)
    health = sub.add_parser("check-health", help="check endpoint readiness without inference")
    health.add_argument("--mock", action="store_true")
    health.add_argument("--mock-outcome", choices=("success", "timeout", "auth", "unreachable", "model"), default="success")
    preflight = sub.add_parser("preflight-sem2", help="run the synthetic full nine-field SEM2 contract gate")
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
    extract.add_argument("--resume", action="store_true")
    extract.add_argument("--retry-failed", action="store_true")
    extract.add_argument("--stop-after-cases", type=int)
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
    sem2.add_argument("--resume", action="store_true")
    sem2.add_argument("--retry-failed", action="store_true")
    sem2.add_argument("--stop-after-cases", type=int)
    validate_sem2 = sub.add_parser("validate-sem2", help="independently validate SEM2 artifacts")
    validate_sem2.add_argument("--run-dir", type=Path, required=True)
    validate_sem2.add_argument("--benchmark-root", type=Path)
    validate_sem2.add_argument("--mg2-integration-dir", type=Path)
    plan = sub.add_parser("plan-sem2-batches", help="create an immutable deterministic SEM2 batch plan")
    plan.add_argument("--benchmark-root", type=Path, required=True)
    plan.add_argument("--case-ids-file", type=Path, required=True)
    plan.add_argument("--batch-size", type=int, required=True)
    plan.add_argument("--plan-dir", type=Path, required=True)
    plan_mode = plan.add_mutually_exclusive_group(required=True)
    plan_mode.add_argument("--mock", action="store_true")
    plan_mode.add_argument("--live", action="store_true")
    plan.add_argument("--model-id")
    plan.add_argument("--temperature", type=float)
    plan.add_argument("--max-output-tokens", type=int)
    plan.add_argument("--max-segment-tokens", type=int, default=5000)
    plan.add_argument(
        "--structured-output-mode", choices=sorted(STRUCTURED_OUTPUT_MODES),
        default=os.environ.get("SEMANTIC_STRUCTURED_OUTPUT_MODE", DEFAULT_STRUCTURED_OUTPUT_MODE),
    )
    validate_plan = sub.add_parser("validate-sem2-plan", help="independently validate an SEM2 batch plan")
    validate_plan.add_argument("--plan-dir", type=Path, required=True)
    validate_plan.add_argument("--benchmark-root", type=Path)
    validate_batch = sub.add_parser("validate-sem2-batch", help="validate a completed batch against its immutable plan")
    validate_batch.add_argument("--plan-dir", type=Path, required=True)
    validate_batch.add_argument("--batch-id", required=True)
    validate_batch.add_argument("--run-dir", type=Path, required=True)
    batch = sub.add_parser("run-sem2-batch", help="run or resume one planned SEM2 claims batch")
    batch.add_argument("--plan-dir", type=Path, required=True)
    batch.add_argument("--batch-id", required=True)
    batch.add_argument("--output-root", type=Path, required=True)
    batch.add_argument("--checkpoint-root", type=Path, required=True)
    batch_mode = batch.add_mutually_exclusive_group(required=True)
    batch_mode.add_argument("--mock", action="store_true")
    batch_mode.add_argument("--live", action="store_true")
    batch.add_argument("--resume", action="store_true")
    batch.add_argument("--retry-failed", action="store_true")
    batch.add_argument("--run-id")
    batch.add_argument("--max-cases", type=int)
    batch.add_argument("--stop-after-cases", type=int)
    progress = sub.add_parser("inspect-sem2-progress", help="inspect durable segment progress without inference")
    progress.add_argument("--plan-dir", type=Path, required=True)
    progress.add_argument("--batch-id", required=True)
    progress.add_argument("--checkpoint-root", type=Path, required=True)
    progress.add_argument("--run-id")
    merge = sub.add_parser("merge-sem2-claims", help="offline merge of independently validated SEM2 batches")
    merge.add_argument("--plan-dir", type=Path, required=True)
    merge.add_argument("--batches-root", type=Path, required=True)
    merge.add_argument("--output-dir", type=Path, required=True)
    merge.add_argument("--allow-partial", action="store_true")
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
        elif args.command == "validate-sem2-plan":
            result = validate_batch_plan(args.plan_dir, benchmark_root=args.benchmark_root)
            code = 0 if result["status"] == "valid" else 1
        elif args.command == "validate-sem2-batch":
            result = validate_sem2_batch(plan_dir=args.plan_dir, batch_id=args.batch_id, run_dir=args.run_dir)
            code = 0 if result["status"] == "valid" else 1
        elif args.command == "plan-sem2-batches":
            result = plan_sem2_batches(
                benchmark_root=args.benchmark_root, case_ids_file=args.case_ids_file,
                batch_size=args.batch_size, plan_dir=args.plan_dir,
                model_id=args.model_id or os.environ.get("KAGGLE_LLM_MODEL", DEFAULT_MODEL),
                mode="mock" if args.mock else "live",
                temperature=args.temperature if args.temperature is not None else float(os.environ.get("SEMANTIC_LLM_TEMPERATURE", "0")),
                max_tokens=args.max_output_tokens if args.max_output_tokens is not None else int(os.environ.get("SEMANTIC_LLM_MAX_TOKENS", "1024")),
                max_segment_tokens=args.max_segment_tokens,
                structured_output_mode=args.structured_output_mode,
            )
            code = 0 if result["status"] in {"valid", "ALREADY_EXISTS"} else 1
        elif args.command == "run-sem2-batch":
            config = load_config(mock=args.mock)
            result = run_sem2_batch(
                plan_dir=args.plan_dir, batch_id=args.batch_id,
                output_root=args.output_root, checkpoint_root=args.checkpoint_root,
                config=config, resume=args.resume, retry_failed=args.retry_failed,
                run_id=args.run_id, max_cases=args.max_cases,
                stop_after_cases=args.stop_after_cases,
                progress_callback=lambda item: print(json.dumps({"progress": item}, sort_keys=True), file=sys.stderr, flush=True),
            )
            code = 0 if result["status"] in {"COMPLETED", "ALREADY_COMPLETED"} else 1
        elif args.command == "inspect-sem2-progress":
            result = inspect_sem2_progress(
                plan_dir=args.plan_dir, batch_id=args.batch_id,
                checkpoint_root=args.checkpoint_root, run_id=args.run_id,
            )
            code = 0
        elif args.command == "merge-sem2-claims":
            result = merge_sem2_claims(
                plan_dir=args.plan_dir, batches_root=args.batches_root,
                output_dir=args.output_dir, allow_partial=args.allow_partial,
            )
            code = 0 if result["status"] in {"COMPLETED", "ALREADY_COMPLETED"} else 1
        elif args.command == "extract-claims":
            config = load_config(mock=args.mock)
            result = run_sem2(
                benchmark_root=args.benchmark_root, case_ids=list(load_case_ids(args.case_ids_file)),
                output_dir=args.output_dir, config=config, mode="claims_only",
                max_document_tokens=args.max_document_tokens, max_segment_tokens=args.max_segment_tokens,
                run_id=args.run_id, checkpoint_path=args.checkpoint,
                resume=args.resume, retry_failed=args.retry_failed,
                stop_after_cases=args.stop_after_cases,
            )
            code = 0 if result["status"] == "COMPLETED" else 1
        elif args.command == "retrieve-evidence":
            config = load_config(mock=True)
            result = retrieve_from_claims(
                claims_dir=args.claims_dir, mg2_integration_dir=args.mg2_integration_dir,
                output_dir=args.output_dir, config=config, top_k=args.top_k,
            )
            code = 0 if result["status"] == "COMPLETED" else 1
        elif args.command == "run-sem2":
            config = load_config(mock=args.mock)
            result = run_sem2(
                benchmark_root=args.benchmark_root, mg2_integration_dir=args.mg2_integration_dir,
                case_ids=list(load_case_ids(args.case_ids_file)), output_dir=args.output_dir,
                config=config, mode="full", top_k=args.top_k,
                max_document_tokens=args.max_document_tokens, max_segment_tokens=args.max_segment_tokens,
                run_id=args.run_id, checkpoint_path=args.checkpoint,
                resume=args.resume, retry_failed=args.retry_failed,
                stop_after_cases=args.stop_after_cases,
            )
            code = 0 if result["status"] == "COMPLETED" else 1
        elif args.command == "check-health":
            config = load_config(mock=args.mock)
            client = MockSemanticClient(config, args.mock_outcome) if args.mock else OpenAICompatibleClient(config)
            result = check_endpoint(client, config)
            code = 0 if result["endpoint_reachable"] and result["authenticated"] and result["model_loaded"] else 1
        elif args.command == "preflight-sem2":
            config = load_config(mock=False)
            result = full_contract_preflight(config, OpenAICompatibleClient(config))
            code = 0 if result["status"] == "PASS" else 1
        elif args.command == "smoke-test":
            config = load_config(mock=args.mock)
            result = run_smoke_test(
                config, args.output_dir, mock_outcome=args.mock_outcome,
                run_id=args.run_id, checkpoint_path=args.checkpoint,
            )
            code = 0 if result["status"] == "succeeded" else 1
        else:
            raise ValueError(f"unsupported command: {args.command}")
    except KeyboardInterrupt:
        result = {"status": "INTERRUPTED", "message": "progress is preserved in the segment checkpoint"}
        code = 130
    except (ConfigError, FileExistsError, FileNotFoundError, ValueError, ClientFailure) as exc:
        category = exc.category if isinstance(exc, ClientFailure) else type(exc).__name__
        result = {"status": "error", "error_category": category, "message": str(exc)}
        if isinstance(exc, ClientFailure) and exc.metadata is not None:
            result["error_metadata"] = exc.metadata
        code = 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return code
