from __future__ import annotations

import argparse
import json
from pathlib import Path

from .extraction import run_extraction
from .graph import build_graph_delta
from .validation import validate_enrichment, validate_extraction, validate_graph_delta
from .vt import VTConfig, enrich_records


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m auditor.ioc", description="Static IOC extraction and opt-in VirusTotal report enrichment")
    sub = parser.add_subparsers(dest="command", required=True)
    extract = sub.add_parser("extract", help="extract static IOCs from benchmark ZIP or directory bytes")
    input_group = extract.add_mutually_exclusive_group(required=True)
    input_group.add_argument("--benchmark-zip", type=Path)
    input_group.add_argument("--benchmark-dir", type=Path)
    extract.add_argument("--output-dir", type=Path, required=True)
    extract.add_argument("--case-id", action="append", default=[])
    extract.add_argument("--case-ids-file", type=Path)
    extract.add_argument("--limit-cases", type=int)
    extract.add_argument("--mg2-dir", type=Path)
    extract.add_argument("--mg2a-dir", type=Path, help="RSA MG2A artifact directory")
    extract.add_argument("--mg2b-dir", type=Path, help="RSA MG2B artifact directory")
    extract.add_argument("--max-source-bytes", type=int, default=16 * 1024 * 1024)
    validate = sub.add_parser("validate-extraction", help="independently validate extraction artifacts")
    validate.add_argument("--run-dir", type=Path, required=True); validate.add_argument("--mg2-dir", type=Path)
    validate.add_argument("--mg2a-dir", type=Path); validate.add_argument("--mg2b-dir", type=Path)
    enrich = sub.add_parser("enrich-vt", help="perform explicitly opted-in VT report GETs only")
    enrich.add_argument("--ioc-records", type=Path, required=True); enrich.add_argument("--output-dir", type=Path, required=True)
    enrich.add_argument("--env-file", type=Path); enrich.add_argument("--live-opt-in", action="store_true")
    enrich.add_argument("--max-requests", type=int); enrich.add_argument("--resume", action="store_true")
    validate_vt = sub.add_parser("validate-enrichment", help="independently validate VT artifacts")
    validate_vt.add_argument("--run-dir", type=Path, required=True); validate_vt.add_argument("--ioc-records", type=Path, required=True)
    graph = sub.add_parser("build-graph-delta", help="build a versioned non-mutating IOC graph delta")
    graph.add_argument("--ioc-records", type=Path, required=True); graph.add_argument("--vt-enrichment", type=Path); graph.add_argument("--output-dir", type=Path, required=True)
    graph_v = sub.add_parser("validate-graph-delta", help="independently validate graph delta foreign keys")
    graph_v.add_argument("--run-dir", type=Path, required=True); graph_v.add_argument("--mg2-dir", type=Path)
    graph_v.add_argument("--mg2a-dir", type=Path); graph_v.add_argument("--mg2b-dir", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "extract":
        case_ids = set(args.case_id)
        if args.case_ids_file: case_ids.update(line.strip() for line in args.case_ids_file.read_text(encoding="utf-8").splitlines() if line.strip())
        result = run_extraction(args.benchmark_zip, args.output_dir, case_ids or None, args.limit_cases, args.mg2_dir,
                                args.max_source_bytes, benchmark_dir=args.benchmark_dir,
                                mg2a_dir=args.mg2a_dir, mg2b_dir=args.mg2b_dir)
    elif args.command == "validate-extraction": result = validate_extraction(args.run_dir, args.mg2_dir, args.mg2a_dir, args.mg2b_dir)
    elif args.command == "enrich-vt": result = enrich_records(args.ioc_records, args.output_dir, VTConfig.from_sources(args.env_file), args.live_opt_in, args.max_requests, args.resume)
    elif args.command == "validate-enrichment": result = validate_enrichment(args.run_dir, args.ioc_records)
    elif args.command == "build-graph-delta": result = build_graph_delta(args.ioc_records, args.output_dir, args.vt_enrichment)
    else: result = validate_graph_delta(args.run_dir, args.mg2_dir, args.mg2a_dir, args.mg2b_dir)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("valid", True) else 1

