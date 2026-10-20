"""Command-line interface for MG0 graph construction and validation."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .builder import build_graph
from .mg1_ast import build_mg1_graph
from .validation import validate_graph_directory


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build and validate MG0 evidence graphs")
    subparsers = parser.add_subparsers(dest="command", required=True)
    build = subparsers.add_parser("build", help="build an MG0 graph from immutable P1 artifacts")
    build.add_argument("--p1-dir", type=Path, required=True)
    build.add_argument("--output-dir", type=Path, required=True)
    build.add_argument("--limit-cases", type=int)
    mg1 = subparsers.add_parser(
        "build-mg1", help="augment an MG0 graph with direct Python AST structure"
    )
    mg1.add_argument("--mg0-dir", type=Path, required=True)
    mg1.add_argument("--p1-dir", type=Path, required=True)
    mg1.add_argument("--archive-path", type=Path, required=True)
    mg1.add_argument("--output-dir", type=Path, required=True)
    mg1.add_argument("--max-entities-per-file", type=int, default=10_000)
    mg1.add_argument("--max-source-bytes", type=int, default=16_777_216)
    validate = subparsers.add_parser("validate", help="validate an existing MG0 graph directory")
    validate.add_argument("--graph-dir", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "build":
        result = build_graph(args.p1_dir, args.output_dir, limit_cases=args.limit_cases)
    elif args.command == "build-mg1":
        result = build_mg1_graph(
            mg0_dir=args.mg0_dir,
            p1_dir=args.p1_dir,
            archive_path=args.archive_path,
            output_dir=args.output_dir,
            max_entities_per_file=args.max_entities_per_file,
            max_source_bytes=args.max_source_bytes,
        )
    else:
        result = validate_graph_directory(args.graph_dir)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0
