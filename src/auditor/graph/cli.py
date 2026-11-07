"""Command-line interface for versioned evidence-graph stages."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .builder import build_graph
from .mg1_ast import build_mg1_graph
from .mg1_multilang import build_mg1_multilang_graph
from .mg1_multilang_validation import validate_mg1_multilang_directory
from .rsa_adapter import build_mg1_rsa, compare_mg1_rsa, inventory_rsa_dataset, validate_mg1_rsa
from .mg2_builder import build_mg2a_operations
from .mg2a_multilang_builder import build_mg2a_multilang
from .mg2a_multilang_validation import validate_mg2a_multilang_directory
from .mg2_validation import validate_mg2a_directory
from .mg2b_builder import build_mg2b_dataflow
from .mg2b_validation import validate_mg2b_directory
from .mg2b_multilang_builder import build_mg2b_multilang
from .mg2b_multilang_validation import validate_mg2b_multilang_directory
from .mg2_policy import load_policy
from .mg2c_builder import build_mg2c_assessments
from .mg2c_validation import validate_mg2c_directory
from .mg2_integration import build_mg2_integration, validate_mg2_integration
from .mg2_integration_multilang_builder import build_mg2_integration_multilang
from .mg2_integration_multilang_validation import validate_mg2_integration_multilang
from .mg3_builder import build_mg3_candidates
from .mg3_validation import validate_mg3_directory
from .mg4_builder import adjudicate_mg4, evaluate_mg4, export_mg4_dataset, prepare_mg4
from .mg4_validation import validate_mg4_directory
from .mg5_builder import build_mg5_features, train_mg5_baselines
from .mg5_validation import validate_mg5_directory
from .validation import validate_graph_directory


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build and validate evidence-graph stages")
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
    mg1_multilang = subparsers.add_parser(
        "build-mg1-multilang",
        help="build safe multilingual MG1 v2 structure and normalized callsites",
    )
    mg1_multilang.add_argument("--mg0-dir", type=Path, required=True)
    mg1_multilang.add_argument("--p1-dir", type=Path, required=True)
    mg1_multilang.add_argument("--archive-path", type=Path, required=True)
    mg1_multilang.add_argument("--output-dir", type=Path, required=True)
    mg1_multilang.add_argument("--mg1-v1-dir", type=Path)
    mg1_multilang.add_argument("--max-entities-per-file", type=int, default=10_000)
    mg1_multilang.add_argument("--max-source-bytes", type=int, default=16_777_216)
    mg1_multilang.add_argument("--max-ast-depth", type=int, default=512)
    mg1_multilang.add_argument("--max-parse-millis", type=int, default=5_000)
    validate_mg1_multilang = subparsers.add_parser(
        "validate-mg1-multilang",
        help="validate MG1 multilingual v2 graph, coverage, and callsite artifacts",
    )
    validate_mg1_multilang.add_argument("--graph-dir", type=Path, required=True)
    rsa_inventory = subparsers.add_parser(
        "inventory-rsa", help="create a read-only inventory of Runtime Skill Audit packages"
    )
    rsa_inventory.add_argument("--dataset-root", type=Path, required=True)
    rsa_inventory.add_argument("--output-dir", type=Path, required=True)
    rsa_build = subparsers.add_parser(
        "build-mg1-rsa", help="run baseline or extended MG1 extraction over an RSA inventory"
    )
    rsa_build.add_argument("--inventory-dir", type=Path, required=True)
    rsa_build.add_argument("--mode", choices=("baseline", "extended"), required=True)
    rsa_build.add_argument("--output-dir", type=Path, required=True)
    rsa_build.add_argument("--limit-per-class", type=int)
    rsa_validate = subparsers.add_parser(
        "validate-mg1-rsa", help="validate RSA MG1 facts and inventory provenance"
    )
    rsa_validate.add_argument("--run-dir", type=Path, required=True)
    rsa_validate.add_argument("--inventory-dir", type=Path, required=True)
    rsa_compare = subparsers.add_parser(
        "compare-mg1-rsa", help="compare descriptive baseline and extended RSA coverage"
    )
    rsa_compare.add_argument("--baseline-dir", type=Path, required=True)
    rsa_compare.add_argument("--extended-dir", type=Path, required=True)
    rsa_compare.add_argument("--output-dir", type=Path, required=True)
    mg2a = subparsers.add_parser(
        "build-mg2a", help="extract compact MG2A security-operation evidence from MG1"
    )
    mg2a.add_argument("--mg1-dir", type=Path, required=True)
    mg2a.add_argument("--p1-dir", type=Path, required=True)
    mg2a.add_argument("--archive-path", type=Path, required=True)
    mg2a.add_argument("--output-dir", type=Path, required=True)
    mg2a.add_argument("--limit-cases", type=int)
    mg2a.add_argument("--max-source-bytes", type=int, default=16_777_216)
    validate = subparsers.add_parser("validate", help="validate an existing MG0 graph directory")
    validate.add_argument("--graph-dir", type=Path, required=True)
    validate_mg2a = subparsers.add_parser("validate-mg2a", help="validate an MG2A artifact directory")
    validate_mg2a.add_argument("--mg2a-dir", type=Path, required=True)
    validate_mg2a.add_argument("--mg1-dir", type=Path)
    mg2a_multilang = subparsers.add_parser(
        "build-mg2a-multilang",
        help="build conservative non-Python MG2A v2 operation evidence",
    )
    mg2a_multilang.add_argument("--mg1-multilang-dir", type=Path, required=True)
    mg2a_multilang.add_argument("--mg2a-v1-dir", type=Path, required=True)
    mg2a_multilang.add_argument("--output-dir", type=Path, required=True)
    mg2a_multilang.add_argument("--review-per-stratum", type=int, default=25)
    validate_mg2a_multilang = subparsers.add_parser(
        "validate-mg2a-multilang",
        help="validate MG2A multilingual v2 operations and graph delta",
    )
    validate_mg2a_multilang.add_argument("--mg2a-dir", type=Path, required=True)
    validate_mg2a_multilang.add_argument("--mg1-multilang-dir", type=Path)
    validate_mg2a_multilang.add_argument("--mg2a-v1-dir", type=Path)
    mg2b = subparsers.add_parser(
        "build-mg2b", help="build conservative intraprocedural MG2B def-use evidence"
    )
    mg2b.add_argument("--mg2a-dir", type=Path, required=True)
    mg2b.add_argument("--p1-dir", type=Path, required=True)
    mg2b.add_argument("--archive-path", type=Path, required=True)
    mg2b.add_argument("--output-dir", type=Path, required=True)
    mg2b.add_argument("--max-source-bytes", type=int, default=16_777_216)
    mg2b.add_argument("--max-statements-per-scope", type=int, default=10_000)
    mg2b.add_argument("--max-flows-per-file", type=int, default=10_000)
    validate_mg2b = subparsers.add_parser("validate-mg2b", help="validate an MG2B artifact directory")
    validate_mg2b.add_argument("--mg2b-dir", type=Path, required=True)
    validate_mg2b.add_argument("--mg2a-dir", type=Path)
    mg2b_multilang = subparsers.add_parser(
        "build-mg2b-multilang",
        help="build conservative Shell/JavaScript/TypeScript MG2B v2 dataflow evidence",
    )
    mg2b_multilang.add_argument("--mg1-multilang-dir", type=Path, required=True)
    mg2b_multilang.add_argument("--mg2a-multilang-dir", type=Path, required=True)
    mg2b_multilang.add_argument("--mg2b-v1-dir", type=Path, required=True)
    mg2b_multilang.add_argument("--output-dir", type=Path, required=True)
    mg2b_multilang.add_argument("--max-source-bytes", type=int, default=16_777_216)
    mg2b_multilang.add_argument("--max-statements-per-file", type=int, default=10_000)
    mg2b_multilang.add_argument("--max-ast-nodes-per-file", type=int, default=100_000)
    mg2b_multilang.add_argument("--max-propagation-depth", type=int, default=256)
    mg2b_multilang.add_argument("--max-candidate-pairs-per-file", type=int, default=10_000)
    mg2b_multilang.add_argument("--review-per-stratum", type=int, default=10)
    mg2b_multilang.add_argument(
        "--max-files-per-language", type=int,
        help="deterministic trial mode; omit for the complete build",
    )
    validate_mg2b_multilang = subparsers.add_parser(
        "validate-mg2b-multilang",
        help="validate MG2B multilingual v2 flows, evidence, provenance, and graph integrity",
    )
    validate_mg2b_multilang.add_argument("--mg2b-dir", type=Path, required=True)
    validate_mg2b_multilang.add_argument("--mg1-multilang-dir", type=Path)
    validate_mg2b_multilang.add_argument("--mg2a-multilang-dir", type=Path)
    mg2c = subparsers.add_parser(
        "assess-mg2c", help="assess MG2A operations against an optional trusted policy"
    )
    mg2c.add_argument("--mg2a-dir", type=Path, required=True)
    mg2c.add_argument("--mg2b-dir", type=Path, required=True)
    mg2c.add_argument("--policy-file", type=Path)
    mg2c.add_argument("--output-dir", type=Path, required=True)
    validate_mg2c = subparsers.add_parser("validate-mg2c", help="validate an MG2C artifact directory")
    validate_mg2c.add_argument("--mg2c-dir", type=Path, required=True)
    validate_mg2c.add_argument("--mg2a-dir", type=Path)
    validate_mg2c.add_argument("--policy-file", type=Path)
    integrate_mg2 = subparsers.add_parser(
        "integrate-mg2", help="validate MG2 end to end and publish the stable MG3 input contract"
    )
    integrate_mg2.add_argument("--mg1-dir", type=Path, required=True)
    integrate_mg2.add_argument("--mg2a-dir", type=Path, required=True)
    integrate_mg2.add_argument("--mg2b-dir", type=Path, required=True)
    integrate_mg2.add_argument("--mg2c-dir", type=Path, required=True)
    integrate_mg2.add_argument("--policy-file", type=Path)
    integrate_mg2.add_argument("--output-dir", type=Path, required=True)
    validate_mg2 = subparsers.add_parser(
        "validate-mg2", help="validate an MG2 integration bundle and all referenced stages"
    )
    validate_mg2.add_argument("--integration-dir", type=Path, required=True)
    validate_mg2.add_argument("--mg1-dir", type=Path)
    validate_mg2.add_argument("--mg2a-dir", type=Path)
    validate_mg2.add_argument("--mg2b-dir", type=Path)
    validate_mg2.add_argument("--mg2c-dir", type=Path)
    validate_mg2.add_argument("--policy-file", type=Path)
    integrate_mg2_multilang = subparsers.add_parser(
        "build-mg2-integration-multilang",
        help="build the provenance-preserving unified multilingual MG2 v2 interface",
    )
    integrate_mg2_multilang.add_argument("--mg1-multilang-dir", type=Path, required=True)
    integrate_mg2_multilang.add_argument("--mg2a-multilang-dir", type=Path, required=True)
    integrate_mg2_multilang.add_argument("--mg2b-multilang-dir", type=Path, required=True)
    integrate_mg2_multilang.add_argument("--mg2a-v1-dir", type=Path, required=True)
    integrate_mg2_multilang.add_argument("--mg2b-v1-dir", type=Path, required=True)
    integrate_mg2_multilang.add_argument("--mg2c-v1-dir", type=Path)
    integrate_mg2_multilang.add_argument("--representative-trial", action="store_true")
    integrate_mg2_multilang.add_argument("--output-dir", type=Path, required=True)
    validate_mg2_multilang = subparsers.add_parser(
        "validate-mg2-integration-multilang",
        help="independently validate a unified multilingual MG2 v2 bundle",
    )
    validate_mg2_multilang.add_argument("--integration-dir", type=Path, required=True)
    validate_mg2_multilang.add_argument("--mg1-multilang-dir", type=Path)
    validate_mg2_multilang.add_argument("--mg2a-multilang-dir", type=Path)
    validate_mg2_multilang.add_argument("--mg2b-multilang-dir", type=Path)
    validate_mg2_multilang.add_argument("--mg2a-v1-dir", type=Path)
    validate_mg2_multilang.add_argument("--mg2b-v1-dir", type=Path)
    validate_mg2_multilang.add_argument("--mg2c-v1-dir", type=Path)
    mg3 = subparsers.add_parser(
        "build-mg3", help="generate evidence-grounded MG3 risk-edge candidates from validated MG2"
    )
    mg3.add_argument("--mg2-integration-dir", type=Path, required=True)
    mg3.add_argument("--output-dir", type=Path, required=True)
    mg3.add_argument("--limit-cases", type=int)
    mg3.add_argument("--policy-file", type=Path)
    validate_mg3 = subparsers.add_parser(
        "validate-mg3", help="validate MG3 candidates, evidence, provenance, and source compatibility"
    )
    validate_mg3.add_argument("--mg3-dir", type=Path, required=True)
    validate_mg3.add_argument("--mg2-integration-dir", type=Path)
    validate_mg3.add_argument("--policy-file", type=Path)
    prepare_mg4_parser = subparsers.add_parser(
        "prepare-mg4", help="prepare a deterministic MG4 human-review queue"
    )
    prepare_mg4_parser.add_argument("--mg3-dir", type=Path, required=True)
    prepare_mg4_parser.add_argument("--output-dir", type=Path, required=True)
    prepare_mg4_parser.add_argument("--sample-size", type=int)
    prepare_mg4_parser.add_argument("--seed", type=int, default=42)
    prepare_mg4_parser.add_argument(
        "--sampling-mode", choices=("random", "stratified"), default="stratified"
    )
    prepare_mg4_parser.add_argument("--split-manifest", type=Path)
    prepare_mg4_parser.add_argument("--family-aware", action="store_true")
    prepare_mg4_parser.add_argument("--mg2-integration-dir", type=Path)
    prepare_mg4_parser.add_argument("--policy-file", type=Path)
    validate_mg4_parser = subparsers.add_parser(
        "validate-mg4", help="validate an MG4 queue, adjudication, evaluation, or dataset"
    )
    validate_mg4_parser.add_argument("--mg4-dir", type=Path, required=True)
    validate_mg4_parser.add_argument("--mg3-dir", type=Path)
    validate_mg4_parser.add_argument("--mg2-integration-dir", type=Path)
    validate_mg4_parser.add_argument("--policy-file", type=Path)
    adjudicate = subparsers.add_parser(
        "adjudicate-mg4", help="validate independent reviews and export adjudicated MG4 labels"
    )
    adjudicate.add_argument("--mg4-dir", type=Path, required=True)
    adjudicate.add_argument("--mg3-dir", type=Path, required=True)
    adjudicate.add_argument("--annotation-file", type=Path, action="append", required=True)
    adjudicate.add_argument("--output-dir", type=Path, required=True)
    adjudicate.add_argument("--mg2-integration-dir", type=Path)
    adjudicate.add_argument("--policy-file", type=Path)
    evaluate = subparsers.add_parser(
        "evaluate-mg4", help="evaluate MG3 candidate quality against reviewed MG4 labels"
    )
    evaluate.add_argument("--mg3-dir", type=Path, required=True)
    evaluate.add_argument("--adjudication-dir", type=Path, required=True)
    evaluate.add_argument("--output-dir", type=Path, required=True)
    evaluate.add_argument("--reference-file", type=Path)
    evaluate.add_argument("--reference-complete", action="store_true")
    evaluate.add_argument("--seed", type=int, default=42)
    evaluate.add_argument("--bootstrap-repetitions", type=int, default=1000)
    export = subparsers.add_parser(
        "export-mg4-dataset", help="export only binary-eligible adjudicated edges"
    )
    export.add_argument("--mg3-dir", type=Path, required=True)
    export.add_argument("--adjudication-dir", type=Path, required=True)
    export.add_argument("--split-manifest", type=Path, required=True)
    export.add_argument("--output-dir", type=Path, required=True)
    mg5_features = subparsers.add_parser(
        "build-mg5-features", help="build deterministic label-free MG5 candidate features"
    )
    mg5_features.add_argument("--mg3-dir", type=Path, required=True)
    mg5_features.add_argument("--mg2-integration-dir", type=Path, required=True)
    mg5_features.add_argument("--output-dir", type=Path, required=True)
    mg5_features.add_argument("--policy-file", type=Path)
    mg5_train = subparsers.add_parser(
        "train-mg5", help="run leakage-safe MG5 rule and optional tabular baselines"
    )
    mg5_train.add_argument("--features-dir", type=Path, required=True)
    mg5_train.add_argument("--mg4-dataset-dir", type=Path, required=True)
    mg5_train.add_argument("--split-manifest", type=Path, required=True)
    mg5_train.add_argument("--output-dir", type=Path, required=True)
    mg5_train.add_argument("--seed", type=int, default=42)
    mg5_train.add_argument("--bootstrap-repetitions", type=int, default=500)
    mg5_train.add_argument("--policy-file", type=Path)
    mg5_validate = subparsers.add_parser(
        "validate-mg5", help="validate an MG5 feature or baseline artifact directory"
    )
    mg5_validate.add_argument("--mg5-dir", type=Path, required=True)
    mg5_validate.add_argument("--mg3-dir", type=Path)
    mg5_validate.add_argument("--mg2-integration-dir", type=Path)
    mg5_validate.add_argument("--policy-file", type=Path)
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
    elif args.command == "build-mg1-multilang":
        result = build_mg1_multilang_graph(
            mg0_dir=args.mg0_dir,
            p1_dir=args.p1_dir,
            archive_path=args.archive_path,
            output_dir=args.output_dir,
            mg1_v1_dir=args.mg1_v1_dir,
            max_entities_per_file=args.max_entities_per_file,
            max_source_bytes=args.max_source_bytes,
            max_ast_depth=args.max_ast_depth,
            max_parse_millis=args.max_parse_millis,
        )
    elif args.command == "validate-mg1-multilang":
        result = validate_mg1_multilang_directory(args.graph_dir)
    elif args.command == "inventory-rsa":
        result = inventory_rsa_dataset(args.dataset_root, args.output_dir)
    elif args.command == "build-mg1-rsa":
        result = build_mg1_rsa(
            inventory_dir=args.inventory_dir,
            mode=args.mode,
            output_dir=args.output_dir,
            limit_per_class=args.limit_per_class,
        )
    elif args.command == "validate-mg1-rsa":
        result = validate_mg1_rsa(args.run_dir, args.inventory_dir)
    elif args.command == "compare-mg1-rsa":
        result = compare_mg1_rsa(args.baseline_dir, args.extended_dir, args.output_dir)
    elif args.command == "build-mg2a":
        result = build_mg2a_operations(
            mg1_dir=args.mg1_dir,
            p1_dir=args.p1_dir,
            archive_path=args.archive_path,
            output_dir=args.output_dir,
            limit_cases=args.limit_cases,
            max_source_bytes=args.max_source_bytes,
        )
    elif args.command == "validate-mg2a":
        result = validate_mg2a_directory(args.mg2a_dir, args.mg1_dir)
    elif args.command == "build-mg2a-multilang":
        result = build_mg2a_multilang(
            mg1_multilang_dir=args.mg1_multilang_dir,
            mg2a_v1_dir=args.mg2a_v1_dir,
            output_dir=args.output_dir,
            review_per_stratum=args.review_per_stratum,
        )
    elif args.command == "validate-mg2a-multilang":
        result = validate_mg2a_multilang_directory(
            args.mg2a_dir,
            mg1_multilang_dir=args.mg1_multilang_dir,
            mg2a_v1_dir=args.mg2a_v1_dir,
        )
    elif args.command == "build-mg2b":
        result = build_mg2b_dataflow(
            mg2a_dir=args.mg2a_dir,
            p1_dir=args.p1_dir,
            archive_path=args.archive_path,
            output_dir=args.output_dir,
            max_source_bytes=args.max_source_bytes,
            max_statements_per_scope=args.max_statements_per_scope,
            max_flows_per_file=args.max_flows_per_file,
        )
    elif args.command == "validate-mg2b":
        result = validate_mg2b_directory(args.mg2b_dir, args.mg2a_dir)
    elif args.command == "build-mg2b-multilang":
        result = build_mg2b_multilang(
            mg1_multilang_dir=args.mg1_multilang_dir,
            mg2a_multilang_dir=args.mg2a_multilang_dir,
            mg2b_v1_dir=args.mg2b_v1_dir,
            output_dir=args.output_dir,
            max_source_bytes=args.max_source_bytes,
            max_statements_per_file=args.max_statements_per_file,
            max_ast_nodes_per_file=args.max_ast_nodes_per_file,
            max_propagation_depth=args.max_propagation_depth,
            max_candidate_pairs_per_file=args.max_candidate_pairs_per_file,
            review_per_stratum=args.review_per_stratum,
            max_files_per_language=args.max_files_per_language,
        )
    elif args.command == "validate-mg2b-multilang":
        result = validate_mg2b_multilang_directory(
            args.mg2b_dir,
            mg1_multilang_dir=args.mg1_multilang_dir,
            mg2a_multilang_dir=args.mg2a_multilang_dir,
        )
    elif args.command == "assess-mg2c":
        result = build_mg2c_assessments(
            mg2a_dir=args.mg2a_dir,
            mg2b_dir=args.mg2b_dir,
            policy_file=args.policy_file,
            output_dir=args.output_dir,
        )
    elif args.command == "validate-mg2c":
        policy = load_policy(args.policy_file) if args.policy_file is not None else None
        result = validate_mg2c_directory(args.mg2c_dir, args.mg2a_dir, policy)
    elif args.command == "integrate-mg2":
        result = build_mg2_integration(
            mg1_dir=args.mg1_dir,
            mg2a_dir=args.mg2a_dir,
            mg2b_dir=args.mg2b_dir,
            mg2c_dir=args.mg2c_dir,
            policy_file=args.policy_file,
            output_dir=args.output_dir,
        )
    elif args.command == "validate-mg2":
        result = validate_mg2_integration(
            args.integration_dir,
            mg1_dir=args.mg1_dir,
            mg2a_dir=args.mg2a_dir,
            mg2b_dir=args.mg2b_dir,
            mg2c_dir=args.mg2c_dir,
            policy_file=args.policy_file,
        )
    elif args.command == "build-mg2-integration-multilang":
        result = build_mg2_integration_multilang(
            mg1_multilang_dir=args.mg1_multilang_dir,
            mg2a_multilang_dir=args.mg2a_multilang_dir,
            mg2b_multilang_dir=args.mg2b_multilang_dir,
            mg2a_v1_dir=args.mg2a_v1_dir,
            mg2b_v1_dir=args.mg2b_v1_dir,
            mg2c_v1_dir=args.mg2c_v1_dir,
            representative_trial=args.representative_trial,
            output_dir=args.output_dir,
        )
    elif args.command == "validate-mg2-integration-multilang":
        result = validate_mg2_integration_multilang(
            args.integration_dir,
            mg1_multilang_dir=args.mg1_multilang_dir,
            mg2a_multilang_dir=args.mg2a_multilang_dir,
            mg2b_multilang_dir=args.mg2b_multilang_dir,
            mg2a_v1_dir=args.mg2a_v1_dir,
            mg2b_v1_dir=args.mg2b_v1_dir,
            mg2c_v1_dir=args.mg2c_v1_dir,
        )
    elif args.command == "build-mg3":
        result = build_mg3_candidates(
            mg2_integration_dir=args.mg2_integration_dir,
            output_dir=args.output_dir,
            limit_cases=args.limit_cases,
            policy_file=args.policy_file,
        )
    elif args.command == "validate-mg3":
        result = validate_mg3_directory(
            args.mg3_dir, args.mg2_integration_dir, args.policy_file
        )
    elif args.command == "prepare-mg4":
        result = prepare_mg4(
            mg3_dir=args.mg3_dir,
            output_dir=args.output_dir,
            sample_size=args.sample_size,
            seed=args.seed,
            sampling_mode=args.sampling_mode,
            split_manifest=args.split_manifest,
            family_aware=args.family_aware,
            mg2_integration_dir=args.mg2_integration_dir,
            policy_file=args.policy_file,
        )
    elif args.command == "validate-mg4":
        result = validate_mg4_directory(
            args.mg4_dir,
            mg3_dir=args.mg3_dir,
            mg2_integration_dir=args.mg2_integration_dir,
            policy_file=args.policy_file,
        )
    elif args.command == "adjudicate-mg4":
        result = adjudicate_mg4(
            mg4_dir=args.mg4_dir,
            mg3_dir=args.mg3_dir,
            annotation_files=args.annotation_file,
            output_dir=args.output_dir,
            mg2_integration_dir=args.mg2_integration_dir,
            policy_file=args.policy_file,
        )
    elif args.command == "evaluate-mg4":
        result = evaluate_mg4(
            mg3_dir=args.mg3_dir,
            adjudication_dir=args.adjudication_dir,
            output_dir=args.output_dir,
            reference_file=args.reference_file,
            reference_complete=args.reference_complete,
            seed=args.seed,
            bootstrap_repetitions=args.bootstrap_repetitions,
            policy_file=args.policy_file,
        )
    elif args.command == "export-mg4-dataset":
        result = export_mg4_dataset(
            mg3_dir=args.mg3_dir,
            adjudication_dir=args.adjudication_dir,
            split_manifest=args.split_manifest,
            output_dir=args.output_dir,
        )
    elif args.command == "build-mg5-features":
        result = build_mg5_features(
            mg3_dir=args.mg3_dir,
            mg2_integration_dir=args.mg2_integration_dir,
            output_dir=args.output_dir,
            policy_file=args.policy_file,
        )
    elif args.command == "train-mg5":
        result = train_mg5_baselines(
            features_dir=args.features_dir,
            mg4_dataset_dir=args.mg4_dataset_dir,
            split_manifest=args.split_manifest,
            output_dir=args.output_dir,
            seed=args.seed,
            bootstrap_repetitions=args.bootstrap_repetitions,
        )
    elif args.command == "validate-mg5":
        result = validate_mg5_directory(
            args.mg5_dir,
            mg3_dir=args.mg3_dir,
            mg2_integration_dir=args.mg2_integration_dir,
            policy_file=args.policy_file,
        )
    else:
        result = validate_graph_directory(args.graph_dir)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0
