from __future__ import annotations

import argparse
import json
from pathlib import Path

from auditor.semantic.sem2.result_management import archive_semantic_results


def main() -> None:
    parser = argparse.ArgumentParser(description="Inventory or archive semantic result directories")
    parser.add_argument("--semantic-root", type=Path, default=Path("results/semantic"))
    parser.add_argument("--archive-root", type=Path, default=Path("results/semantic_archive"))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--archive-old", action="store_true")
    args = parser.parse_args()
    result = archive_semantic_results(
        semantic_root=args.semantic_root,
        archive_root=args.archive_root,
        dry_run=args.dry_run,
    )
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
