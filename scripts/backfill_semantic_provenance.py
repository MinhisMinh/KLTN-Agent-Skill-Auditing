from __future__ import annotations

import argparse
import json
from pathlib import Path

from auditor.semantic.sem2.provenance import backfill_sem2_run


def main() -> None:
    parser = argparse.ArgumentParser(description="Backfill source provenance for a completed SEM2 run")
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(backfill_sem2_run(dataset_root=args.dataset_root, run_dir=args.run_dir, output_dir=args.output_dir), indent=2))


if __name__ == "__main__":
    main()
