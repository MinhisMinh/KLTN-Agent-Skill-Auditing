"""Offline CLI: export static case features and provisional triage actions."""
from __future__ import annotations
import argparse
import csv
import json
from pathlib import Path
from .static_features import run_p1_export
from .prefilter import decide

def main() -> int:
    parser = argparse.ArgumentParser(description="KLTN static-only research starter; no Skill execution")
    sub = parser.add_subparsers(dest="command", required=True)
    export = sub.add_parser("extract", help="Read existing P1 Parquet and export safe case-level features")
    export.add_argument("--p1-dir", type=Path, required=True)
    export.add_argument("--out-dir", type=Path, required=True)
    triage = sub.add_parser("triage", help="Provisional REVIEW/UNKNOWN labels, not detector performance")
    triage.add_argument("--features", type=Path, required=True)
    triage.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "extract":
        print(json.dumps(run_p1_export(args.p1_dir, args.out_dir), indent=2))
    else:
        if args.out.exists():
            parser.error(f"Refusing to overwrite {args.out}")
        with args.features.open("r", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["case_id", "action", "rationale"])
            writer.writeheader()
            for row in rows:
                d = decide(row)
                writer.writerow({"case_id": d.case_id, "action": d.action.value, "rationale": d.rationale})
        print(json.dumps({"cases": len(rows), "output": str(args.out)}, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
