from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checkpoint2 import run_checkpoint2
from .checkpoint3 import run_checkpoint3
from .checkpoint4 import run_checkpoint4
from .checkpoint5 import run_checkpoint5
from .config import P15Config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SkillTrustBench P1.5 checkpoint runner")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--checkpoint", type=int, choices=(2, 3, 4, 5), default=2)
    args = parser.parse_args(argv)
    try:
        config = P15Config.from_json(args.config)
        runners = {2: run_checkpoint2, 3: run_checkpoint3, 4: run_checkpoint4, 5: run_checkpoint5}
        runner = runners[args.checkpoint]
        result = runner(config, argv=argv if argv is not None else sys.argv[1:])
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result["counts"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

