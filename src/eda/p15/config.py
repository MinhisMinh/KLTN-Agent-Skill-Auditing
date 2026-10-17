from __future__ import annotations

import json
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class P15Config:
    input_dir: Path
    output_dir: Path
    seed: int = 42
    train_fraction: float = 0.70
    validation_fraction: float = 0.15
    test_fraction: float = 0.15
    confidence_level: float = 0.95
    labels: tuple[str, ...] = ("normal", "suspicious", "malicious")
    largest_clusters_limit: int = 50
    context_budgets: tuple[int, ...] = (8192, 16384, 32768, 65536)
    checkpoint2_dir: Path | None = None
    checkpoint3_dir: Path | None = None
    checkpoint4_dir: Path | None = None

    @classmethod
    def from_json(cls, path: Path) -> "P15Config":
        raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        known = {field.name for field in fields(cls)}
        unknown = sorted(set(raw) - known)
        if unknown:
            raise ValueError(f"Unknown P1.5 configuration keys: {', '.join(unknown)}")
        for name in ("input_dir", "output_dir", "checkpoint2_dir", "checkpoint3_dir", "checkpoint4_dir"):
            if name in raw:
                raw[name] = Path(raw[name]) if raw[name] is not None else None
        if "labels" in raw:
            raw["labels"] = tuple(raw["labels"])
        if "context_budgets" in raw:
            raw["context_budgets"] = tuple(int(value) for value in raw["context_budgets"])
        return cls(**raw)

    def resolved(self) -> "P15Config":
        return P15Config(
            input_dir=self.input_dir.expanduser().resolve(),
            output_dir=self.output_dir.expanduser().resolve(),
            seed=self.seed,
            train_fraction=self.train_fraction,
            validation_fraction=self.validation_fraction,
            test_fraction=self.test_fraction,
            confidence_level=self.confidence_level,
            labels=self.labels,
            largest_clusters_limit=self.largest_clusters_limit,
            context_budgets=self.context_budgets,
            checkpoint2_dir=self.checkpoint2_dir.expanduser().resolve() if self.checkpoint2_dir else None,
            checkpoint3_dir=self.checkpoint3_dir.expanduser().resolve() if self.checkpoint3_dir else None,
            checkpoint4_dir=self.checkpoint4_dir.expanduser().resolve() if self.checkpoint4_dir else None,
        )

    @property
    def fractions(self) -> tuple[float, float, float]:
        return self.train_fraction, self.validation_fraction, self.test_fraction

    def validate_paths(self, require_inputs: bool = True) -> None:
        if require_inputs and not self.input_dir.is_dir():
            raise ValueError(f"P1 input directory does not exist: {self.input_dir}")
        if self.output_dir.exists():
            raise ValueError(f"Refusing to use an existing output directory: {self.output_dir}")
        try:
            self.output_dir.relative_to(self.input_dir)
        except ValueError:
            pass
        else:
            raise ValueError("Output directory must not be inside the P1 input directory")
        if abs(sum(self.fractions) - 1.0) > 1e-9 or any(value <= 0 for value in self.fractions):
            raise ValueError("Train, validation and test fractions must be positive and sum to 1")
        if not 0.0 < self.confidence_level < 1.0:
            raise ValueError("confidence_level must be in (0, 1)")
        if len(set(self.labels)) != len(self.labels) or not self.labels:
            raise ValueError("labels must be non-empty and unique")
        if self.largest_clusters_limit <= 0:
            raise ValueError("largest_clusters_limit must be positive")
        if (
            not self.context_budgets
            or any(value <= 0 for value in self.context_budgets)
            or tuple(sorted(set(self.context_budgets))) != self.context_budgets
        ):
            raise ValueError("context_budgets must be positive, unique and increasing")

