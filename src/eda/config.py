from __future__ import annotations

import json
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class PipelineConfig:
    archive_path: Path
    ground_truth_path: Path
    output_dir: Path
    extracted_root: Path | None = None
    cache_metadata_path: Path | None = None
    protected_dataset_root: Path | None = None
    tokenizer: str = "unicode_wordpunct_v1"
    context_budget: int | None = None
    max_text_bytes: int = 16 * 1024 * 1024
    near_duplicate_threshold: float = 0.85
    shingle_size: int = 5
    seed: int = 42
    static_analysis: bool = False
    max_findings_per_rule_per_file: int = 100

    @classmethod
    def from_json(cls, path: Path) -> "PipelineConfig":
        raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        path_fields = {
            "archive_path",
            "ground_truth_path",
            "output_dir",
            "extracted_root",
            "cache_metadata_path",
            "protected_dataset_root",
        }
        known = {field.name for field in fields(cls)}
        unknown = sorted(set(raw) - known)
        if unknown:
            raise ValueError(f"Unknown configuration keys: {', '.join(unknown)}")
        for key in path_fields:
            if raw.get(key) is not None:
                raw[key] = Path(raw[key])
        return cls(**raw)

    def with_overrides(self, **overrides: Any) -> "PipelineConfig":
        return replace(self, **{key: value for key, value in overrides.items() if value is not None})

    def resolved(self) -> "PipelineConfig":
        def resolve(value: Path | None) -> Path | None:
            return value.expanduser().resolve() if value is not None else None

        return replace(
            self,
            archive_path=resolve(self.archive_path),
            ground_truth_path=resolve(self.ground_truth_path),
            output_dir=resolve(self.output_dir),
            extracted_root=resolve(self.extracted_root),
            cache_metadata_path=resolve(self.cache_metadata_path),
            protected_dataset_root=resolve(self.protected_dataset_root),
        )

    def validate(self) -> None:
        if not self.archive_path.is_file():
            raise ValueError(f"Archive does not exist: {self.archive_path}")
        if not self.ground_truth_path.is_file():
            raise ValueError(f"Ground truth does not exist: {self.ground_truth_path}")
        if self.extracted_root is not None and not self.extracted_root.is_dir():
            raise ValueError(f"Extracted root does not exist: {self.extracted_root}")
        if self.context_budget is not None and self.context_budget <= 0:
            raise ValueError("context_budget must be positive")
        if self.max_text_bytes <= 0:
            raise ValueError("max_text_bytes must be positive")
        if not 0.0 < self.near_duplicate_threshold <= 1.0:
            raise ValueError("near_duplicate_threshold must be in (0, 1]")
        if self.shingle_size <= 0:
            raise ValueError("shingle_size must be positive")
        if self.max_findings_per_rule_per_file <= 0:
            raise ValueError("max_findings_per_rule_per_file must be positive")
        if self.protected_dataset_root is not None:
            try:
                self.output_dir.relative_to(self.protected_dataset_root)
            except ValueError:
                pass
            else:
                raise ValueError(
                    f"Refusing to write inside protected dataset root: {self.output_dir}"
                )
        if self.output_dir.exists():
            raise ValueError(f"Refusing to use an existing output directory: {self.output_dir}")

