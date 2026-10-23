"""Language-neutral structural entities for MG1 multilingual v2.

The dataclasses in this module contain syntax metadata only.  They never hold
or expose complete source snippets and they make no runtime-resolution claim.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class NormalizedEntityKind(str, Enum):
    MODULE = "MODULE"
    FUNCTION = "FUNCTION"
    CLASS = "CLASS"
    IMPORT = "IMPORT"
    CALL = "CALL"
    COMMAND = "COMMAND"
    ASSIGNMENT = "ASSIGNMENT"
    CONDITIONAL = "CONDITIONAL"
    LOOP = "LOOP"
    TRY = "TRY"
    DATA_LITERAL = "DATA_LITERAL"
    CONFIG_ENTRY = "CONFIG_ENTRY"
    OTHER = "OTHER"


@dataclass(frozen=True)
class SourceSpan:
    line_start: int
    line_end: int
    column_start: int | None
    column_end: int | None

    def __post_init__(self) -> None:
        if self.line_start < 1 or self.line_end < self.line_start:
            raise ValueError("invalid source line span")
        if (self.column_start is None) != (self.column_end is None):
            raise ValueError("partial source column span")
        if self.column_start is not None and (
            self.column_start < 0
            or self.column_end is None
            or self.column_end < 0
            or (self.line_start == self.line_end and self.column_end < self.column_start)
        ):
            raise ValueError("invalid source column span")


@dataclass(frozen=True)
class StructuralEntity:
    native_kind: str
    normalized_kind: NormalizedEntityKind
    span: SourceSpan
    parent_index: int | None
    syntactic_symbol: str | None = None
    resolution_status: str = "NOT_APPLICABLE"
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ParseResult:
    language_id: str
    parser_name: str
    parser_version: str
    parse_status: str
    root_kind: str | None
    entities: tuple[StructuralEntity, ...] = ()
    max_observed_depth: int = 0
    error_type: str | None = None
    elapsed_ms: float | None = None

    @property
    def is_structurally_available(self) -> bool:
        return self.parse_status in {
            "parsed",
            "parsed_entity_limit_exceeded",
            "parsed_depth_limit_exceeded",
        }


def bounded_symbol(value: str | None, limit: int = 256) -> str | None:
    """Return a bounded syntactic identifier, never a full source excerpt."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return cleaned if len(cleaned) <= limit else cleaned[:limit]
