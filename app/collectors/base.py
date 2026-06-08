"""Shared collector contracts for coverage runs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(slots=True)
class CollectorResult:
    source_name: str
    status: str
    raw_file_path: str = ""
    raw_count: int = 0
    normalized_count: int = 0
    errors: list[str] = field(default_factory=list)


class CoverageCollector(Protocol):
    source_name: str

    def fetch(self) -> object:
        """Fetch source data and return raw payload or file metadata."""

    def parse(self, raw: object) -> list[object]:
        """Parse raw payload into source-specific records."""

    def normalize(self, records: list[object]) -> list[object]:
        """Convert parsed records into normalized assets."""

    def save_snapshot(self, raw: object, coverage_run_id: int) -> str:
        """Persist raw source data and return a snapshot path/reference."""
