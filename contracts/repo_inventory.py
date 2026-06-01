"""RepoInventory contract — produced by RepoScannerAgent (step 1a)."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict


class ComponentType(str, Enum):
    service = "service"
    pipeline = "pipeline"
    infra = "infra"
    worker = "worker"
    library = "library"
    tool = "tool"
    unknown = "unknown"


class ComponentEntry(BaseModel):
    """A single discovered component from the repository scan."""

    model_config = ConfigDict(extra="forbid")

    id: str
    type: ComponentType
    paths: list[str]
    hint_runtime: str
    hint_language: str
    hint_entry_points: list[str] = []
    risk_signals: list[str] = []


class RepoInventory(BaseModel):
    """High-level inventory of all meaningful units discovered in the repository."""

    model_config = ConfigDict(extra="forbid")

    target_path: str
    scan_timestamp: datetime
    components: list[ComponentEntry]
    unclassified_paths: list[str] = []

    def passes_quality_gate(self) -> bool:
        """At least one component must be discovered."""
        return len(self.components) >= 1
