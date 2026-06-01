"""EvidenceManifest contract — produced by DocExtractorAgent alongside doc_arch (step 2)."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict


class CoverageLevel(str, Enum):
    comprehensive = "comprehensive"
    partial = "partial"
    sparse = "sparse"
    none = "none"


class QualityLevel(str, Enum):
    high = "high"
    mixed = "mixed"
    low = "low"
    none = "none"


class EvidenceManifest(BaseModel):
    """Summary of available documentation evidence, quality, and gaps."""

    model_config = ConfigDict(extra="forbid")

    doc_count_by_type: dict[str, int] = {}
    coverage: CoverageLevel
    quality: QualityLevel
    gaps: list[str] = []
    notable_artifacts: list[str] = []

    def passes_quality_gate(self) -> bool:
        """EvidenceManifest is always valid once constructed."""
        return True
