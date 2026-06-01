"""DocumentIndexEntry and DocumentIndex contracts — produced by DocumentIndexerAgent (step 2b)."""

from __future__ import annotations

from enum import Enum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field


class DocumentScope(str, Enum):
    design_doc = "design_doc"
    runbook = "runbook"
    readme = "readme"
    api_spec = "api_spec"
    diagram = "diagram"
    other = "other"


class ApparentAuthority(str, Enum):
    authoritative = "authoritative"
    advisory = "advisory"
    stale = "stale"
    unknown = "unknown"


class InterpretationModality(str, Enum):
    text = "text"
    vision = "vision"


class VisionRegion(BaseModel):
    """A labelled region in a visual document (diagram, image)."""

    model_config = ConfigDict(extra="forbid")

    label: str
    bbox: Annotated[tuple[int, int, int, int], Field()]


class DocumentIndexEntry(BaseModel):
    """Structured index entry for a single document."""

    model_config = ConfigDict(extra="forbid")

    doc_id: str
    summary: str
    components_mentioned: list[str] = []
    flows_mentioned: list[str] = []
    trust_boundaries_mentioned: list[str] = []
    security_controls_described: list[str] = []
    scope: DocumentScope
    apparent_authority: ApparentAuthority
    interpretation_modality: InterpretationModality
    vision_regions: list[VisionRegion] = []

    def passes_quality_gate(self) -> bool:
        """Index entry must have a summary and a doc_id."""
        return bool(self.doc_id and self.summary)


class DocumentIndex(BaseModel):
    """Assembled index across all indexed documents."""

    model_config = ConfigDict(extra="forbid")

    entries: dict[str, DocumentIndexEntry] = {}

    def passes_quality_gate(self) -> bool:
        """Document index can be empty (no relevant docs found)."""
        return True
