"""DocumentInventory contract — produced by DocumentInventoryAgent (step 2a)."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict


class DocumentType(str, Enum):
    markdown = "markdown"
    text = "text"
    pdf_text = "pdf_text"
    openapi = "openapi"
    swagger = "swagger"
    asyncapi = "asyncapi"
    image = "image"
    diagram_drawio = "diagram_drawio"
    diagram_lucid = "diagram_lucid"
    binary = "binary"
    bundle = "bundle"
    unknown = "unknown"


class DocumentTrack(str, Enum):
    text = "text"
    parsed = "parsed"
    vision = "vision"
    bundle_index = "bundle_index"
    skipped = "skipped"


class RelevanceBand(str, Enum):
    high = "high"
    medium = "medium"
    low = "low"
    skip = "skip"


class TriageMethod(str, Enum):
    heuristic = "heuristic"
    llm = "llm"


class DocumentEntry(BaseModel):
    """Inventory entry for a single document — or, when type=bundle, for a
    family of similar sibling files indexed as one unit."""

    model_config = ConfigDict(extra="forbid")

    doc_id: str
    path: str
    type: DocumentType
    track: DocumentTrack
    size_bytes: int
    skip_reason: str | None = None
    relevance_band: RelevanceBand
    relevance_reason: str
    triage_method: TriageMethod
    # For type=bundle: every file in the family. The indexer reads samples
    # plus the manifest list to produce one summary covering the bundle.
    member_paths: list[str] = []
    # For type=bundle: 3-5 representative files the indexer reads in detail.
    sampled_paths: list[str] = []


class DocumentInventory(BaseModel):
    """Inventory of all documents found in the repository or supplied externally."""

    model_config = ConfigDict(extra="forbid")

    documents: list[DocumentEntry]

    def passes_quality_gate(self) -> bool:
        """Document inventory must be present (empty is valid — no-docs is a valid state)."""
        return True
