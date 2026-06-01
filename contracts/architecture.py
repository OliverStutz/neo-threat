"""ArchitectureOutput contract — produced by CodeArchSynthesizer (step 1),
DocExtractorAgent (step 2), and SynthesizerAgent (step 3)."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict


class ArchitectureSource(str, Enum):
    code = "code"
    doc = "doc"
    synthesized = "synthesized"


class Component(BaseModel):
    """A single architectural component."""

    model_config = ConfigDict(extra="forbid")

    name: str
    type: str
    technology: str
    trust_zone: str
    note: str | None = None
    # True when the synthesizer found code implementing this component.
    # False signals architecture-vs-code drift: the component exists in docs
    # or DFD but no implementation was located in this repository. Downstream
    # perspectives use this flag to apply conservative-assumption scoring.
    present_in_code: bool = True


class DataFlow(BaseModel):
    """A data flow between two components."""

    model_config = ConfigDict(extra="forbid")

    from_: str
    to: str
    protocol: str
    authenticated: bool
    note: str | None = None
    # True when the synthesizer found code implementing this flow.
    # False signals doc/DFD-only flows that conservative-assumption threats
    # should still treat as live until validated otherwise.
    present_in_code: bool = True


class ArchitectureOutput(BaseModel):
    """Unified architectural view produced at steps 1, 2, and 3."""

    model_config = ConfigDict(extra="forbid")

    source: ArchitectureSource
    components: list[Component]
    data_flows: list[DataFlow]
    entry_points: list[str]
    external_dependencies: list[str] = []

    def passes_quality_gate(self) -> bool:
        """Architecture must have at least 1 component, 1 data flow, and 1 entry point."""
        return (
            len(self.components) >= 1
            and len(self.data_flows) >= 1
            and len(self.entry_points) >= 1
        )
