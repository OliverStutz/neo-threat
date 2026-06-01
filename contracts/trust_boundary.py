"""TrustBoundaryOutput contract — produced by TrustBoundaryAgent (step 4)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class TrustZone(BaseModel):
    """A named zone with a trust level and member components."""

    model_config = ConfigDict(extra="forbid")

    name: str
    trust_level: int  # 0–10
    member_components: list[str]


class BoundaryCrossing(BaseModel):
    """A data crossing between two trust zones."""

    model_config = ConfigDict(extra="forbid")

    from_zone: str
    to_zone: str
    via_component: str
    via_flow: str
    data_type: str


class AttackSurfaceItem(BaseModel):
    """A single attack surface entry derived from boundary analysis."""

    model_config = ConfigDict(extra="forbid")

    description: str
    component: str
    zone: str


class TrustBoundaryOutput(BaseModel):
    """Full trust boundary analysis for the target architecture."""

    model_config = ConfigDict(extra="forbid")

    trust_zones: list[TrustZone]
    boundary_crossings: list[BoundaryCrossing]
    attack_surface: list[AttackSurfaceItem]

    def passes_quality_gate(self) -> bool:
        """Must have at least 2 trust zones, 1 boundary crossing, and 1 attack surface item."""
        return (
            len(self.trust_zones) >= 2
            and len(self.boundary_crossings) >= 1
            and len(self.attack_surface) >= 1
        )
