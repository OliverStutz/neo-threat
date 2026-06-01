"""ThreatCandidate, PerspectiveSweepOutput, and ThreatCandidateList contracts."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict

from contracts.shared import FindingClass


class PerspectiveType(str, Enum):
    service = "service"
    pipeline = "pipeline"
    iac = "iac"
    worker = "worker"
    library = "library"
    openapi_spec = "openapi_spec"
    architecture_wide = "architecture_wide"
    dfd_view = "dfd_view"
    documentation_gap = "documentation_gap"


class Manifestation(BaseModel):
    """A per-component manifestation of a single root-cause defect.

    Used by the consolidator to attach component-specific facts to a root
    candidate without splitting one defect into many duplicate candidates.
    """

    model_config = ConfigDict(extra="forbid")

    affected_component: str
    attack_vector: str
    trust_boundary_crossed: str | None = None


class ThreatCandidate(BaseModel):
    """A single threat candidate produced by a BFS sweep perspective."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    stride_category: str | None = None
    linddun_category: str | None = None
    affected_component: str
    attack_vector: str
    trust_boundary_crossed: str | None = None
    # True if the consolidator has determined this is not an adversarial threat
    # (hardening, reliability, governance, scope_gap). Such items are routed
    # to non_threat_candidates rather than the main candidate stream.
    non_threat: bool = False
    # When the consolidator routes a candidate to non_threat_candidates, it
    # sets the class here so the orchestrator can promote it to a skeletal
    # ThreatFinding without invoking the evaluator. Threat candidates leave
    # this None — the evaluator sets it during 6c.
    finding_class: FindingClass | None = None
    # Per-component manifestations of the same root-cause defect. Populated
    # by the consolidator when multiple component-scoped candidates collapse
    # into one root finding (e.g. the same companyIdentifier-binding defect
    # observed in SCIM, MCP, dashboard, and workflow routes).
    manifestations: list[Manifestation] = []
    # Inline dedup audit trail: the original sweep candidate ids that the
    # consolidator merged into this root candidate. Carries the same data as
    # the top-level ThreatCandidateList.dedup_groups but co-located with the
    # candidate, which is what the consolidator naturally emits.
    dedup_group: list[str] = []


class PerspectiveSweepOutput(BaseModel):
    """Output of a single BFS sweep perspective — step 5a."""

    model_config = ConfigDict(extra="forbid")

    perspective_id: str
    perspective_type: PerspectiveType
    source_artifact_ref: str
    threats: list[ThreatCandidate]
    coverage: dict[str, bool]
    notes: str = ""

    def passes_quality_gate(self) -> bool:
        """A perspective is allowed to produce zero threats — fabricating to fill
        a quota is the failure mode this gate previously caused. The gate now
        only verifies that the coverage dict is filled for the perspective."""
        return len(self.coverage) >= 1


class ThreatCandidateList(BaseModel):
    """Consolidated list of threat candidates after deduplication — step 5."""

    model_config = ConfigDict(extra="forbid")

    candidates: list[ThreatCandidate]
    non_threat_candidates: list[ThreatCandidate] = []
    perspective_coverage: dict[str, list[str]] = {}
    dedup_groups: list[list[str]] = []

    def passes_quality_gate(self) -> bool:
        """Required fields populated on every candidate. No minimum count is
        enforced — an honest small list is preferable to a padded one."""
        for c in self.candidates:
            if not (c.id and c.title and c.affected_component and c.attack_vector):
                return False
        return True
