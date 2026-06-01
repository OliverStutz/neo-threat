"""ThreatFinding contract — progressively enriched by sub-agents 6a through 6e."""

from __future__ import annotations

from enum import Enum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from contracts.shared import CodeRef, FindingClass
from contracts.threat_candidate import Manifestation


class SeverityLevel(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class RiskQuadrant(str, Enum):
    catastrophic = "catastrophic"
    high = "high"
    medium = "medium"
    low = "low"


class Priority(str, Enum):
    P0 = "P0"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"


class EffortEstimate(str, Enum):
    hours = "hours"
    days = "days"
    weeks = "weeks"


class SubStep(str, Enum):
    step_6a = "6a"
    step_6b = "6b"
    step_6c = "6c"
    step_6d = "6d"
    step_6e = "6e"
    step_6g = "6g"  # ClassifierAgent — CWE assignment (append-only, runs after 6e)
    step_6h = "6h"  # CWEValidatorAgent — deterministic check against weaknesses_all_stripped.json
    step_6i = "6i"  # ATTCKClassifierAgent — MITRE ATT&CK technique assignment (append-only, runs after 6h)
    step_6j = "6j"  # ATTCKValidatorAgent — deterministic check + tactic derivation


class ClassificationConfidence(str, Enum):
    high = "high"
    medium = "medium"
    low = "low"


class Mitigation(BaseModel):
    """A single concrete mitigation option."""

    model_config = ConfigDict(extra="forbid")

    title: str
    description: str
    effort_estimate: EffortEstimate
    recommended_owner_role: str
    references: list[str] = []


class ThreatFinding(BaseModel):
    """A fully-enriched threat finding (all fields from ThreatCandidate plus 6a–6e additions)."""

    model_config = ConfigDict(extra="forbid")

    # Inherited from ThreatCandidate
    id: str
    title: str
    stride_category: str | None = None
    linddun_category: str | None = None
    affected_component: str
    attack_vector: str
    trust_boundary_crossed: str | None = None
    # Carried forward from the consolidator: per-component manifestations of
    # the same root-cause defect. Empty for single-locus findings.
    manifestations: list[Manifestation] = []

    # Added by 6a — ThreatAnalyzerAgent
    attack_scenario: str | None = None
    prerequisites: list[str] = []

    # Added by 6b — CodeMatcherAgent
    vulnerable_files_and_functions: list[CodeRef] = []
    code_evidence: str | None = None
    code_confirmed: bool | None = None
    evidence_tier: Annotated[int, Field(ge=1, le=4)] | None = None
    component_present: bool | None = None
    supporting_document_index_entries: list[str] = []

    # Added by 6c — EvaluatorAgent
    finding_class: FindingClass | None = None
    severity: SeverityLevel | None = None
    exploitability_score: Annotated[float, Field(ge=0.0, le=1.0)] | None = None
    real_world_likelihood: Annotated[float, Field(ge=0.0, le=1.0)] | None = None
    business_impact: str | None = None
    likelihood_score: Annotated[int, Field(ge=1, le=5)] | None = None
    impact_score: Annotated[int, Field(ge=1, le=5)] | None = None
    risk_quadrant: RiskQuadrant | None = None
    composite_risk: Annotated[int, Field(ge=1, le=25)] | None = None

    # Added by 6d — ValidatorAgent
    validated: bool | None = None
    validator_notes: str | None = None
    conflicts: list[str] = []

    # Added by 6e — MitigationAgent
    mitigations: list[Mitigation] = []
    recommended_priority: Priority | None = None
    recommended_owner_role: str | None = None

    # Added by 6g — ClassifierAgent (CWE assignment, append-only after 6e).
    # Empty cwe_ids is a legitimate outcome — privacy / business-logic / governance
    # findings often have no clean CWE fit, and fabricating one is worse than none.
    cwe_ids: list[str] = []
    cwe_rationale: str | None = None
    classification_confidence: ClassificationConfidence | None = None
    classifier_retries: int = 0

    # Added by 6h — CWEValidatorAgent (deterministic set-lookup, no LLM).
    cwe_validated: bool | None = None
    cwe_validation_errors: list[str] = []

    # Added by 6i — ATTCKClassifierAgent (append-only after 6h).
    # Same "empty is acceptable" rule as CWE — behavior-focused threats may have
    # no clean technique fit, and fabricating one is worse than none.
    attack_technique_ids: list[str] = []
    attack_rationale: str | None = None
    attack_confidence: ClassificationConfidence | None = None
    attack_classifier_retries: int = 0

    # Added by 6j — ATTCKValidatorAgent (deterministic). Validates every
    # technique id exists in techniques_all_50.json and derives the associated
    # tactic ids programmatically (the LLM never picks tactics directly).
    attack_validated: bool | None = None
    attack_validation_errors: list[str] = []
    attack_tactics: list[str] = []

    # Meta fields — orchestrator-managed
    completed_substeps: list[SubStep] = []
    agent_trail: list[str] = []

    def passes_quality_gate(self) -> bool:
        """Full quality gate for ADVERSARIAL THREATS only.

        A finding rejected by the validator (validated=False) or classified
        as non-threat (finding_class != threat) is routed to a separate stream
        by the aggregator and is not expected to pass this gate.
        """
        required_substeps = {SubStep.step_6a, SubStep.step_6b, SubStep.step_6c,
                             SubStep.step_6d, SubStep.step_6e}
        if not required_substeps.issubset(set(self.completed_substeps)):
            return False
        if not self.validated:
            return False
        if self.finding_class is not None and self.finding_class != FindingClass.threat:
            return False
        if self.component_present is False:
            return False
        if len(self.vulnerable_files_and_functions) < 1:
            return False
        if self.exploitability_score is None or self.exploitability_score <= 0.0:
            return False
        if self.real_world_likelihood is None or self.real_world_likelihood <= 0.0:
            return False
        if self.likelihood_score is None or not (1 <= self.likelihood_score <= 5):
            return False
        if self.impact_score is None or not (1 <= self.impact_score <= 5):
            return False
        if self.conflicts:
            return False
        if len(self.mitigations) < 1:
            return False
        return True
