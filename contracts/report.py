"""ReportOutput contract — produced by AggregatorAgent (step 7)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from contracts.threat_finding import ThreatFinding


class ReportGroupings(BaseModel):
    """Grouping indexes for rapid dashboard filtering."""

    model_config = ConfigDict(extra="forbid")

    by_tier: dict[str, list[str]] = {}
    by_severity: dict[str, list[str]] = {}
    by_quadrant: dict[str, list[str]] = {}
    by_priority: dict[str, list[str]] = {}
    by_component: dict[str, list[str]] = {}
    # Sanity index over the threat stream — should resolve to {"threat": [...]}
    # only, since non-threat classes live in addenda. Useful for asserting the
    # stream split worked.
    by_finding_class: dict[str, list[str]] = {}


class ReportAddenda(BaseModel):
    """Validated non-threat findings, grouped by finding_class.

    Surfaced in the dashboard separately from the adversarial threat stream so
    they are not lost but also do not inflate the threat count.
    """

    model_config = ConfigDict(extra="forbid")

    hardening: list[ThreatFinding] = []
    reliability: list[ThreatFinding] = []
    governance: list[ThreatFinding] = []
    scope_gap: list[ThreatFinding] = []


class ReportOutput(BaseModel):
    """Final aggregated report produced at step 7.

    Three streams:
      - findings: validated=true, finding_class=threat. The headline output.
      - addenda:  validated=true, finding_class != threat. Real but not
                  adversarial; routed by class.
      - rejected: validated=false. Phantom-fabrication and observation-only
                  inputs the validator rejected. Kept for audit.
    """

    model_config = ConfigDict(extra="forbid")

    run_id: str
    target_path: str
    total_threats_analyzed: int
    addenda_counts: dict[str, int] = {}
    rejected_count: int = 0
    findings: list[ThreatFinding]
    addenda: ReportAddenda = ReportAddenda()
    rejected: list[ThreatFinding] = []
    groupings: ReportGroupings = ReportGroupings()

    def passes_quality_gate(self) -> bool:
        """The report is meaningful if it surfaces at least one observation —
        threat, addendum, or rejected finding. A run on a clean target with
        zero threats is acceptable as long as the analysis ran."""
        return (
            len(self.findings) >= 1
            or self.addenda_counts.get("hardening", 0) >= 1
            or self.addenda_counts.get("reliability", 0) >= 1
            or self.addenda_counts.get("governance", 0) >= 1
            or self.addenda_counts.get("scope_gap", 0) >= 1
            or self.rejected_count >= 1
        )
