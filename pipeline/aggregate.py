"""Deterministic report aggregation — replaces AggregatorAgent.

The aggregation logic is purely mechanical: route findings by validated +
finding_class, sort by composite risk, build grouping indexes. There is no
judgement an LLM can add here that the contracts don't already encode.
Computing this in Python eliminates a multi-minute Opus call and ~600k tokens
of round-trip per run.
"""

from __future__ import annotations

import logging
from collections import defaultdict

from contracts.report import ReportAddenda, ReportGroupings, ReportOutput
from contracts.shared import FindingClass
from contracts.threat_finding import (
    Priority,
    RiskQuadrant,
    SeverityLevel,
    ThreatFinding,
)

logger = logging.getLogger(__name__)


_SEVERITY_RANK: dict[SeverityLevel, int] = {
    SeverityLevel.critical: 5,
    SeverityLevel.high: 4,
    SeverityLevel.medium: 3,
    SeverityLevel.low: 2,
    SeverityLevel.info: 1,
}


def _sort_key(f: ThreatFinding) -> tuple[int, int, int]:
    """Sort key for the threat stream.
    composite_risk desc, then severity desc, then evidence_tier asc.
    """
    risk = f.composite_risk or 0
    sev = _SEVERITY_RANK.get(f.severity, 0) if f.severity else 0
    tier = f.evidence_tier if f.evidence_tier is not None else 99
    return (-risk, -sev, tier)


def _enum_value(v) -> str:
    """Return the .value for an enum, the str() for anything else, '' for None."""
    if v is None:
        return ""
    if hasattr(v, "value"):
        return str(v.value)
    return str(v)


def aggregate_findings(
    findings: list[ThreatFinding],
    run_id: str,
    target_path: str,
) -> ReportOutput:
    """Construct the final ReportOutput from a list of ThreatFinding artefacts.

    Routing:
      - validated=False              -> rejected[]
      - validated=True, class=threat -> findings[]  (or class=None as fallback)
      - validated=True, class!=threat -> addenda.{class}[]

    Findings stream is sorted; addenda streams preserve their incoming order
    (typically composite_risk-derived already, but stable for re-runs).
    Groupings are computed over the threat stream only.
    """
    threats: list[ThreatFinding] = []
    rejected: list[ThreatFinding] = []
    addenda_lists: dict[FindingClass, list[ThreatFinding]] = {
        FindingClass.hardening: [],
        FindingClass.reliability: [],
        FindingClass.governance: [],
        FindingClass.scope_gap: [],
    }

    for f in findings:
        if f.validated is False:
            rejected.append(f)
            continue
        cls = f.finding_class
        if cls is None or cls == FindingClass.threat:
            threats.append(f)
        elif cls in addenda_lists:
            addenda_lists[cls].append(f)
        else:
            # Unknown class — treat as threat to avoid silent drop.
            logger.warning(
                "aggregate.unknown_finding_class id=%s class=%s — routing to threats",
                f.id, cls,
            )
            threats.append(f)

    threats.sort(key=_sort_key)

    by_tier: dict[str, list[str]] = defaultdict(list)
    by_severity: dict[str, list[str]] = defaultdict(list)
    by_quadrant: dict[str, list[str]] = defaultdict(list)
    by_priority: dict[str, list[str]] = defaultdict(list)
    by_component: dict[str, list[str]] = defaultdict(list)
    by_finding_class: dict[str, list[str]] = defaultdict(list)

    for f in threats:
        if f.evidence_tier is not None:
            by_tier[str(f.evidence_tier)].append(f.id)
        if f.severity:
            by_severity[_enum_value(f.severity)].append(f.id)
        if f.risk_quadrant:
            by_quadrant[_enum_value(f.risk_quadrant)].append(f.id)
        if f.recommended_priority:
            by_priority[_enum_value(f.recommended_priority)].append(f.id)
        if f.affected_component:
            by_component[f.affected_component].append(f.id)
        cls = f.finding_class or FindingClass.threat
        by_finding_class[_enum_value(cls)].append(f.id)

    addenda = ReportAddenda(
        hardening=addenda_lists[FindingClass.hardening],
        reliability=addenda_lists[FindingClass.reliability],
        governance=addenda_lists[FindingClass.governance],
        scope_gap=addenda_lists[FindingClass.scope_gap],
    )
    addenda_counts = {
        FindingClass.hardening.value: len(addenda.hardening),
        FindingClass.reliability.value: len(addenda.reliability),
        FindingClass.governance.value: len(addenda.governance),
        FindingClass.scope_gap.value: len(addenda.scope_gap),
    }

    report = ReportOutput(
        run_id=run_id,
        target_path=target_path,
        total_threats_analyzed=len(threats),
        addenda_counts=addenda_counts,
        rejected_count=len(rejected),
        findings=threats,
        addenda=addenda,
        rejected=rejected,
        groupings=ReportGroupings(
            by_tier=dict(by_tier),
            by_severity=dict(by_severity),
            by_quadrant=dict(by_quadrant),
            by_priority=dict(by_priority),
            by_component=dict(by_component),
            by_finding_class=dict(by_finding_class),
        ),
    )

    logger.info(
        "aggregate.done run_id=%s threats=%d hardening=%d reliability=%d "
        "governance=%d scope_gap=%d rejected=%d",
        run_id,
        len(threats),
        addenda_counts[FindingClass.hardening.value],
        addenda_counts[FindingClass.reliability.value],
        addenda_counts[FindingClass.governance.value],
        addenda_counts[FindingClass.scope_gap.value],
        len(rejected),
    )

    return report
