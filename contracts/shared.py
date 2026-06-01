"""Shared sub-types used across multiple contract models."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict


class CodeRef(BaseModel):
    """Reference to a specific location in source code."""

    model_config = ConfigDict(extra="forbid")

    path: str
    line_start: int
    line_end: int
    function: str | None = None
    snippet: str | None = None


class FindingClass(str, Enum):
    """Classifies what kind of observation a finding actually is.

    Only `threat` items belong in the adversarial threat report; the others
    are routed to addenda by the aggregator. Lives in shared because both
    ThreatCandidate (consolidator pre-routing) and ThreatFinding (evaluator
    final classification) reference it.
    """

    threat = "threat"
    hardening = "hardening"
    reliability = "reliability"
    governance = "governance"
    scope_gap = "scope_gap"
