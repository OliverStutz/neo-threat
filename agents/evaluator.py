"""EvaluatorAgent — step 6c.

Input:  EvaluatorInput (ThreatFinding after 6a+6b)
Output: Step6cOutput
Tools:  Read
Model:  capable
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from contracts.threat_finding import FindingClass, RiskQuadrant, SeverityLevel, ThreatFinding
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "evaluator.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


class Step6cOutput(BaseModel):
    """Output produced by step 6c — EvaluatorAgent."""

    model_config = ConfigDict(extra="forbid")

    # Classifies the finding so the aggregator can route it into the correct
    # stream. Defaults to None (will be treated as "threat" by downstream code
    # for backwards compatibility, but every fresh evaluator output should set
    # it explicitly).
    finding_class: FindingClass | None = None
    severity: SeverityLevel
    exploitability_score: Annotated[float, Field(ge=0.0, le=1.0)]
    real_world_likelihood: Annotated[float, Field(ge=0.0, le=1.0)]
    business_impact: str
    likelihood_score: Annotated[int, Field(ge=1, le=5)]
    impact_score: Annotated[int, Field(ge=1, le=5)]
    risk_quadrant: RiskQuadrant
    composite_risk: Annotated[int, Field(ge=1, le=25)]

    def passes_quality_gate(self) -> bool:
        return (
            self.exploitability_score > 0.0
            and self.real_world_likelihood > 0.0
            and self.composite_risk == self.likelihood_score * self.impact_score
        )


@dataclass
class EvaluatorInput:
    finding: ThreatFinding


class EvaluatorAgent(BaseAgent):
    name = "EvaluatorAgent"
    model = "claude-sonnet-4-6"
    tools = ["Read"]
    max_turns = 15
    task_description = (
        "Classify a finding (threat / hardening / reliability / governance / scope_gap) "
        "and score it on the 5×5 risk matrix, assigning severity, exploitability, "
        "likelihood, impact, and risk quadrant within the class-appropriate caps."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: EvaluatorInput) -> str:
        return (
            f"Threat finding (after 6a+6b enrichment):\n"
            f"{input_data.finding.model_dump_json(indent=2)}\n\n"
            "Classify this finding and score it. Produce a JSON with finding_class, "
            "severity, exploitability_score, real_world_likelihood, business_impact, "
            "likelihood_score, impact_score, risk_quadrant, and composite_risk. "
            "Apply the severity caps from your system prompt for non-threat classes."
        )

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return Step6cOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
