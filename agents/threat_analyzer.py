"""ThreatAnalyzerAgent — step 6a.

Input:  ThreatAnalyzerInput (ThreatFinding seed + ArchitectureOutput)
Output: Step6aOutput (attack_scenario, prerequisites)
Tools:  Read
Model:  capable
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from contracts.architecture import ArchitectureOutput
from contracts.threat_finding import ThreatFinding
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "threat_analyzer.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


class Step6aOutput(BaseModel):
    """Output produced by step 6a — ThreatAnalyzerAgent."""

    model_config = ConfigDict(extra="forbid")

    attack_scenario: str
    prerequisites: list[str]

    def passes_quality_gate(self) -> bool:
        return bool(self.attack_scenario) and len(self.prerequisites) >= 1


@dataclass
class ThreatAnalyzerInput:
    finding: ThreatFinding
    architecture: ArchitectureOutput


class ThreatAnalyzerAgent(BaseAgent):
    name = "ThreatAnalyzerAgent"
    model = "claude-sonnet-4-6"
    tools = ["Read"]
    max_turns = 20
    task_description = (
        "Analyze a threat candidate in depth to produce a concrete attack scenario "
        "and list of specific exploitation prerequisites."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: ThreatAnalyzerInput) -> str:
        return (
            f"Threat finding:\n{input_data.finding.model_dump_json(indent=2)}\n\n"
            f"System architecture:\n{input_data.architecture.model_dump_json(indent=2)}\n\n"
            "Write a scenario that names actor, precondition, action against named "
            "code or interface, and outcome. If the only scenario you can write fits "
            "a forbidden shape (observation, not attack), return empty strings — the "
            "validator will route the finding correctly. Produce a JSON with "
            "'attack_scenario' and 'prerequisites'."
        )

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return Step6aOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
