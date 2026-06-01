"""MitigationAgent — step 6e.

Input:  MitigationInput (ThreatFinding after 6a-6d + ArchitectureOutput)
Output: Step6eOutput
Tools:  Read, WebSearch (optional — only agent allowed WebSearch)
Model:  capable
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from contracts.architecture import ArchitectureOutput
from contracts.threat_finding import Mitigation, Priority, ThreatFinding
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "mitigation.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


class Step6eOutput(BaseModel):
    """Output produced by step 6e — MitigationAgent."""

    model_config = ConfigDict(extra="forbid")

    mitigations: list[Mitigation]
    recommended_priority: Priority
    recommended_owner_role: str

    def passes_quality_gate(self) -> bool:
        return len(self.mitigations) >= 1 and bool(self.recommended_owner_role)


@dataclass
class MitigationInput:
    finding: ThreatFinding
    architecture: ArchitectureOutput
    # Same path scope used by 6b — mitigation rarely needs to read code,
    # but when it does, restrict it to the threat's component.
    relevant_paths: list[str] = field(default_factory=list)
    target_path: str = ""


class MitigationAgent(BaseAgent):
    name = "MitigationAgent"
    model = "claude-sonnet-4-6"
    # WebSearch is optional — declared here so the backend can enable it.
    # The agent decides whether to use it based on whether CVE lookups would add value.
    tools = ["Read", "WebSearch"]
    max_turns = 20
    task_description = (
        "Generate concrete, actionable mitigations for a validated and scored threat, "
        "optionally searching for CVE references or framework guidance."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: MitigationInput) -> str:
        return (
            f"Fully enriched threat finding (all 6a–6d fields present):\n"
            f"{input_data.finding.model_dump_json(indent=2)}\n\n"
            f"System architecture (for context):\n"
            f"{input_data.architecture.model_dump_json(indent=2)}\n\n"
            "Apply the early-exit rules from your system prompt FIRST. "
            "If validated=false: return empty mitigations[] and stop. "
            "If finding_class is not 'threat': produce AT MOST ONE mitigation sized "
            "for the class. Otherwise produce 1–3 mitigations. "
            "Produce a JSON with mitigations[], recommended_priority, and "
            "recommended_owner_role."
        )

    def path_scope(self, input_data: MitigationInput):
        if not input_data.relevant_paths or not input_data.target_path:
            return None
        return (set(input_data.relevant_paths), Path(input_data.target_path))

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return Step6eOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
