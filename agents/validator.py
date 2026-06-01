"""ValidatorAgent — step 6d.

Input:  ValidatorInput (ThreatFinding after 6a+6b+6c)
Output: Step6dOutput
Tools:  Read
Model:  cheaper
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from contracts.threat_finding import ThreatFinding
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "validator.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


class Step6dOutput(BaseModel):
    """Output produced by step 6d — ValidatorAgent."""

    model_config = ConfigDict(extra="forbid")

    validated: bool
    validator_notes: str
    conflicts: list[str]
    evidence_tier: Annotated[int, Field(ge=1, le=4)] | None = None

    def passes_quality_gate(self) -> bool:
        return isinstance(self.validated, bool) and isinstance(self.validator_notes, str)


@dataclass
class ValidatorInput:
    finding: ThreatFinding


class ValidatorAgent(BaseAgent):
    name = "ValidatorAgent"
    model = "claude-haiku-4-5"
    tools = ["Read"]
    max_turns = 10
    task_description = (
        "Validate a fully-enriched threat finding for internal consistency, score accuracy, "
        "and evidence quality. Flag conflicts that require operator review."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: ValidatorInput) -> str:
        return (
            f"Threat finding (after 6a+6b+6c enrichment):\n"
            f"{input_data.finding.model_dump_json(indent=2)}\n\n"
            "Validate this finding. Apply the hard-rejection rules from your system "
            "prompt FIRST. Reject ONLY for pure fabrication (component_present=false "
            "AND no doc/DFD/architecture reference) or observation-not-attack. A "
            "finding documented in DFD or architecture but unverified in code is a "
            "CONSERVATIVE-ASSUMPTION THREAT — keep it with validated=true, "
            "evidence_tier=4, and add an informational conflict noting the unverified "
            "status. Defense-in-depth gaps with concrete adversarial scenarios "
            "(missing logging, no mTLS, root container, no DAL) ARE threats. "
            "Produce a JSON with validated, validator_notes, conflicts, and "
            "evidence_tier (null to leave unchanged)."
        )

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return Step6dOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
