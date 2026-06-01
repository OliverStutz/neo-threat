"""TrustBoundaryAgent — step 4.

Input:  TrustBoundaryInput (ArchitectureOutput)
Output: TrustBoundaryOutput
Tools:  Read
Model:  capable
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel

from contracts.architecture import ArchitectureOutput
from contracts.trust_boundary import TrustBoundaryOutput
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "trust_boundary.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class TrustBoundaryInput:
    architecture: ArchitectureOutput


class TrustBoundaryAgent(BaseAgent):
    name = "TrustBoundaryAgent"
    model = "claude-sonnet-4-6"
    tools = ["Read"]
    max_turns = 15
    task_description = (
        "Analyze the system architecture to identify trust zones, boundary crossings, "
        "and the resulting attack surface."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: TrustBoundaryInput) -> str:
        return (
            f"Reconciled system architecture:\n"
            f"{input_data.architecture.model_dump_json(indent=2)}\n\n"
            "Identify trust zones, boundary crossings, and attack surface. "
            "Produce a TrustBoundaryOutput JSON."
        )

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return TrustBoundaryOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
