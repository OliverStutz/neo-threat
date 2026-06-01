"""CodeArchSynthesizer — step 1.

Input:  CodeArchInput (list of ComponentAnalysis)
Output: ArchitectureOutput (source=code)
Tools:  none (pure synthesis from structured inputs)
Model:  cheaper
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel

from contracts.architecture import ArchitectureOutput
from contracts.component_analysis import ComponentAnalysis
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "code_arch_synthesizer.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class CodeArchInput:
    analyses: list[ComponentAnalysis]


class CodeArchSynthesizer(BaseAgent):
    name = "CodeArchSynthesizer"
    model = "claude-haiku-4-5"
    tools = []
    max_turns = 10
    task_description = (
        "Assemble a unified code architecture view from a list of ComponentAnalysis artifacts."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: CodeArchInput) -> str:
        import json
        analyses_json = json.dumps(
            [a.model_dump() for a in input_data.analyses], indent=2
        )
        return (
            f"Component analyses ({len(input_data.analyses)} components):\n"
            f"{analyses_json}\n\n"
            "Assemble these into a single ArchitectureOutput with source='code'."
        )

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return ArchitectureOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
