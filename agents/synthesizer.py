"""SynthesizerAgent — step 3.

Input:  SynthesizerInput (code_arch + doc_arch)
Output: ArchitectureOutput (source=synthesized)
Tools:  Read (for reading referenced artifacts)
Model:  capable
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel

from contracts.architecture import ArchitectureOutput
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "synthesizer.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class SynthesizerInput:
    code_arch: ArchitectureOutput
    doc_arch: ArchitectureOutput


class SynthesizerAgent(BaseAgent):
    name = "SynthesizerAgent"
    model = "claude-sonnet-4-6"
    tools = ["Read"]
    max_turns = 15
    task_description = (
        "Reconcile the code-derived architecture view and the document-derived architecture view "
        "into a single authoritative synthesized architecture."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: SynthesizerInput) -> str:
        return (
            f"Code architecture:\n{input_data.code_arch.model_dump_json(indent=2)}\n\n"
            f"Document architecture:\n{input_data.doc_arch.model_dump_json(indent=2)}\n\n"
            "Reconcile these two views and produce a single ArchitectureOutput with source='synthesized'."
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
