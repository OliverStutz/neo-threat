"""BFSSweepAgent — step 5a.

Input:  BFSSweepInput (perspective metadata + trust boundaries + architecture)
Output: PerspectiveSweepOutput
Tools:  Read
Model:  capable
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from contracts.architecture import ArchitectureOutput
from contracts.threat_candidate import PerspectiveSweepOutput
from contracts.trust_boundary import TrustBoundaryOutput
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "bfs_sweep.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class BFSSweepInput:
    perspective_id: str
    perspective_type: str
    source_artifact_ref: str
    source_data: Any  # ComponentAnalysis | DocumentIndexEntry | ArchitectureOutput | EvidenceManifest
    trust_boundaries: TrustBoundaryOutput
    architecture: ArchitectureOutput


class BFSSweepAgent(BaseAgent):
    name = "BFSSweepAgent"
    model = "claude-sonnet-4-6"
    tools = ["Read"]
    max_turns = 30
    thinking_budget = 2000
    task_description = (
        "Perform a focused threat sweep from a specific architectural perspective using "
        "STRIDE and LINDDUN frameworks, producing a PerspectiveSweepOutput."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: BFSSweepInput) -> str:
        # Serialize source_data if it's a Pydantic model
        if isinstance(input_data.source_data, BaseModel):
            source_json = input_data.source_data.model_dump_json(indent=2)
        else:
            source_json = json.dumps(input_data.source_data, default=str, indent=2)

        return (
            f"Perspective ID: {input_data.perspective_id}\n"
            f"Perspective type: {input_data.perspective_type}\n"
            f"Source artifact: {input_data.source_artifact_ref}\n\n"
            f"Source data:\n{source_json}\n\n"
            f"Trust boundaries:\n{input_data.trust_boundaries.model_dump_json(indent=2)}\n\n"
            f"Full architecture (for context):\n{input_data.architecture.model_dump_json(indent=2)}\n\n"
            "Perform a focused threat sweep for this perspective. Apply the inclusion "
            "test from your system prompt before emitting any candidate; an empty "
            "threats array is an acceptable outcome when no evidence-backed adversarial "
            "scenario is present. Produce a PerspectiveSweepOutput JSON."
        )

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return PerspectiveSweepOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
