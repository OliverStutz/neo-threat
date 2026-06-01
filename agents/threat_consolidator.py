"""ThreatConsolidator — step 5.

Input:  ThreatConsolidatorInput (list of PerspectiveSweepOutput)
Output: ThreatCandidateList
Tools:  none (pure synthesis)
Model:  cheaper
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel

from contracts.threat_candidate import PerspectiveSweepOutput, ThreatCandidateList
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "threat_consolidator.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class ThreatConsolidatorInput:
    sweeps: list[PerspectiveSweepOutput]


class ThreatConsolidator(BaseAgent):
    name = "ThreatConsolidator"
    model = "claude-haiku-4-5"
    tools = []
    # Highest fan-in in the pipeline: all perspective sweeps consolidate into one
    # large ThreatCandidateList. With no tools, turns are output-continuation
    # turns, so a big target needs headroom — 10 was too low (hit the ceiling on
    # bank-of-anthos).
    max_turns = 50
    task_description = (
        "Deduplicate, merge, and rank threat candidates from all perspective sweeps "
        "into a single consolidated ThreatCandidateList."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: ThreatConsolidatorInput) -> str:
        sweeps_json = json.dumps(
            [s.model_dump() for s in input_data.sweeps], indent=2
        )
        total = sum(len(s.threats) for s in input_data.sweeps)
        return (
            f"Perspective sweep outputs ({len(input_data.sweeps)} perspectives, "
            f"{total} total candidates before consolidation):\n"
            f"{sweeps_json}\n\n"
            "Cluster by ROOT CAUSE (file+function or pattern), not by component — "
            "one defect manifesting across many components collapses to a single root "
            "with manifestations[]. Route hardening / reliability / governance / "
            "scope-gap inputs to non_threat_candidates rather than dropping them. "
            "Produce a ThreatCandidateList JSON with candidates[] and "
            "non_threat_candidates[]."
        )

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return ThreatCandidateList.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
