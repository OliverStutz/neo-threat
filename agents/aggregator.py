"""AggregatorAgent — step 7.

Input:  AggregatorInput (list of ThreatFinding + run_id + target_path)
Output: ReportOutput
Tools:  none (pure aggregation from structured inputs)
Model:  cheaper
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from contracts.report import ReportOutput
from contracts.threat_finding import ThreatFinding
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "aggregator.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class AggregatorInput:
    findings: list[ThreatFinding]
    run_id: str
    target_path: str


class AggregatorAgent(BaseAgent):
    name = "AggregatorAgent"
    model = "claude-opus-4-7"
    tools = []
    max_turns = 30
    task_description = (
        "Produce the final threat modeling report by ranking, grouping, and summarizing "
        "all fully enriched ThreatFinding artifacts."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: AggregatorInput) -> str:
        findings_json = json.dumps(
            [f.model_dump() for f in input_data.findings], indent=2
        )
        return (
            f"Run ID: {input_data.run_id}\n"
            f"Target path: {input_data.target_path}\n"
            f"Total input findings: {len(input_data.findings)}\n\n"
            f"ThreatFinding artifacts:\n{findings_json}\n\n"
            "Route every input into exactly one of `findings` (validated threats), "
            "`addenda.{hardening|reliability|governance|scope_gap}` (validated non-threats), "
            "or `rejected` (validated=false). Sort `findings` by composite_risk descending, "
            "build groupings over the threat stream only, and produce a ReportOutput JSON."
        )

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return ReportOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
