"""CodeMatcherAgent — step 6b.

Input:  CodeMatcherInput (ThreatFinding after 6a + target_path)
Output: Step6bOutput
Tools:  Read, Glob, Bash
Model:  capable
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from contracts.shared import CodeRef
from contracts.threat_finding import ThreatFinding
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "code_matcher.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


class Step6bOutput(BaseModel):
    """Output produced by step 6b — CodeMatcherAgent."""

    model_config = ConfigDict(extra="forbid")

    vulnerable_files_and_functions: list[CodeRef]
    code_evidence: str
    code_confirmed: bool
    evidence_tier: Annotated[int, Field(ge=1, le=4)]
    # True when the affected component was found in the repository (regardless
    # of whether the specific vulnerable code path was located). False when
    # exhaustive search confirmed the component is absent (architecture-vs-code
    # drift). None when uncertain. Drives validator's phantom vs.
    # conservative-assumption decision.
    component_present: bool | None = None
    supporting_document_index_entries: list[str] = []

    def passes_quality_gate(self) -> bool:
        return bool(self.code_evidence) and self.evidence_tier in (1, 2, 3, 4)


@dataclass
class CodeMatcherInput:
    finding: ThreatFinding
    target_path: str
    # Pre-resolved file paths the orchestrator believes are relevant to this
    # threat (its component's files + family members + shared build/types).
    # Empty = orchestrator could not resolve a scope; the agent should fall
    # back to broader discovery via Glob/Bash.
    relevant_paths: list[str] = field(default_factory=list)


class CodeMatcherAgent(BaseAgent):
    name = "CodeMatcherAgent"
    model = "claude-sonnet-4-6"
    tools = ["Read", "Glob", "Bash"]
    max_turns = 40
    task_description = (
        "Locate the specific source files and functions that are vulnerable to a given threat, "
        "assigning an evidence tier based on what code evidence was found."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: CodeMatcherInput) -> str:
        if input_data.relevant_paths:
            paths_block = (
                f"Pre-resolved files relevant to this threat ({len(input_data.relevant_paths)} "
                f"files — start here, do NOT re-discover via Glob/Bash unless these turn "
                f"out to be incomplete):\n"
                + "\n".join(f"  {p}" for p in input_data.relevant_paths)
                + "\n\n"
            )
        else:
            paths_block = ""

        return (
            f"Target repository path: {input_data.target_path}\n\n"
            f"Threat finding (after 6a enrichment):\n"
            f"{input_data.finding.model_dump_json(indent=2)}\n\n"
            f"{paths_block}"
            "Find the vulnerable code. Produce a JSON with vulnerable_files_and_functions, "
            "code_evidence, code_confirmed, evidence_tier, component_present, and "
            "supporting_document_index_entries. If exhaustive search confirms the "
            "affected component is NOT present in this repository, set "
            "component_present=false and evidence_tier=4 — do not pad evidence."
        )

    def path_scope(self, input_data: CodeMatcherInput):
        if not input_data.relevant_paths:
            return None  # orchestrator couldn't resolve scope — leave open
        return (set(input_data.relevant_paths), Path(input_data.target_path))

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return Step6bOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
