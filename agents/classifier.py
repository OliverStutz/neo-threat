"""ClassifierAgent — step 6g.

Append-only CWE classification. Runs after 6a–6e so it sees the full enriched
finding. Output never overwrites earlier fields; on validation failure
(step 6h) the orchestrator re-runs this agent with the previous bad output
fed back as a negative example.

Input:  ClassifierInput (ThreatFinding after 6a–6e, optional prior bad ids)
Output: Step6gOutput
Tools:  none — the candidate list is the only authoritative source
Model:  haiku (list-constrained selection, no reasoning load)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from contracts.threat_finding import ClassificationConfidence, ThreatFinding
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "classifier.txt"
_CWE_LIST_PATH = (
    Path(__file__).parent.parent / "infrastructure" / "cwe" / "weaknesses_all_stripped_50.json"
)


def _render_candidate_list() -> str:
    """One line per CWE — id, name, short description. Stable across runs so
    the system prompt is cache-friendly."""
    entries = json.loads(_CWE_LIST_PATH.read_text(encoding="utf-8"))
    lines = []
    for w in entries:
        lines.append(f"{w['id']}: {w['name']} — {w['description']}")
    return "\n".join(lines)


_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8").replace(
    "{CWE_CANDIDATES}", _render_candidate_list()
)


class Step6gOutput(BaseModel):
    """Output produced by step 6g — ClassifierAgent."""

    model_config = ConfigDict(extra="forbid")

    cwe_ids: list[str] = []
    cwe_rationale: str
    classification_confidence: ClassificationConfidence


@dataclass
class ClassifierInput:
    finding: ThreatFinding
    # On retry, the validator's rejected ids from the prior 6g attempt.
    # Empty on the first call.
    previous_rejected_ids: list[str] = field(default_factory=list)


class ClassifierAgent(BaseAgent):
    name = "ClassifierAgent"
    model = "claude-haiku-4-5"
    tools: list[str] = []
    max_turns = 3
    task_description = (
        "Assign 0–3 CWE identifiers from the provided CANDIDATE_LIST to a "
        "fully-enriched threat finding. Empty result is an acceptable outcome."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: ClassifierInput) -> str:
        parts = []
        if input_data.previous_rejected_ids:
            parts.append(
                "PREVIOUS ATTEMPT FAILED VALIDATION.\n"
                f"The following ids were not in CANDIDATE_LIST and were rejected: "
                f"{input_data.previous_rejected_ids}\n"
                "Do NOT return any of those ids again. If CANDIDATE_LIST still has "
                "no clean fit, return an empty cwe_ids array — that is acceptable.\n"
            )
        parts.append(
            "Threat finding (fully enriched, post 6a–6e):\n"
            f"{input_data.finding.model_dump_json(indent=2)}\n\n"
            "Classify this finding against CANDIDATE_LIST. Return JSON only."
        )
        return "\n".join(parts)

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return Step6gOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc

    def degraded_output(self, input_data: ClassifierInput, error: str) -> BaseModel:
        """(--auto only) Empty CWE assignment is an explicitly-allowed outcome
        (see the prompt and the 6h give-up path), so a weak model that can't emit
        a valid object degrades to empty rather than aborting the run."""
        return Step6gOutput(
            cwe_ids=[],
            cwe_rationale="degraded: classifier output was unparseable after retries; "
            "committed empty (empty is an allowed outcome)",
            classification_confidence=ClassificationConfidence.low,
        )
