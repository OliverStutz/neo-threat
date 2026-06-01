"""ATTCKClassifierAgent — step 6i.

Append-only MITRE ATT&CK technique classification. Runs after 6h so the full
threat enrichment is available. Output never overwrites earlier fields; on
validation failure (step 6j) the orchestrator re-runs this agent with the
prior bad ids fed back as a negative example.

Input:  ATTCKClassifierInput (ThreatFinding after 6a–6h, optional prior bad ids)
Output: Step6iOutput
Tools:  none — the candidate list is the only authoritative source
Model:  haiku (list-constrained selection, no reasoning load)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from contracts.threat_finding import ClassificationConfidence, ThreatFinding
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "attack_classifier.txt"
_ATTCK_LIST_PATH = (
    Path(__file__).parent.parent
    / "infrastructure"
    / "attack"
    / "techniques_all_50_grouped.txt"
)

_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8").replace(
    "{ATTCK_CANDIDATES}", _ATTCK_LIST_PATH.read_text(encoding="utf-8")
)


class Step6iOutput(BaseModel):
    """Output produced by step 6i — ATTCKClassifierAgent."""

    model_config = ConfigDict(extra="forbid")

    attack_technique_ids: list[str] = []
    attack_rationale: str
    attack_confidence: ClassificationConfidence


@dataclass
class ATTCKClassifierInput:
    finding: ThreatFinding
    # On retry, the validator's rejected ids from the prior 6i attempt.
    previous_rejected_ids: list[str] = field(default_factory=list)


class ATTCKClassifierAgent(BaseAgent):
    name = "ATTCKClassifierAgent"
    model = "claude-haiku-4-5"
    tools: list[str] = []
    max_turns = 3
    task_description = (
        "Assign 0–3 MITRE ATT&CK technique identifiers from the provided "
        "CANDIDATE_LIST to a fully-enriched threat finding. Empty result is "
        "an acceptable outcome."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: ATTCKClassifierInput) -> str:
        parts = []
        if input_data.previous_rejected_ids:
            parts.append(
                "PREVIOUS ATTEMPT FAILED VALIDATION.\n"
                f"The following ids were not in CANDIDATE_LIST and were rejected: "
                f"{input_data.previous_rejected_ids}\n"
                "Do NOT return any of those ids again. If CANDIDATE_LIST still has "
                "no clean fit, return an empty attack_technique_ids array — that "
                "is acceptable.\n"
            )
        parts.append(
            "Threat finding (fully enriched, post 6a–6h):\n"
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
            return Step6iOutput.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc

    def degraded_output(self, input_data: ATTCKClassifierInput, error: str) -> BaseModel:
        """(--auto only) Empty ATT&CK assignment is an explicitly-allowed outcome
        (see the prompt and the 6j give-up path), so a weak model that can't emit
        a valid object degrades to empty rather than aborting the run."""
        return Step6iOutput(
            attack_technique_ids=[],
            attack_rationale="degraded: classifier output was unparseable after retries; "
            "committed empty (empty is an allowed outcome)",
            attack_confidence=ClassificationConfidence.low,
        )
