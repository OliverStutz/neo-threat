"""DocumentInventoryAgent — step 2a.

Input:  DocumentInventoryInput (target_path + optional external_doc_paths)
Output: DocumentInventory
Tools:  Read, Glob
Model:  capable
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel

from contracts.document_inventory import DocumentInventory
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "document_inventory.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class DocumentInventoryInput:
    target_path: str
    external_doc_paths: list[str] = field(default_factory=list)


class DocumentInventoryAgent(BaseAgent):
    name = "DocumentInventoryAgent"
    model = "claude-sonnet-4-6"
    tools = ["Read", "Glob"]
    max_turns = 30
    task_description = (
        "Enumerate, classify by type, and triage by security relevance all non-code "
        "documents in the repository and any supplied external document paths."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: DocumentInventoryInput) -> str:
        extras = ""
        if input_data.external_doc_paths:
            extras = f"\nExternal document paths also supplied:\n" + "\n".join(
                f"  - {p}" for p in input_data.external_doc_paths
            )
        return (
            f"Target repository path: {input_data.target_path}{extras}\n\n"
            "Walk the repository, classify all non-code documents, triage by relevance, "
            "and produce a DocumentInventory JSON."
        )

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return DocumentInventory.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
