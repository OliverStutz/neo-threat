"""DocumentIndexerAgent — step 2b.

Input:  DocumentIndexerInput (DocumentEntry + target_path)
Output: DocumentIndexEntry
Tools:  Read (vision branch: images passed as-is)
Model:  cheaper + vision
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel

from contracts.document_index import DocumentIndexEntry
from contracts.document_inventory import DocumentEntry, DocumentType
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError
from pipeline.scope_resolver import paths_for_document

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "document_indexer.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class DocumentIndexerInput:
    document: DocumentEntry
    target_path: str


class DocumentIndexerAgent(BaseAgent):
    name = "DocumentIndexerAgent"
    model = "claude-haiku-4-5"  # cheaper model; vision capability implicit in Haiku
    tools = ["Read"]
    max_turns = 10
    task_description = (
        "Index a single document — text or visual — producing a structured "
        "DocumentIndexEntry capturing components, flows, trust boundaries, and security controls."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: DocumentIndexerInput) -> str:
        doc = input_data.document
        doc_json = doc.model_dump_json(indent=2)

        if doc.type == DocumentType.bundle:
            sample_lines = "\n".join(
                f"  - {Path(input_data.target_path) / s}"
                for s in doc.sampled_paths
            )
            return (
                f"Bundle entry (catalogue of {len(doc.member_paths)} similar files):\n"
                f"{doc_json}\n\n"
                f"Repository root: {input_data.target_path}\n"
                f"Read ONLY these representative samples plus any manifest in the same directory:\n"
                f"{sample_lines}\n\n"
                "Do NOT read every member; the bundle is summarised once. "
                "Produce ONE DocumentIndexEntry that summarises the catalogue as a whole "
                "(what it collectively represents, components/flows/trust boundaries it "
                "implies, security controls it documents). Quote the bundle size in the "
                "summary if useful."
            )

        doc_full_path = Path(input_data.target_path) / doc.path
        return (
            f"Document entry:\n{doc_json}\n\n"
            f"Full document path: {doc_full_path}\n\n"
            "Read the document and produce a DocumentIndexEntry JSON. "
            "For image/diagram documents, use vision capability to interpret the content."
        )

    def path_scope(self, input_data: DocumentIndexerInput):
        return (paths_for_document(input_data.document), Path(input_data.target_path))

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return DocumentIndexEntry.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
