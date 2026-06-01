"""DocExtractorAgent — step 2.

Input:  DocExtractorInput (DocumentIndex + DocumentInventory)
Output: ArchitectureOutput (source=doc) AND EvidenceManifest
        The agent writes both; orchestrator calls for doc_arch.json and evidence_manifest.json.
Tools:  Read
Model:  capable
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from contracts.architecture import ArchitectureOutput
from contracts.document_index import DocumentIndex
from contracts.document_inventory import DocumentInventory
from contracts.evidence_manifest import EvidenceManifest
from infrastructure.artifact_store import ArtifactStore
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "doc_extractor.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class DocExtractorInput:
    doc_index: DocumentIndex
    inventory: DocumentInventory


class DocExtractorOutput(BaseModel):
    """Intermediate model to parse the agent's dual output."""

    doc_arch: ArchitectureOutput
    evidence_manifest: EvidenceManifest

    def passes_quality_gate(self) -> bool:
        return self.doc_arch.passes_quality_gate()


class DocExtractorAgent(BaseAgent):
    name = "DocExtractorAgent"
    model = "claude-sonnet-4-6"
    tools = ["Read"]
    max_turns = 20
    task_description = (
        "Use the document index to build an architecture view from documentation evidence "
        "and produce an evidence quality manifest."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: DocExtractorInput) -> str:
        index_json = json.dumps(
            {k: v.model_dump() for k, v in input_data.doc_index.entries.items()}, indent=2
        )
        inv_summary = f"{len(input_data.inventory.documents)} documents in inventory"
        return (
            f"Document inventory: {inv_summary}\n\n"
            f"Document index ({len(input_data.doc_index.entries)} indexed entries):\n"
            f"{index_json}\n\n"
            "Produce a JSON object with two keys: 'doc_arch' (ArchitectureOutput) "
            "and 'evidence_manifest' (EvidenceManifest)."
        )

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            data: dict[str, Any] = json.loads(text)
            doc_arch = ArchitectureOutput.model_validate(data["doc_arch"])
            evidence_manifest = EvidenceManifest.model_validate(data["evidence_manifest"])
            return DocExtractorOutput(doc_arch=doc_arch, evidence_manifest=evidence_manifest)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc

    async def run_and_write_both(
        self,
        input_data: DocExtractorInput,
        store: ArtifactStore,
    ) -> tuple[ArchitectureOutput, EvidenceManifest, int, int]:
        """Run the agent and write both artifacts atomically."""
        output_model, resp = await self.run(input_data)
        assert isinstance(output_model, DocExtractorOutput)
        store.write("doc_arch.json", output_model.doc_arch)
        store.write("evidence_manifest.json", output_model.evidence_manifest)
        return (
            output_model.doc_arch,
            output_model.evidence_manifest,
            resp.tokens_in,
            resp.tokens_out,
        )
