"""ComponentAnalyzerAgent — step 1b.

Input:  ComponentAnalyzerInput (ComponentEntry + target_path)
Output: ComponentAnalysis
Tools:  Read, Glob, Bash
Model:  capable
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel

from contracts.component_analysis import ComponentAnalysis
from contracts.repo_inventory import ComponentEntry, RepoInventory
from contracts.repo_tree import RepoTree
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError
from pipeline.scope_resolver import paths_for_component

_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "component_analyzer.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class ComponentAnalyzerInput:
    component: ComponentEntry
    target_path: str
    # Threaded through so the path scope can be hydrated with family members
    # for any family rooted in this component's directories.
    repo_inventory: RepoInventory | None = None
    repo_tree: RepoTree | None = None


class ComponentAnalyzerAgent(BaseAgent):
    name = "ComponentAnalyzerAgent"
    model = "claude-sonnet-4-6"
    tools = ["Read", "Glob", "Bash"]
    max_turns = 80
    task_description = (
        "Perform a deep security-focused analysis of a single software component, "
        "covering entry points, data stores, auth, secrets, and elevated-risk signals."
    )
    system_prompt = _SYSTEM_PROMPT

    def build_prompt(self, input_data: ComponentAnalyzerInput) -> str:
        comp_json = input_data.component.model_dump_json(indent=2)
        return (
            f"Target repository path: {input_data.target_path}\n\n"
            f"Component to analyze:\n{comp_json}\n\n"
            "Read all relevant files under the component's paths and produce a ComponentAnalysis JSON."
        )

    def path_scope(self, input_data: ComponentAnalyzerInput):
        if input_data.repo_inventory is None or input_data.repo_tree is None:
            return None  # orchestrator didn't supply context — leave unrestricted
        scope = paths_for_component(
            input_data.component.id,
            input_data.repo_inventory,
            input_data.repo_tree,
        )
        return (scope, Path(input_data.target_path))

    def parse_output(self, raw: str) -> BaseModel:
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return ComponentAnalysis.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
