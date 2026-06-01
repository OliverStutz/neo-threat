"""RepoScannerAgent — step 1a.

Input:  RepoScannerInput (target_path + RepoTree)
Output: RepoInventory
Tools:  Read, Glob, Bash
Model:  capable (claude-sonnet-4-6)
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel

from contracts.repo_inventory import RepoInventory
from contracts.repo_tree import RepoTree
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import AgentParseError
from pipeline.repo_tree_format import format_for_prompt

# System prompt loaded from file at import time (NEVER inline)
_PROMPT_PATH = Path(__file__).parent.parent / "prompts" / "repo_scanner.txt"
_SYSTEM_PROMPT = _PROMPT_PATH.read_text(encoding="utf-8")


@dataclass
class RepoScannerInput:
    target_path: str
    repo_tree: RepoTree


class RepoScannerAgent(BaseAgent):
    name = "RepoScannerAgent"
    model = "claude-sonnet-4-6"
    tools = ["Read", "Glob", "Bash"]
    max_turns = 50
    task_description = (
        "Discover all meaningful units (services, workers, pipelines, IaC, etc.) "
        "in a software repository by reading files and applying a security-focused rubric."
    )
    system_prompt = _SYSTEM_PROMPT

    def path_scope(self, input_data: RepoScannerInput):
        # The scanner discovers components it was not told about, so it gets no
        # fixed file allowlist — but it is confined to the target subtree. With
        # target_root as the sole glob dir, Read/Glob may reach any file under
        # --target and its subdirectories, while anything outside (e.g. the
        # directory main.py was launched from) is denied. target_root also
        # becomes the agent cwd so relative tool calls resolve to the target.
        root = Path(input_data.target_path)
        return (set(), root, {str(root)})

    def build_prompt(self, input_data: RepoScannerInput) -> str:
        tree_text = format_for_prompt(input_data.repo_tree)
        return (
            f"Target repository path: {input_data.target_path}\n\n"
            f"File tree ({input_data.repo_tree.file_count} files, "
            f"{len(input_data.repo_tree.families)} families collapsed):\n"
            f"{tree_text}\n\n"
            "Analyse the file tree, read the files you need (Read/Glob/Bash "
            "are available), and produce a RepoInventory JSON. For collapsed "
            "families you may treat the whole catalogue as a single unit "
            "unless a family clearly contains heterogeneous components."
        )

    def parse_output(self, raw: str) -> BaseModel:
        # Strip markdown fences if present
        text = raw.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        try:
            return RepoInventory.model_validate_json(text)
        except Exception as exc:
            raise AgentParseError(self.name, str(exc)) from exc
