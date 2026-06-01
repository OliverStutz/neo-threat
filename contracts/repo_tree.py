"""RepoTree contract — produced by the orchestrator pre-step before 1a."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class FileFamily(BaseModel):
    """A detected family of similar sibling files (catalogue / repeated pattern).

    Produced by pipeline.family_detector during the repo_tree pre-step. Each
    family is a unit of triage and indexing — downstream stages process the
    family as one bundle rather than per-member.
    """

    model_config = ConfigDict(extra="forbid")

    family_id: str
    parent: str
    ext: str
    members: list[str]
    size: int
    samples: list[str]
    naming_match: bool
    shape_match: bool
    votes: int
    dominant_template: str


class RepoTree(BaseModel):
    """Full recursive file listing of the target repository, .git/ excluded."""

    model_config = ConfigDict(extra="forbid")

    target_path: str
    generated_at: datetime
    excluded_patterns: list[str]
    files: list[str]
    file_count: int
    # Detected file families. Members listed here are also still in `files`;
    # downstream stages choose whether to consume by family or by individual
    # path.
    families: list[FileFamily] = []

    def passes_quality_gate(self) -> bool:
        """RepoTree is valid as long as it was generated (empty repos are allowed)."""
        return self.file_count == len(self.files) and bool(self.target_path)
