"""RunMetadata and StepStatus contracts — orchestrator-managed run-level artifact."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator

from contracts.shared import CodeRef  # noqa: F401 — re-exported for convenience


class StepStatus(BaseModel):
    """Per-step status record maintained by the orchestrator."""

    model_config = ConfigDict(extra="forbid")

    status: str  # pending | running | done | failed | blocked
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_seconds: float | None = None
    threats_in: int | None = None
    threats_out: int | None = None
    tokens_in: int = 0
    tokens_out: int = 0
    agent_call_count: int = 0
    summary: str | None = None
    replayed_from_artifact: bool = False

    @field_validator("status")
    @classmethod
    def validate_status(cls, v: str) -> str:
        allowed = {"pending", "running", "done", "failed", "blocked"}
        if v not in allowed:
            raise ValueError(f"status must be one of {allowed}, got {v!r}")
        return v


class RunMetadata(BaseModel):
    """Top-level run metadata artifact — owned entirely by the orchestrator."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    target_path: str
    external_doc_paths: list[str] = []
    cli_flags: dict[str, Any] = {}
    scope_summary: str = ""
    started_at: datetime
    last_activity_at: datetime
    step_status: dict[str, StepStatus] = {}

    def passes_quality_gate(self) -> bool:
        """RunMetadata has no structural quality gate beyond valid construction."""
        return bool(self.run_id and self.target_path)
