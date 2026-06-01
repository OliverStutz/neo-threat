"""AgentRunner — thin coordination wrapper used by the orchestrator.

Handles the call-agent → quality-gate → write-artifact cycle for a single step.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Type

from pydantic import BaseModel

from infrastructure.artifact_store import ArtifactStore
from infrastructure.base_agent import BaseAgent
from infrastructure.errors import QualityGateError

logger = logging.getLogger(__name__)

M = BaseModel


async def run_agent_and_write(
    agent: BaseAgent,
    input_data: Any,
    store: ArtifactStore,
    artifact_relative: str,
    step_name: str,
) -> tuple[BaseModel, int, int]:
    """Run an agent, check quality gate, and atomically write the artifact.

    Returns (output_model, tokens_in, tokens_out).
    Raises QualityGateError if the gate fails (no artifact is written).
    """
    output, resp = await agent.run(input_data)

    if not output.passes_quality_gate():  # type: ignore[attr-defined]
        raise QualityGateError(
            step=step_name,
            artifact=artifact_relative,
            details=f"passes_quality_gate() returned False for {type(output).__name__}",
        )

    store.write(artifact_relative, output)
    logger.info(
        "step.artifact_written step=%s artifact=%s tokens_in=%d tokens_out=%d",
        step_name,
        artifact_relative,
        resp.tokens_in,
        resp.tokens_out,
    )
    return output, resp.tokens_in, resp.tokens_out
