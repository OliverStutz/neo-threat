"""Exception hierarchy for the threat analyzer pipeline."""

from __future__ import annotations


class PipelineError(Exception):
    """Base class for all pipeline errors."""


class QuotaExhaustedError(PipelineError):
    """API quota was exhausted. Exit cleanly; resume will continue from the last artifact."""


class QualityGateError(PipelineError):
    """An artifact failed its quality gate. No artifact is written."""

    def __init__(self, step: str, artifact: str, details: str) -> None:
        self.step = step
        self.artifact = artifact
        self.details = details
        super().__init__(f"Quality gate failed for step={step} artifact={artifact}: {details}")


class ArtifactValidationError(PipelineError):
    """A stored artifact failed Pydantic validation on read — corrupt or schema-drifted."""

    def __init__(self, path: str, cause: str) -> None:
        self.artifact_path = path
        super().__init__(f"Artifact validation failed at {path}: {cause}")


class AgentParseError(PipelineError):
    """Agent returned output that could not be parsed into the expected Pydantic model."""

    def __init__(self, agent: str, cause: str) -> None:
        self.agent = agent
        super().__init__(f"Agent {agent!r} parse failed: {cause}")


class WeakModelError(AgentParseError):
    """Agent could not produce parseable output (in default mode, on the first try;
    in --auto mode, even after the retry budget).

    A strong signal that the configured model is too weak for this step. Subclasses
    AgentParseError so existing handlers still catch it, but carries the model name
    and attempt count for a clear operator-facing message.
    """

    def __init__(self, agent: str, model: str, attempts: int, cause: str) -> None:
        self.model = model
        self.attempts = attempts
        super().__init__(
            agent,
            f"model {model!r} produced unparseable output after {attempts} "
            f"attempt(s) — too weak for this step. Use a stronger model for "
            f"{agent!r} (or run with --auto to retry automatically). "
            f"Last parser error: {cause}",
        )


class SandboxUnavailableError(PipelineError):
    """The OS-level agent sandbox could not be engaged and --auto was not set.

    Agents run read-only over the target, but only the OS sandbox (bubblewrap +
    unprivileged user namespaces on Linux) hard-contains them — including Bash
    subprocesses. Rather than silently run agents unsandboxed (able to read
    files outside the target), we fail loud, consistent with the project's
    fail-loud-by-default policy. Pass --auto to degrade to the in-process
    permission-callback enforcement only.
    """

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(
            f"OS sandbox unavailable: {reason} Refusing to run agents "
            f"unsandboxed — pass --auto to degrade to callback-only enforcement."
        )


class BackendError(PipelineError):
    """Underlying SDK / API failure."""

    def __init__(self, agent: str, cause: str, retryable: bool = True) -> None:
        self.agent = agent
        self.retryable = retryable
        super().__init__(f"Backend error for agent {agent!r}: {cause}")


class MaxTurnsError(BackendError):
    """An agent exhausted its turn budget (max_turns) before finishing.

    Deterministic: retrying re-runs the same oversized request and hits the same
    ceiling, so it is never retryable. Signals the input/output is too large to
    complete within the configured number of turns — for the consolidator, too
    many threats to merge in a single pass.
    """

    def __init__(self, agent: str, max_turns: int, cause: str) -> None:
        self.max_turns = max_turns
        super().__init__(
            agent,
            f"hit the turn ceiling (max_turns={max_turns}) before finishing — "
            f"there are too many threats/candidates to consolidate in one pass. "
            f"Raise max_turns for this agent in its agents/*.py file, or reduce "
            f"the input size. Underlying: {cause}",
            retryable=False,
        )
