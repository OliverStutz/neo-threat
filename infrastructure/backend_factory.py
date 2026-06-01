"""BackendFactory — selects the appropriate backend based on the environment.

Set THREAT_ANALYZER_BACKEND=mock to use the mock backend (default for tests).
Default (unset or "claude") uses the ClaudeAgentSDKBackend.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Protocol, runtime_checkable

logger = logging.getLogger(__name__)


def _filesystem_option_kwargs(constraint: Any, cwd: str | None) -> dict[str, Any]:
    """Build the filesystem-boundary ClaudeAgentOptions kwargs.

    Returns the sandbox / add_dirs / cwd entries derived from a run-level
    PathConstraint. Kept pure and SDK-free so the sandbox wiring is unit-testable
    without a live query. cwd defaults to the constraint's target_root so even
    agents with no per-agent cwd are anchored to the target tree.
    """
    out: dict[str, Any] = {}
    effective_cwd = cwd
    if constraint is not None:
        sandbox = constraint.sdk_sandbox()
        if sandbox is not None:
            out["sandbox"] = sandbox
        add_dirs = constraint.add_dirs()
        if add_dirs:
            out["add_dirs"] = add_dirs
        if effective_cwd is None:
            effective_cwd = str(constraint.target_root)
    if effective_cwd is not None:
        out["cwd"] = effective_cwd
    return out


# ---------------------------------------------------------------------------
# Backend protocol
# ---------------------------------------------------------------------------


@runtime_checkable
class AgentBackend(Protocol):
    """Minimal interface that any backend must satisfy."""

    async def query(
        self,
        system_prompt: str,
        user_prompt: str,
        model: str,
        tools: list[str],
        max_turns: int,
        thinking_budget: int | None = None,
        permission_hook: Any = None,
        cwd: str | None = None,
    ) -> "BackendResponse":
        ...


class BackendResponse:
    """Normalised response returned by any backend."""

    def __init__(self, text: str, tokens_in: int = 0, tokens_out: int = 0, num_turns: int = 0) -> None:
        self.text = text
        self.tokens_in = tokens_in
        self.tokens_out = tokens_out
        self.num_turns = num_turns


# ---------------------------------------------------------------------------
# Claude Agent SDK backend
# ---------------------------------------------------------------------------


class ClaudeAgentSDKBackend:
    """Backend that uses the claude-agent-sdk Python package.

    Expected SDK call shape (as of claude-agent-sdk 0.x):
        from claude_agent_sdk import query as sdk_query
        result = await sdk_query(
            prompt=user_prompt,
            system=system_prompt,
            model=model,
            tools=tool_list,
            max_turns=max_turns,
        )
        # result.content  -> final text output
        # result.usage.input_tokens / result.usage.output_tokens -> token counts

    The import is deferred to avoid hard failures when the SDK is not installed
    (e.g. during contract-only unit tests).

    A run-level PathConstraint (when supplied) is applied to *every* query as
    the OS sandbox boundary + working directory, so all agents are confined to
    the target tree regardless of their per-agent permission scope.
    """

    def __init__(self, constraint: "Any | None" = None) -> None:
        self._constraint = constraint

    async def query(
        self,
        system_prompt: str,
        user_prompt: str,
        model: str,
        tools: list[str],
        max_turns: int,
        thinking_budget: int | None = None,
        permission_hook: Any = None,
        cwd: str | None = None,
    ) -> BackendResponse:
        try:
            # Deferred import so a missing SDK does not break the rest of the package.
            import claude_agent_sdk as sdk  # type: ignore[import]
        except ImportError as exc:
            from infrastructure.errors import BackendError
            raise BackendError(
                "ClaudeAgentSDKBackend",
                "claude-agent-sdk is not installed. "
                "Run: pip install claude-agent-sdk  "
                "or set THREAT_ANALYZER_BACKEND=mock for testing.",
                retryable=False,
            ) from exc

        try:
            options_kwargs: dict[str, Any] = dict(
                system_prompt=system_prompt,
                model=model,
                allowed_tools=tools,
                max_turns=max_turns,
            )
            # Run-level filesystem boundary (applies to every agent): OS sandbox
            # + extra read dirs from the PathConstraint, plus cwd pinned to the
            # target. Anchoring cwd to the target (not the process launch dir)
            # prevents an agent run from outside --target from reading the wrong
            # tree; the sandbox hard-confines it (and Bash) read-only.
            options_kwargs.update(_filesystem_option_kwargs(self._constraint, cwd))
            if thinking_budget is not None and thinking_budget > 0:
                options_kwargs["thinking"] = sdk.ThinkingConfigEnabled(  # type: ignore[attr-defined]
                    type="enabled", budget_tokens=thinking_budget,
                )
            if permission_hook is not None:
                options_kwargs["can_use_tool"] = permission_hook
            options = sdk.ClaudeAgentOptions(**options_kwargs)  # type: ignore[attr-defined]

            assistant_texts: list[str] = []
            tokens_in = 0
            tokens_out = 0
            num_turns = 0
            final_result_text: str | None = None

            # The SDK requires AsyncIterable prompt format when can_use_tool
            # is set. For consistency we always wrap when a hook is present;
            # otherwise we keep the simpler string form.
            prompt_arg: Any
            if permission_hook is not None:
                import uuid

                async def _stream_prompt():
                    yield {
                        "type": "user",
                        "message": {"role": "user", "content": user_prompt},
                        "parent_tool_use_id": None,
                        "session_id": uuid.uuid4().hex,
                    }
                prompt_arg = _stream_prompt()
            else:
                prompt_arg = user_prompt

            async for msg in sdk.query(prompt=prompt_arg, options=options):  # type: ignore[attr-defined]
                if isinstance(msg, sdk.AssistantMessage):  # type: ignore[attr-defined]
                    for block in msg.content:
                        if isinstance(block, sdk.TextBlock):  # type: ignore[attr-defined]
                            assistant_texts.append(block.text)
                elif isinstance(msg, sdk.ResultMessage):  # type: ignore[attr-defined]
                    if msg.result:
                        final_result_text = msg.result
                    num_turns = int(getattr(msg, "num_turns", 0) or 0)
                    if msg.usage:
                        tokens_in = (
                            int(msg.usage.get("input_tokens", 0) or 0)
                            + int(msg.usage.get("cache_creation_input_tokens", 0) or 0)
                            + int(msg.usage.get("cache_read_input_tokens", 0) or 0)
                        )
                        tokens_out = int(msg.usage.get("output_tokens", 0) or 0)

            text = final_result_text or ("\n".join(assistant_texts))
            return BackendResponse(text=text, tokens_in=tokens_in, tokens_out=tokens_out, num_turns=num_turns)
        except Exception as exc:
            from infrastructure.errors import (
                BackendError,
                MaxTurnsError,
                QuotaExhaustedError,
            )
            exc_str = str(exc).lower()
            if "quota" in exc_str or "rate limit" in exc_str or "overloaded" in exc_str:
                raise QuotaExhaustedError(f"API quota/rate-limit exceeded: {exc}") from exc
            # Hitting the per-agent turn ceiling is deterministic: the same input
            # will hit it again, so retrying just burns tokens/time. Fail fast with
            # a clear, actionable error — the fix is a higher max_turns or a
            # smaller input, not a retry.
            if "maximum number of turns" in exc_str:
                raise MaxTurnsError(
                    "ClaudeAgentSDKBackend", max_turns=max_turns, cause=str(exc)
                ) from exc
            raise BackendError("ClaudeAgentSDKBackend", str(exc)) from exc


# ---------------------------------------------------------------------------
# Mock backend — for testing
# ---------------------------------------------------------------------------


class MockBackend:
    """Deterministic mock backend for tests — no LLM calls.

    Callers may inject canned responses via the responses dict keyed by agent name.
    If no canned response exists the default JSON stub is returned.
    """

    def __init__(self, responses: dict[str, str] | None = None) -> None:
        self._responses: dict[str, str] = responses or {}

    def set_response(self, key: str, text: str) -> None:
        self._responses[key] = text

    async def query(
        self,
        system_prompt: str,
        user_prompt: str,
        model: str,
        tools: list[str],
        max_turns: int,
        thinking_budget: int | None = None,
        permission_hook: Any = None,
        cwd: str | None = None,
    ) -> BackendResponse:
        # Key lookup: first line of the user prompt is often the agent label
        key = next(
            (k for k in self._responses if k in system_prompt or k in user_prompt),
            "__default__",
        )
        text = self._responses.get(key, self._responses.get("__default__", "{}"))
        return BackendResponse(text=text, tokens_in=10, tokens_out=20)


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def get_backend(constraint: "Any | None" = None) -> AgentBackend:
    """Return the appropriate backend based on the THREAT_ANALYZER_BACKEND env var.

    constraint: run-level PathConstraint applied to every query as the OS sandbox
    boundary + working directory. Ignored by the mock backend (no real tools).
    """
    env = os.environ.get("THREAT_ANALYZER_BACKEND", "claude").lower()
    if env == "mock":
        logger.info("backend.selected backend=mock")
        return MockBackend()
    logger.info("backend.selected backend=claude-agent-sdk")
    return ClaudeAgentSDKBackend(constraint=constraint)
