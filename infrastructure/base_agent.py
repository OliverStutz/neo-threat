"""BaseAgent — abstract base class all agents inherit.

Implements the Template Method pattern:
  - Agents override build_prompt() and parse_output().
  - BaseAgent.run() acquires the semaphore, calls the backend, parses output, returns.
  - Retry logic lives in ConcurrencyLimiter.run_with_retry — no per-agent retry.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from infrastructure.backend_factory import AgentBackend, BackendResponse
from infrastructure.concurrency import ConcurrencyLimiter
from infrastructure.errors import AgentParseError, WeakModelError
from infrastructure.permission_hook import make_path_allowlist_hook

logger = logging.getLogger(__name__)

# In --auto mode, how many times to re-query a model whose output won't parse
# before falling back to a degraded result (or failing). Default mode does 0.
_AUTO_PARSE_RETRIES = 2


class BaseAgent(ABC):
    """Abstract base for all pipeline agents."""

    # ---- Subclass-declared attributes ----------------------------------------

    #: Name used in logs and agent_trail
    name: str = "unnamed_agent"

    #: Model identifier (e.g. "claude-opus-4-5", "claude-haiku-3-5")
    model: str = "claude-sonnet-4-6"

    #: Tool capabilities requested from the backend
    tools: list[str] = []

    #: Hard ceiling on agentic loop turns
    max_turns: int = 30

    #: Extended-thinking budget in tokens. None = thinking disabled (default).
    #: When set, the backend enables Anthropic extended thinking with this budget.
    thinking_budget: int | None = None

    #: One-sentence description of what this agent does (used in system prompt construction)
    task_description: str = ""

    # ---- Path-scope override -------------------------------------------------

    def path_scope(
        self, input_data: Any
    ) -> tuple[set[str], "Path | None"] | tuple[set[str], "Path | None", set[str]] | None:
        """Override in subclass to constrain Read/Glob/Bash to a path set.

        Returns either:
          (allowed_paths, target_root) — restrict Read/Edit/Write to exactly
            allowed_paths; or
          (allowed_paths, target_root, glob_dirs) — additionally permit
            Read/Glob anywhere under each dir in glob_dirs (subtree scope).

        target_root also becomes the agent's working directory, so relative
        tool calls resolve against the run's --target rather than the process
        launch directory. The orchestrator hydrates these from on-disk
        artifacts. Returning None (default) means no enforcement.

        RepoScannerAgent must discover files it wasn't told about, so it scopes
        to the whole target subtree (empty file allowlist + target_root as a
        glob dir) rather than a fixed file list; everyone else narrows to the
        specific files their component owns.
        """
        return None

    # ---- System prompt — must be loaded from prompts/ at import time in subclasses --

    #: System prompt string, loaded from prompts/{name}.txt at agent module import
    system_prompt: str = ""

    # --------------------------------------------------------------------------

    def __init__(self, backend: AgentBackend, limiter: ConcurrencyLimiter) -> None:
        self._backend = backend
        self._limiter = limiter

    @abstractmethod
    def build_prompt(self, input_data: Any) -> str:
        """Format the input data into a user prompt string."""

    @abstractmethod
    def parse_output(self, raw: str) -> BaseModel:
        """Parse the agent's raw text response into the output Pydantic model.

        Raises AgentParseError on parse failure.
        """

    def degraded_output(self, input_data: Any, error: str) -> BaseModel | None:
        """Fallback when output can't be parsed after the --auto retry budget.

        Return a valid minimal model to let the pipeline continue past a weak-model
        failure, or None (the default) to raise WeakModelError instead. Only agents
        with a sanctioned empty/degraded outcome should override this — never
        fabricate data for an agent whose output is load-bearing downstream.
        """
        return None

    async def run(self, input_data: Any) -> tuple[BaseModel, BackendResponse]:
        """Acquire semaphore slot, call backend, parse output, return (model, response).

        Retry logic is delegated to ConcurrencyLimiter.run_with_retry.
        """
        user_prompt = self.build_prompt(input_data)

        scope = self.path_scope(input_data)
        permission_hook = None
        cwd: str | None = None
        if scope is not None:
            allowed_paths, target_root = scope[0], scope[1]
            glob_dirs = scope[2] if len(scope) > 2 else None
            if target_root is not None:
                cwd = str(target_root)
                permission_hook = make_path_allowlist_hook(
                    allowed_paths=allowed_paths,
                    target_root=target_root,
                    extra_glob_dirs=list(glob_dirs) if glob_dirs else None,
                )

        def _make_call(prompt: str) -> Callable[[], Any]:
            async def _call() -> BackendResponse:
                logger.debug(
                    "agent.call agent=%s model=%s tools=%s max_turns=%d "
                    "thinking_budget=%s scope=%s",
                    self.name, self.model, self.tools, self.max_turns,
                    self.thinking_budget,
                    "off" if scope is None else f"{len(scope[0])} files",
                )
                return await self._backend.query(
                    system_prompt=self.system_prompt,
                    user_prompt=prompt,
                    model=self.model,
                    tools=self.tools,
                    max_turns=self.max_turns,
                    thinking_budget=self.thinking_budget,
                    permission_hook=permission_hook,
                    cwd=cwd,
                )
            return _call

        # --auto mode governs how unparseable output is handled. OFF (default):
        # the first response that won't parse fails loudly — a too-weak model is
        # never silently worked around. ON: re-query the model, feeding the parser
        # error back as a repair hint so it can recover rather than repeat the
        # malformed shape, and if still failing let the agent fall back to a
        # degraded result instead of stopping the run. (run_with_retry, inside
        # each attempt, separately handles transient backend/network errors.)
        auto = bool(getattr(self._limiter, "auto", False))
        retries = _AUTO_PARSE_RETRIES if auto else 0
        prompt = user_prompt
        for attempt in range(retries + 1):
            resp = await self._limiter.run_with_retry(
                _make_call(prompt),
                agent_name=self.name,
            )
            logger.debug(
                "agent.response agent=%s tokens_in=%d tokens_out=%d turns=%d",
                self.name, resp.tokens_in, resp.tokens_out, getattr(resp, "num_turns", 0),
            )

            cleaned = _extract_json(resp.text)
            try:
                return self.parse_output(cleaned), resp
            except AgentParseError as exc:
                cause = str(exc)
            except Exception as exc:
                # Unexpected error inside parse_output — not a model-output shape
                # issue. Don't retry it; surface immediately.
                raise AgentParseError(self.name, str(exc)) from exc

            if attempt < retries:
                logger.warning(
                    "agent.malformed_output agent=%s model=%s attempt=%d/%d "
                    "error=%s — re-querying with repair hint (--auto)",
                    self.name, self.model, attempt + 1, retries, cause,
                )
                prompt = user_prompt + _repair_hint(cause, cleaned)
                continue

            # Terminal: out of retries (--auto) or no retry allowed (default).
            if auto:
                degraded = self.degraded_output(input_data, cause)
                if degraded is not None:
                    logger.warning(
                        "agent.weak_model agent=%s model=%s — output unparseable "
                        "after %d attempt(s); using degraded fallback. Consider a "
                        "stronger model for this step.",
                        self.name, self.model, attempt + 1,
                    )
                    return degraded, resp
            else:
                logger.warning(
                    "agent.parse_failed agent=%s model=%s error=%s — failing "
                    "(run with --auto to retry automatically)",
                    self.name, self.model, cause,
                )
            raise WeakModelError(self.name, self.model, attempt + 1, cause)

        # The loop's final iteration always returns or raises; this is unreachable.
        raise WeakModelError(self.name, self.model, retries + 1, "no attempts made")


def _repair_hint(error: str, previous: str) -> str:
    """A suffix appended to the user prompt on a parse-retry, telling the model
    exactly how its previous output failed to parse. Generic across all agents —
    it does not assume any particular schema, only that the contract is a single
    JSON object."""
    snippet = previous.strip()
    if len(snippet) > 400:
        snippet = snippet[:400] + "…"
    return (
        "\n\n"
        "--- OUTPUT FORMAT CORRECTION (your previous response was rejected) ---\n"
        f"Parser error: {error}\n"
        f"Your previous response began with: {snippet!r}\n"
        "Return ONLY a single valid JSON OBJECT: it must start with '{' and end "
        "with '}', include every required field, and must NOT be a bare array, "
        "prose, or wrapped in markdown code fences."
    )


def _extract_json(raw: str) -> str:
    """Best-effort: pull a complete JSON object/array out of a model response.

    Handles: raw JSON, ```json fenced blocks, prose preceding/following JSON,
    and deeply-nested structures. Uses Python's JSON decoder for bracket
    matching so it never truncates mid-object the way a regex would.

    Strategy:
      1. Strip leading/trailing fence markers (``` or ```json) if present.
      2. Walk the string, and at every `{` or `[`, attempt json.JSONDecoder
         raw_decode. The first successful parse gives the exact span of the
         first complete top-level JSON value. Prefer object spans over array
         spans when both succeed at the same position — agent outputs are
         object-shaped by contract.
      3. Fall back to the raw string if no parse succeeds (the caller's
         pydantic validation will surface the real error).
    """
    import json as _json
    s = raw.strip()
    # Strip fenced block markers if the entire response is wrapped.
    if s.startswith("```"):
        nl = s.find("\n")
        if nl != -1:
            s = s[nl + 1:]
        if s.endswith("```"):
            s = s[:-3].rstrip()

    decoder = _json.JSONDecoder()
    array_match: str | None = None
    array_end = 0
    i = 0
    while i < len(s):
        c = s[i]
        if c not in "{[":
            i += 1
            continue
        try:
            _, end = decoder.raw_decode(s, i)
        except _json.JSONDecodeError:
            i += 1
            continue
        candidate = s[i:end]
        if c == "{":
            # Object found — agent contracts are object-shaped, prefer this
            # over any leading array we may have collected.
            return candidate
        # Array decoded successfully. Remember it but keep scanning for an
        # object that starts AFTER the array ends — handles "[prelude] {object}".
        if array_match is None:
            array_match = candidate
            array_end = end
        i = max(end, i + 1)

    return array_match or s
