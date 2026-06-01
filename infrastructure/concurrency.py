"""ConcurrencyLimiter — global asyncio.Semaphore with retry/backoff helpers."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Coroutine
from typing import Any, TypeVar

from infrastructure.errors import BackendError, MaxTurnsError, QuotaExhaustedError

logger = logging.getLogger(__name__)

T = TypeVar("T")

_DEFAULT_MAX_CONCURRENT = 5
_DEFAULT_MAX_RETRIES = 3
_DEFAULT_BACKOFF_BASE = 2.0  # seconds; doubles per retry


class ConcurrencyLimiter:
    """Process-wide semaphore and retry wrapper for all backend calls."""

    def __init__(
        self,
        max_concurrent: int = _DEFAULT_MAX_CONCURRENT,
        auto: bool = False,
    ) -> None:
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self.max_concurrent = max_concurrent
        # --auto mode. When True, BaseAgent.run re-queries a model whose output
        # won't parse and degrades classifier steps to empty rather than stopping.
        # When False (default), the first unparseable output fails loudly so a
        # too-weak model is never silently worked around. Costs extra API calls.
        self.auto = auto

    @property
    def semaphore(self) -> asyncio.Semaphore:
        return self._semaphore

    async def run_with_semaphore(
        self,
        coro_factory: Callable[[], Coroutine[Any, Any, T]],
    ) -> T:
        """Acquire semaphore, run coroutine, release.  Does NOT include retry logic —
        callers that want retry should use run_with_retry instead."""
        async with self._semaphore:
            return await coro_factory()

    async def run_with_retry(
        self,
        coro_factory: Callable[[], Coroutine[Any, Any, T]],
        agent_name: str,
        max_retries: int = _DEFAULT_MAX_RETRIES,
        backoff_base: float = _DEFAULT_BACKOFF_BASE,
    ) -> T:
        """Acquire semaphore, run coroutine, retry transient errors with exponential backoff.

        - QuotaExhaustedError is re-raised immediately (no retry).
        - BackendError with retryable=True is retried up to max_retries times.
        - All other exceptions propagate.
        """
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                async with self._semaphore:
                    return await coro_factory()
            except QuotaExhaustedError:
                raise
            except BackendError as exc:
                if not exc.retryable:
                    if isinstance(exc, MaxTurnsError):
                        logger.error(
                            "backend.max_turns_exceeded agent=%s max_turns=%d — "
                            "TOO MANY THREATS TO CONSOLIDATE IN ONE PASS. Raise "
                            "max_turns for %s in its agents/*.py file (or reduce "
                            "the input). Not retrying: this is deterministic.",
                            agent_name,
                            exc.max_turns,
                            agent_name,
                        )
                    raise
                last_exc = exc
                if attempt < max_retries:
                    delay = backoff_base ** attempt
                    logger.warning(
                        "backend.transient_error agent=%s attempt=%d/%d delay=%.1fs err=%s",
                        agent_name,
                        attempt + 1,
                        max_retries,
                        delay,
                        exc,
                    )
                    await asyncio.sleep(delay)
                else:
                    logger.error(
                        "backend.final_failure agent=%s after %d retries err=%s",
                        agent_name,
                        max_retries,
                        exc,
                    )
        raise last_exc  # type: ignore[misc]
