"""Permission hook — hard-allowlist enforcement for agent tool calls.

Wraps the Claude Agent SDK `can_use_tool` callback. Given a set of paths
the agent is allowed to touch, intercepts every Read / Glob / Bash / Edit /
Write call and denies anything that targets a path outside the allowlist.

Designed to compose with `pipeline.scope_resolver`: the orchestrator computes
the same path set used as a prompt-side hint and as the enforcement allowlist,
so the agent never sees inconsistent guidance.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


# Tools we actually constrain. Anything not listed is allowed through —
# WebSearch, TodoWrite, etc. don't access the filesystem.
_FS_TOOLS: frozenset[str] = frozenset({"Read", "Glob", "Grep", "Bash", "Edit", "Write", "NotebookEdit"})

# Bash patterns that we block outright regardless of path checks. These
# either escape the working directory or reach into sensitive system areas.
# Conservative — we'd rather deny a legitimate command and force the agent
# to use Read/Glob than risk a sandbox bypass.
_BASH_BLOCKED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|[\s;&|`(])cd\s+(\.\.|/)"),       # cd .. or cd /
    re.compile(r"(^|[\s;&|`(])(rm|mv|chmod|chown|sudo)\s+-?-?[^/]*/"),  # destructive on absolute paths
    re.compile(r"(^|[\s])/etc/"),                     # touching /etc
    re.compile(r"(^|[\s])/root/"),
    re.compile(r"(^|[\s])\$HOME"),
    re.compile(r"(^|[\s])~/"),
    re.compile(r"\b(curl|wget|nc|ssh|scp)\b"),        # network egress
)


def _resolve(p: str | Path, root: Path) -> Path:
    """Resolve a path against the target root. Returns absolute Path."""
    pp = Path(p)
    if not pp.is_absolute():
        pp = root / pp
    # Resolve symlinks/.. to canonical form. strict=False because the path
    # may not exist yet (Write tool).
    return pp.resolve(strict=False)


def _is_under(path: Path, allowed_paths: set[Path], allowed_dirs: set[Path]) -> bool:
    """True iff path is exactly in allowed_paths OR inside one of allowed_dirs."""
    if path in allowed_paths:
        return True
    for d in allowed_dirs:
        try:
            path.relative_to(d)
            return True
        except ValueError:
            continue
    return False


def make_path_allowlist_hook(
    allowed_paths: set[str],
    target_root: Path,
    extra_glob_dirs: list[str] | None = None,
    on_deny: Callable[[str, str, str], None] | None = None,
) -> Callable[[str, dict[str, Any], Any], Awaitable[Any]]:
    """Build a `can_use_tool` callback that enforces a path allowlist.

    Args:
      allowed_paths: file paths (relative to target_root or absolute) the
        agent may Read/Edit/Write.
      target_root: the run's --target directory; relative paths in tool
        inputs resolve against this.
      extra_glob_dirs: directories Glob/Grep may search even when individual
        files aren't in the allowlist (useful when you want to permit
        discovery of new files within a scoped subtree).
      on_deny: optional callback invoked as on_deny(tool, target, reason)
        for every denial — useful for surfacing scope problems in tests.

    Returns:
      Async callable matching the SDK's can_use_tool signature.
    """
    target_root = target_root.resolve()
    abs_allowed: set[Path] = {_resolve(p, target_root) for p in allowed_paths}
    abs_glob_dirs: set[Path] = {_resolve(d, target_root) for d in (extra_glob_dirs or [])}

    # Lazy import so the module is usable when the SDK is absent (tests).
    def _allow(updated_input: dict[str, Any] | None = None) -> Any:
        from claude_agent_sdk.types import PermissionResultAllow  # type: ignore
        return PermissionResultAllow(
            behavior="allow",
            updated_input=updated_input,
            updated_permissions=None,
        )

    def _deny(message: str) -> Any:
        from claude_agent_sdk.types import PermissionResultDeny  # type: ignore
        return PermissionResultDeny(behavior="deny", message=message, interrupt=False)

    async def hook(tool_name: str, tool_input: dict[str, Any], _context: Any) -> Any:
        if tool_name not in _FS_TOOLS:
            return _allow()

        # Bash: pattern checks first, then path checks for any obvious file refs.
        if tool_name == "Bash":
            cmd = tool_input.get("command", "")
            for pat in _BASH_BLOCKED_PATTERNS:
                if pat.search(cmd):
                    msg = f"Bash command rejected: matches blocked pattern ({pat.pattern!r})"
                    if on_deny:
                        on_deny(tool_name, cmd, msg)
                    logger.info("permission.deny tool=Bash reason=%s", msg)
                    return _deny(msg)
            return _allow()

        # File-targeting tools: Read, Edit, Write, NotebookEdit
        if tool_name in {"Read", "Edit", "Write", "NotebookEdit"}:
            target = tool_input.get("file_path") or tool_input.get("notebook_path")
            if not target:
                return _allow()  # malformed input — let the tool itself error
            resolved = _resolve(target, target_root)
            if _is_under(resolved, abs_allowed, abs_glob_dirs):
                return _allow()
            msg = (
                f"{tool_name} denied: {target} is outside this agent's path scope. "
                f"Scope is {len(abs_allowed)} files anchored at {target_root}."
            )
            if on_deny:
                on_deny(tool_name, str(target), msg)
            logger.info("permission.deny tool=%s target=%s", tool_name, target)
            return _deny(msg)

        # Glob/Grep: check the search root. The agent cwd is pinned to
        # target_root (see base_agent.run), so a path-less, cwd-relative search
        # is naturally scoped to the target; absolute paths outside the allowed
        # dirs are rejected.
        if tool_name in {"Glob", "Grep"}:
            search_root = tool_input.get("path")
            if not search_root:
                return _allow()  # cwd-relative, anchored at target_root
            resolved = _resolve(search_root, target_root)
            # Allow if the search root itself is target_root or a subdirectory
            # of it that overlaps with any allowed dir.
            try:
                resolved.relative_to(target_root)
                return _allow()
            except ValueError:
                pass
            if _is_under(resolved, abs_allowed, abs_glob_dirs):
                return _allow()
            msg = f"{tool_name} denied: search path {search_root} is outside target root"
            if on_deny:
                on_deny(tool_name, str(search_root), msg)
            logger.info("permission.deny tool=%s target=%s", tool_name, search_root)
            return _deny(msg)

        return _allow()

    return hook
