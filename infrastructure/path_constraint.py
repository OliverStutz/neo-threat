"""PathConstraint — single source of truth for a run's filesystem boundary.

Every agent in the pipeline is read-only and must be confined to the run's
target tree plus any ``--external-docs`` directories. This module centralises
that boundary and projects it onto the two enforcement layers:

  * Layer A (hard) — the OS-level sandbox: ``sdk_sandbox()`` / ``add_dirs()`` /
    ``target_root`` feed the SDK's ``ClaudeAgentOptions`` so bubblewrap confines
    the agent process and any Bash subprocess to the allowed roots, read-only.
  * Layer B (precise) — the in-process ``can_use_tool`` callback: ``to_hook()``
    builds the allowlist that gives clear per-tool deny messages and lets an
    agent narrow further to the specific files its component owns.

``.artifacts/<run_id>/`` is deliberately NOT part of the boundary: artifacts are
written by the trusted host process (ArtifactStore), never by a model-driven
tool, so agents need no write access anywhere.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from infrastructure.permission_hook import make_path_allowlist_hook


@dataclass(frozen=True)
class PathConstraint:
    """The set of directories agents in a run may read from."""

    target_root: Path
    external_dirs: tuple[Path, ...] = ()
    # When the startup sandbox probe fails and --auto degrades to callback-only,
    # the OS sandbox is switched off but cwd/add_dirs/Layer-B still apply.
    sandbox_enabled: bool = True

    @classmethod
    def for_run(
        cls,
        target_root: str | Path,
        external_doc_paths: list[str | Path] | None = None,
        sandbox_enabled: bool = True,
    ) -> "PathConstraint":
        ext = tuple(
            Path(p).resolve() for p in (external_doc_paths or [])
        )
        return cls(
            target_root=Path(target_root).resolve(),
            external_dirs=ext,
            sandbox_enabled=sandbox_enabled,
        )

    # ---- allowed roots -------------------------------------------------------

    def read_roots(self) -> list[Path]:
        """All directories any agent may read from (target + external docs)."""
        return [self.target_root, *self.external_dirs]

    def add_dirs(self) -> list[str]:
        """Extra readable dirs beyond cwd for the SDK.

        cwd is pinned to target_root, so only the external doc dirs need to be
        named explicitly here.
        """
        return [str(d) for d in self.external_dirs]

    # ---- Layer A: OS sandbox -------------------------------------------------

    def sdk_sandbox(self) -> dict[str, Any] | None:
        """SandboxSettings (a TypedDict → plain dict) for ClaudeAgentOptions.

        Returns None when the sandbox is disabled (degraded --auto mode), so the
        caller simply omits the sandbox field.

        The OS sandbox confines the agent (and Bash subprocesses) to cwd +
        add_dirs, read-only. Bash is auto-allowed because the sandbox contains it
        at the kernel level — no command-pattern denylist needed. Local network
        is restricted: no agent runs network-dependent Bash; the agent's own API
        traffic and server-side WebSearch are not sandboxed Bash egress.
        """
        if not self.sandbox_enabled:
            return None
        return {
            "enabled": True,
            "autoAllowBashIfSandboxed": True,
            "allowUnsandboxedCommands": False,
            "network": {
                "allowManagedDomainsOnly": True,
                "allowLocalBinding": False,
            },
        }

    # ---- Layer B: in-process permission callback -----------------------------

    def to_hook(
        self,
        allowed_files: set[str] | None = None,
        on_deny: Callable[[str, str, str], None] | None = None,
    ) -> Callable[[str, dict[str, Any], Any], Awaitable[Any]]:
        """Build the can_use_tool callback for this constraint.

        With no allowed_files, the agent may read/glob anywhere under the read
        roots (subtree scope) — the baseline for discovery agents. Pass a file
        set to narrow to specific files (per-component least privilege); the read
        roots remain the outer boundary.
        """
        return make_path_allowlist_hook(
            allowed_paths=set(allowed_files or ()),
            target_root=self.target_root,
            extra_glob_dirs=[str(d) for d in self.read_roots()],
            on_deny=on_deny,
        )
