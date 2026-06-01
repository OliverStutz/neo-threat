"""Startup probe: verify the OS-level agent sandbox can actually engage.

The Claude Agent SDK's ``SandboxSettings`` delegate to the platform sandbox. On
Linux that is bubblewrap (``bwrap``) backed by unprivileged user namespaces —
which are NOT universal: absent on minimal images, disabled on Ubuntu 23.10+
(AppArmor), RHEL, hardened kernels, and many container/CI environments.

Because the sandbox is the layer that hard-contains agents (and any Bash
subprocess they spawn) to the target tree, we refuse to run agents unsandboxed
unless explicitly opted out via ``--auto``. A missing sandbox therefore fails
loud rather than silently letting agents read outside the target.

This module only checks prerequisites; it does not itself apply the sandbox
(that is the SDK/CLI's job). It runs a representative ``bwrap`` invocation that
isolates the capability that actually varies across machines — creating an
unprivileged user namespace — so a green probe is a strong signal the CLI's
Linux sandbox will engage.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass

from infrastructure.errors import SandboxUnavailableError

logger = logging.getLogger(__name__)

# Generous: namespace setup is fast, but a loaded machine or slow disk binding
# the root tree read-only can take a moment. We only run this once per process.
_PROBE_TIMEOUT_S = 15


@dataclass(frozen=True)
class SandboxProbeResult:
    """Outcome of the startup sandbox probe."""

    ok: bool
    reason: str
    bwrap_path: str | None = None


def probe_sandbox() -> SandboxProbeResult:
    """Check whether an OS-level sandbox can be created on this machine.

    Returns a SandboxProbeResult; never raises. Enforcement (fail-loud vs.
    degrade) is the caller's decision — see require_sandbox.
    """
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        return SandboxProbeResult(
            ok=False,
            reason=(
                "bubblewrap (bwrap) is not installed or not on PATH — install it "
                "(e.g. 'pacman -S bubblewrap', 'apt install bubblewrap', or "
                "'dnf install bubblewrap')."
            ),
        )

    # Resolve an always-present no-op binary to exec inside the sandbox.
    true_bin = shutil.which("true") or "/usr/bin/true"

    # Minimal-but-representative sandbox: bind the root tree read-only, give a
    # fresh tmpfs for scratch, and — the part that actually varies by machine —
    # create an unprivileged user + pid namespace. If this exits 0, the CLI's
    # Linux sandbox has what it needs.
    cmd = [
        bwrap,
        "--ro-bind", "/", "/",
        "--tmpfs", "/tmp",
        "--unshare-user",
        "--unshare-pid",
        "--die-with-parent",
        true_bin,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_PROBE_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return SandboxProbeResult(
            ok=False,
            reason=f"sandbox probe timed out after {_PROBE_TIMEOUT_S}s running {bwrap}.",
            bwrap_path=bwrap,
        )
    except OSError as exc:
        return SandboxProbeResult(
            ok=False,
            reason=f"failed to execute {bwrap}: {exc}.",
            bwrap_path=bwrap,
        )

    if proc.returncode == 0:
        return SandboxProbeResult(
            ok=True, reason="bubblewrap sandbox engaged.", bwrap_path=bwrap
        )

    stderr = (proc.stderr or "").strip()
    detail = stderr.splitlines()[-1] if stderr else f"exit code {proc.returncode}"
    hint = ""
    if "namespace" in stderr.lower() or "permission" in stderr.lower():
        hint = (
            " Unprivileged user namespaces appear disabled (common on Ubuntu "
            "23.10+/AppArmor, RHEL, hardened kernels, and some containers). "
            "Enable them (e.g. sysctl kernel.unprivileged_userns_clone=1 and a "
            "non-zero user.max_user_namespaces), or run where the sandbox is "
            "supported."
        )
    return SandboxProbeResult(
        ok=False,
        reason=f"bubblewrap could not create a sandbox: {detail}.{hint}",
        bwrap_path=bwrap,
    )


def require_sandbox(auto: bool) -> SandboxProbeResult:
    """Probe the sandbox at startup; fail loud unless auto-degrade is allowed.

    Returns the probe result so the caller can run sandboxed when ok, or — under
    --auto — proceed with in-process permission-callback enforcement only.
    Raises SandboxUnavailableError when the sandbox is unavailable and auto is
    False.
    """
    result = probe_sandbox()
    if result.ok:
        logger.info("sandbox.probe ok bwrap=%s", result.bwrap_path)
        return result
    if auto:
        logger.warning(
            "sandbox.probe unavailable — DEGRADING to callback-only enforcement "
            "(--auto set): %s",
            result.reason,
        )
        return result
    logger.error("sandbox.probe failed: %s", result.reason)
    raise SandboxUnavailableError(result.reason)
