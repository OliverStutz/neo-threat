#!/usr/bin/env python3
"""Neo Threat — CLI entry point.

Usage:
    python main.py --target ./my-project
    python main.py --target ./my-project --max-step 3
    python main.py --target ./my-project --run-id abc12345
    python main.py --list-runs
    python main.py --target ./my-project --max-concurrent 3 -v
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
import uuid
from pathlib import Path

# ---------------------------------------------------------------------------
# Logging setup — must happen before imports that log at module level
# ---------------------------------------------------------------------------


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s %(levelname)-8s %(ctx_prefix)s%(message)s"
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter(fmt))
    logging.basicConfig(level=level, handlers=[handler])
    # Quiet noisy third-party loggers
    logging.getLogger("claude_agent_sdk").setLevel(logging.WARNING)


class _ContextFilter(logging.Filter):
    """Inject contextvars into every log record."""

    def filter(self, record: logging.LogRecord) -> bool:
        from pipeline.orchestrator import _cv_run_id, _cv_step
        run_id = _cv_run_id.get("-")
        step = _cv_step.get("-")
        parts = []
        if run_id and run_id != "-":
            parts.append(f"run_id={run_id}")
        if step and step != "-":
            parts.append(f"step={step}")
        record.ctx_prefix = (" ".join(parts) + " ") if parts else ""
        return True


def _install_context_filter() -> None:
    for h in logging.root.handlers:
        h.addFilter(_ContextFilter())


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="neo-threat",
        description="Neo-Threat — multi-agent threat modeling pipeline.",
    )
    p.add_argument(
        "--target",
        type=Path,
        help="Path to the target repository to analyze.",
    )
    p.add_argument(
        "--run-id",
        help="Resume an existing run by its ID. If omitted, a new run ID is generated.",
    )
    p.add_argument(
        "--max-step",
        type=int,
        choices=range(1, 8),
        metavar="N",
        help="Halt cleanly after completing step N (1–7).",
    )
    p.add_argument(
        "--max-concurrent",
        type=int,
        default=5,
        help="Maximum concurrent agent calls (default: 5).",
    )
    p.add_argument(
        "--auto",
        action="store_true",
        help=(
            "Keep going when an agent returns malformed output: automatically "
            "re-query the model with a repair hint, and degrade classifier steps "
            "(CWE/ATT&CK) to an empty result rather than stopping. Costs extra API "
            "calls. WITHOUT --auto (the default), the first unparseable output "
            "fails the run loudly, so a too-weak model is surfaced immediately "
            "instead of being silently worked around."
        ),
    )
    p.add_argument(
        "--list-runs",
        action="store_true",
        help="List all runs in the artifacts directory and exit.",
    )
    p.add_argument(
        "--license",
        action="store_true",
        help="Show license information (GNU AGPL-3.0) and exit.",
    )
    p.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable DEBUG logging.",
    )
    p.add_argument(
        "--external-docs",
        type=Path,
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Extra documentation path(s) to analyze in addition to files inside "
            "--target. Repeat the flag to pass multiple paths. Each path may be a "
            "directory (walked recursively) or a single file."
        ),
    )
    p.add_argument(
        "--artifacts-dir",
        type=Path,
        default=Path(".artifacts"),
        help="Base directory for run artifacts (default: .artifacts).",
    )
    return p


def list_runs(artifacts_dir: Path) -> None:
    """Print a summary of all existing runs."""
    if not artifacts_dir.exists():
        print(f"No runs found (artifacts directory {artifacts_dir} does not exist).")
        return

    runs = sorted(
        d for d in artifacts_dir.iterdir()
        if d.is_dir() and not d.name.startswith(".")
    )
    if not runs:
        print("No runs found.")
        return

    print(f"{'Run ID':<32}  {'Target':<40}  {'Status'}")
    print("-" * 90)
    for run_dir in runs:
        meta_path = run_dir / "run_metadata.json"
        if meta_path.exists():
            try:
                from contracts.run_metadata import RunMetadata
                meta = RunMetadata.model_validate_json(
                    meta_path.read_text(encoding="utf-8")
                )
                # Determine overall status
                statuses = {s.status for s in meta.step_status.values()}
                if "running" in statuses:
                    status = "running"
                elif "failed" in statuses:
                    status = "failed"
                elif (run_dir / "report.json").exists():
                    status = "complete"
                else:
                    status = "partial"
                print(f"{meta.run_id:<32}  {meta.target_path[:40]:<40}  {status}")
            except Exception:
                print(f"{run_dir.name:<32}  (metadata unreadable)")
        else:
            print(f"{run_dir.name:<32}  (no metadata)")


def print_license() -> None:
    """Print license information (GNU AGPL-3.0) and exit.

    Shows the standard AGPL notice and points to the full license text (the
    LICENSE file at the repository root, plus the canonical FSF URL). Reads
    nothing else and modifies no state.
    """
    license_path = Path(__file__).resolve().parent / "LICENSE"
    lines = [
        "Neo-Threat — multi-agent threat modeling pipeline.",
        "Copyright (C) 2026  Sebastian Finch and Oliver Stutz",
        "",
        "This program is free software: you can redistribute it and/or modify it",
        "under the terms of the GNU Affero General Public License, version 3, as",
        "published by the Free Software Foundation.",
        "",
        "This program is distributed WITHOUT ANY WARRANTY; without even the implied",
        "warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the",
        "GNU Affero General Public License for more details.",
        "",
        "License: GNU AGPL-3.0  <https://www.gnu.org/licenses/agpl-3.0.txt>",
    ]
    if license_path.exists():
        lines.append(f"Full text: {license_path}")
    lines.append("Source:  https://github.com/OliverStutz/neo-threat")
    print("\n".join(lines))


async def _run(args: argparse.Namespace) -> None:
    from infrastructure.backend_factory import get_backend
    from infrastructure.path_constraint import PathConstraint
    from infrastructure.sandbox_probe import require_sandbox
    from pipeline.orchestrator import Orchestrator, RunConfig

    run_id = args.run_id or uuid.uuid4().hex[:12]
    if not args.run_id:
        print(f"Run ID: {run_id}", flush=True)

    external_docs: list[Path] = []
    for p in args.external_docs:
        rp = p.resolve()
        if not rp.exists():
            print(f"warning: --external-docs path does not exist, skipping: {rp}",
                  file=sys.stderr)
            continue
        external_docs.append(rp)

    config = RunConfig(
        target_path=args.target.resolve(),
        run_id=run_id,
        max_step=args.max_step,
        max_concurrent=args.max_concurrent,
        artifacts_dir=args.artifacts_dir,
        verbose=args.verbose,
        external_doc_paths=external_docs,
        auto=args.auto,
    )

    # Verify the OS-level agent sandbox can engage before doing any work. Fails
    # loud unless --auto degrades to callback-only enforcement.
    probe = require_sandbox(auto=config.auto)

    # Run-level filesystem boundary applied to every agent: read-only over the
    # target tree + external doc dirs. The sandbox is enabled only when the probe
    # confirmed it can engage (otherwise --auto runs callback-only).
    constraint = PathConstraint.for_run(
        config.target_path,
        config.external_doc_paths,
        sandbox_enabled=probe.ok,
    )

    backend = get_backend(constraint)
    orchestrator = Orchestrator(config=config, backend=backend)
    await orchestrator.run()


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.license:
        print_license()
        return

    _configure_logging(args.verbose)
    _install_context_filter()

    logger = logging.getLogger(__name__)

    if args.list_runs:
        list_runs(args.artifacts_dir)
        return

    if not args.target:
        parser.error("--target is required unless --list-runs is specified.")

    if not args.target.exists():
        parser.error(f"Target path does not exist: {args.target}")

    if not args.target.is_dir():
        parser.error(f"Target path is not a directory: {args.target}")

    try:
        asyncio.run(_run(args))
    except KeyboardInterrupt:
        logger.info("pipeline.interrupted (KeyboardInterrupt)")
        sys.exit(130)
    except Exception as exc:
        logger.error("pipeline.fatal_error error=%s", exc)
        sys.exit(1)


if __name__ == "__main__":
    main()
