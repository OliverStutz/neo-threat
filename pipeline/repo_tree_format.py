"""Compact text rendering of a RepoTree for embedding in agent prompts.

The on-disk repo_tree.json stays canonical (full file list + family records)
for audit and downstream consumption. This module produces a much smaller
plaintext view for the *prompt* — directory-grouped, with detected file
families collapsed to a one-line header plus a few sample names.

On real repos this typically cuts the embedded representation by 60-80%
versus dumping the full JSON. The agent retains full discovery power because
it has Read/Glob/Bash tools and the family header tells it the directory and
extension to enumerate on demand.
"""

from __future__ import annotations

from collections import defaultdict

from contracts.repo_tree import RepoTree


def format_for_prompt(tree: RepoTree) -> str:
    """Render a RepoTree as a compact, dir-grouped, family-collapsed listing."""
    family_members: set[str] = set()
    for fam in tree.families:
        family_members.update(fam.members)

    nonfam_by_dir: dict[str, list[str]] = defaultdict(list)
    for path in tree.files:
        if path in family_members:
            continue
        if "/" in path:
            d, b = path.rsplit("/", 1)
        else:
            d, b = "", path
        nonfam_by_dir[d].append(b)

    lines: list[str] = [
        f"# repo file tree — {tree.file_count} files, "
        f"{len(tree.families)} families collapsed",
        f"# target: {tree.target_path}",
        f"# excluded: {', '.join(tree.excluded_patterns) or '(none)'}",
        "",
    ]

    for d in sorted(nonfam_by_dir):
        lines.append(f"{d or '.'}/")
        for b in sorted(nonfam_by_dir[d]):
            lines.append(f"  {b}")

    if tree.families:
        lines.append("")
        lines.append(
            "# file families — catalogues of similar sibling files (same dir, "
            "same ext, shared shape). Samples shown; use Glob/Read on the "
            "directory to enumerate the full set if needed."
        )
        for fam in tree.families:
            lines.append(
                f"{fam.parent}/  [FAMILY {fam.family_id}: {fam.size}× {fam.ext}, "
                f"template='{fam.dominant_template}']"
            )
            for s in fam.samples:
                lines.append(f"  {s.rsplit('/', 1)[-1]}  (sample)")
            remaining = fam.size - len(fam.samples)
            if remaining > 0:
                lines.append(
                    f"  ... +{remaining} more {fam.ext} files in {fam.parent}/"
                )

    return "\n".join(lines)
