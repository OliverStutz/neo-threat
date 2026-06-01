"""Deterministic resolver: which file paths is a given agent allowed to see?

One source of truth for both:
  - the prompt-side hint ("look at these files first")
  - the permission-hook backstop ("you may not Read outside this set")

Reads on-disk artifacts only. Never invokes an LLM.
"""

from __future__ import annotations

import re

from contracts.document_inventory import DocumentEntry
from contracts.repo_inventory import ComponentEntry, RepoInventory
from contracts.repo_tree import RepoTree
from contracts.threat_finding import ThreatFinding

# Files that are routinely needed across components: build manifests, shared
# types, common utilities. Auto-included so a focused agent can still resolve
# imports without a permission denial cascade.
_SHARED_FILE_GLOBS: tuple[str, ...] = (
    "go.mod", "go.sum",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "Cargo.toml", "Cargo.lock",
    "pyproject.toml", "requirements.txt", "Pipfile", "Pipfile.lock",
    "tsconfig.json", "Makefile", "Dockerfile",
)
_SHARED_DIR_PREFIXES: tuple[str, ...] = (
    "src/types/", "src/common/", "src/lib/", "src/utils/", "src/dto/",
    "src/shared/", "lib/", "common/", "types/",
)

# Affected-component values are free-text like
#   "Platform Backend (src/routes/scim_routes.go)"
#   "Platform Backend (src/jwt/jwt_parser.go, .gitlab-ci.yml)"
# This regex pulls the parenthesised path hints out.
_PATH_HINT_RE = re.compile(r"\(([^)]+)\)")


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _shared_paths_in(repo_tree: RepoTree) -> set[str]:
    """Resolve the SHARED globs against the actual repo file list."""
    out: set[str] = set()
    files = set(repo_tree.files)
    for stem in _SHARED_FILE_GLOBS:
        # Match by basename anywhere in the tree
        for f in files:
            if f == stem or f.endswith("/" + stem):
                out.add(f)
    for prefix in _SHARED_DIR_PREFIXES:
        for f in files:
            if f.startswith(prefix):
                out.add(f)
    return out


def _extract_path_hints(affected_component: str, repo_tree: RepoTree) -> set[str]:
    """Pull explicit path hints out of an affected_component free-text string.

    Returns only hints that resolve to actual files in repo_tree.files —
    drops noise like 'tcp://buildkit:1234' or arbitrary descriptors.
    """
    files = set(repo_tree.files)
    hints: set[str] = set()
    for match in _PATH_HINT_RE.finditer(affected_component):
        for token in match.group(1).split(","):
            token = token.strip()
            if not token:
                continue
            if token in files:
                hints.add(token)
    return hints


def _component_owning(path: str, inventory: RepoInventory) -> ComponentEntry | None:
    """Find the inventory component that lists this path under its paths[]."""
    for c in inventory.components:
        if path in c.paths:
            return c
    return None


def _families_inside(component: ComponentEntry, repo_tree: RepoTree) -> set[str]:
    """Union family members for any family whose parent dir falls inside this
    component's paths set. Defensive: closes the gap left by the compressed
    repo-tree prompt format, where the scanner may not have enumerated every
    family member into a component's paths[].
    """
    component_dirs = {p.rsplit("/", 1)[0] for p in component.paths if "/" in p}
    component_path_set = set(component.paths)
    out: set[str] = set()
    for fam in repo_tree.families:
        if fam.parent in component_dirs:
            out.update(fam.members)
            continue
        # Or: any sample of the family already lives in this component
        if any(s in component_path_set for s in fam.samples):
            out.update(fam.members)
    return out


def _normalise(name: str) -> str:
    """Lower-case alphanumeric token set for fuzzy name matching."""
    return re.sub(r"[^a-z0-9]+", " ", name.lower()).strip()


def _fuzzy_match_component(name: str, inventory: RepoInventory) -> ComponentEntry | None:
    """Match a free-text component name to an inventory component by token overlap.

    Strategy: any inventory component whose id, when split on '_', shares
    at least one token with the normalised name is a candidate; the candidate
    with the most overlap wins. Returns None if no overlap.
    """
    name_tokens = set(_normalise(name).split())
    if not name_tokens:
        return None
    best: tuple[int, ComponentEntry] | None = None
    for c in inventory.components:
        id_tokens = set(c.id.split("_"))
        overlap = len(name_tokens & id_tokens)
        if overlap == 0:
            continue
        if best is None or overlap > best[0]:
            best = (overlap, c)
    return best[1] if best else None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def paths_for_component(
    component_ref: str,
    repo_inventory: RepoInventory,
    repo_tree: RepoTree,
    include_shared: bool = True,
) -> set[str]:
    """Resolve a component reference (id OR free-text name) to its file scope.

    The returned set contains every file the agent is allowed to read for
    work scoped to this component: the component's paths, family members
    rooted in its directories, and (optionally) shared build/types files.
    Empty set if no component matches — caller decides whether to bail or
    fall back to unrestricted.
    """
    # Try exact id match first
    component = next(
        (c for c in repo_inventory.components if c.id == component_ref),
        None,
    )
    # Then fuzzy by name
    if component is None:
        component = _fuzzy_match_component(component_ref, repo_inventory)
    if component is None:
        return set()

    out: set[str] = set(component.paths)
    out |= _families_inside(component, repo_tree)
    if include_shared:
        out |= _shared_paths_in(repo_tree)
    return out


def paths_for_document(doc_entry: DocumentEntry) -> set[str]:
    """A document indexer needs to read its document. For bundles, that's
    every member; for singletons, just the path."""
    if doc_entry.member_paths:
        return set(doc_entry.member_paths)
    return {doc_entry.path}


def paths_for_threat(
    finding: ThreatFinding,
    repo_inventory: RepoInventory,
    repo_tree: RepoTree,
    include_shared: bool = True,
) -> set[str]:
    """Resolve a threat finding to the file scope its 6b/6e agents may read.

    Order:
      1. Explicit path hints parsed from affected_component free-text
         ("Name (foo.go, bar.go)") — always included if they resolve.
      2. The component(s) owning those hints — full paths set unioned in.
      3. If no hints resolved, fuzzy-match affected_component name to a
         component and use its scope.
      4. Optional: shared files (go.mod, types/, common/...).
    """
    out: set[str] = set()
    hints = _extract_path_hints(finding.affected_component, repo_tree)
    out |= hints

    # Walk from each hint to its owning component
    seen_components: set[str] = set()
    for hint in hints:
        comp = _component_owning(hint, repo_inventory)
        if comp and comp.id not in seen_components:
            seen_components.add(comp.id)
            out |= set(comp.paths)
            out |= _families_inside(comp, repo_tree)

    # Fuzzy fallback if no hint-owners were found
    if not seen_components:
        comp = _fuzzy_match_component(finding.affected_component, repo_inventory)
        if comp:
            out |= set(comp.paths)
            out |= _families_inside(comp, repo_tree)

    if include_shared:
        out |= _shared_paths_in(repo_tree)
    return out
