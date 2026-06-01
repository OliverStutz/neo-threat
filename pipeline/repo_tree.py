"""Pre-step repo_tree.json generator — pure Python, no LLM.

Walks target_path recursively, excludes .git/ subtrees, sorts results,
and atomically writes RepoTree to the artifact store.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

from contracts.repo_tree import FileFamily, RepoTree
from infrastructure.artifact_store import ArtifactStore
from pipeline.family_detector import detect_families

logger = logging.getLogger(__name__)

_EXCLUDED_PATTERNS = [".git"]
_ARTIFACT = "repo_tree.json"


def build_repo_tree(target_path: Path, store: ArtifactStore) -> RepoTree:
    """Walk target_path, build RepoTree, write to store, return model.

    Skips .git/ entirely (does not descend into it).
    No other exclusions — the scanner agent decides what is noise.
    """
    files: list[str] = []

    for item in _walk_excluding_git(target_path):
        if item.is_file():
            try:
                rel = str(item.relative_to(target_path))
                files.append(rel)
            except ValueError:
                continue  # shouldn't happen but be defensive

    files.sort()

    family_dicts = detect_families(files, target_path)
    families = [FileFamily(**fd) for fd in family_dicts]

    tree = RepoTree(
        target_path=str(target_path.resolve()),
        generated_at=datetime.now(tz=timezone.utc),
        excluded_patterns=_EXCLUDED_PATTERNS,
        files=files,
        file_count=len(files),
        families=families,
    )

    store.write(_ARTIFACT, tree)
    logger.info(
        "repo_tree.built target=%s file_count=%d families=%d members_in_families=%d",
        target_path,
        tree.file_count,
        len(families),
        sum(f.size for f in families),
    )
    return tree


def _walk_excluding_git(root: Path):
    """Yield all paths under root, skipping .git directories entirely."""
    for child in sorted(root.iterdir()):
        if child.is_dir():
            if child.name == ".git":
                continue
            yield child
            yield from _walk_excluding_git(child)
        else:
            yield child
