"""Family detector — stdlib-only, repo-agnostic.

Groups files into 'families' (catalogues of similar siblings) so the
document_inventory and document_indexer can triage and summarise them as a
single unit instead of running per-file. Generic — no per-repo configuration,
no LLM. Three independent checks; at least two must agree.

A family is a set of files in the same directory with the same extension,
where ≥5 siblings share one of the following:

  1. Naming pattern:
       - ≥70% share the exact tokenized template, OR
       - ≥70% share the dominant first or last token, OR
       - all filenames are purely numeric (e.g. 1.rule, 42.rule).
  2. Content shape (Jaccard ≥ 0.70 across 3 sampled members):
       - JSON dicts: top-level key sets.
       - JSON list-of-dict: keys of first item.
       - Text/code: tokens of first non-trivial line.

Bucket membership (same parent directory + same extension + ≥5 members) counts
as the third independent check — it is satisfied by construction when we even
consider a bucket. So the threshold is "at least one of naming or shape, plus
the bucket constraint" → votes ≥ 2 of 3.
"""

from __future__ import annotations

import json
import logging
import re
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

MIN_FAMILY_SIZE = 5
NAMING_AGREEMENT = 0.70
SHAPE_JACCARD_MIN = 0.70

_TOKEN_RE = re.compile(r"[_\-.]+|(?<=\D)(?=\d)|(?<=\d)(?=\D)")


def _tokenize(stem: str) -> list[str]:
    """Split a filename stem into structural tokens."""
    parts = _TOKEN_RE.split(stem)
    return [p for p in parts if p]


def _classify_token(tok: str) -> str:
    """Reduce a token to a class so 'T001' and 'T042' both become '<NUM>'."""
    if tok.isdigit():
        return "<NUM>"
    if re.fullmatch(r"v\d+", tok, re.IGNORECASE):
        return "<VER>"
    if re.fullmatch(r"[A-Fa-f0-9]{8,}", tok):
        return "<HEX>"
    return tok.lower()


def _classes(stem: str) -> tuple[str, ...]:
    return tuple(_classify_token(t) for t in _tokenize(stem))


def _shares_naming(members: list[Path]) -> bool:
    """Members share an obvious naming pattern."""
    if len(members) < MIN_FAMILY_SIZE:
        return False
    classes = [_classes(m.stem) for m in members]
    classes = [c for c in classes if c]
    if not classes:
        return False

    # Exact-template match for ≥70%
    counts = Counter(classes)
    _, freq = counts.most_common(1)[0]
    if freq / len(classes) >= NAMING_AGREEMENT:
        return True

    # Shared first-token (≥70%)
    firsts = Counter(c[0] for c in classes)
    if firsts.most_common(1)[0][1] / len(classes) >= NAMING_AGREEMENT:
        return True

    # Shared last-token (≥70%)
    lasts = Counter(c[-1] for c in classes)
    if lasts.most_common(1)[0][1] / len(classes) >= NAMING_AGREEMENT:
        return True

    # All-numeric template
    if all(c == ("<NUM>",) for c in classes):
        return True

    return False


def _shape_signature(path: Path, repo_root: Path) -> tuple[str, frozenset[str]]:
    """(kind, signature_set) for Jaccard comparison."""
    full = repo_root / path
    try:
        if path.suffix == ".json":
            with full.open() as f:
                obj = json.load(f)
            if isinstance(obj, dict):
                return ("json:obj", frozenset(obj.keys()))
            if isinstance(obj, list) and obj and isinstance(obj[0], dict):
                return ("json:listobj", frozenset(obj[0].keys()))
            return (f"json:{type(obj).__name__}", frozenset())
        with full.open(errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith(("//", "#")):
                    continue
                if s.startswith(("import ", "package ", "from ", "use ")):
                    continue
                tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*|[(){}\[\];,=:]", s[:120])
                return ("line", frozenset(tokens))
        return ("empty", frozenset())
    except Exception:
        return ("unreadable", frozenset())


def _shares_shape(members: list[Path], repo_root: Path) -> bool:
    """Sample 3 members; bundle if Jaccard ≥0.70 across all pairs and same kind."""
    samples = members[: min(3, len(members))]
    sigs = [_shape_signature(m, repo_root) for m in samples]
    kinds = {s[0] for s in sigs}
    if len(kinds) != 1:
        return False
    sets = [s[1] for s in sigs]
    if not all(sets):
        return kinds.pop() in {"empty", "json:scalar"}
    for a, b in combinations(sets, 2):
        union = a | b
        if not union:
            continue
        if len(a & b) / len(union) < SHAPE_JACCARD_MIN:
            return False
    return True


def _bucket_key(p: Path) -> tuple[str, str] | None:
    if not p.suffix:
        return None
    return (str(p.parent), p.suffix)


def _family_id(parent: str, ext: str) -> str:
    """Stable filename-safe id for a bundle."""
    safe = re.sub(r"[^A-Za-z0-9_]+", "_", f"{parent}_{ext}").strip("_").lower()
    return f"bundle_{safe}" if safe else "bundle_root"


def detect_families(
    paths: list[str],
    repo_root: Path,
    *,
    min_size: int = MIN_FAMILY_SIZE,
) -> list[dict[str, Any]]:
    """Detect file families. Each family is a dict with parent, ext, members, samples,
    naming_match, shape_match, votes, family_id, dominant_template.

    Repo-agnostic. No assumptions about file types or naming conventions.
    """
    bucketed: dict[tuple[str, str], list[Path]] = defaultdict(list)
    for s in paths:
        p = Path(s)
        key = _bucket_key(p)
        if key is not None:
            bucketed[key].append(p)

    families: list[dict[str, Any]] = []
    for (parent, ext), members in bucketed.items():
        if len(members) < min_size:
            continue
        members.sort()
        naming = _shares_naming(members)
        shape = _shares_shape(members, repo_root)
        votes = 1 + int(naming) + int(shape)  # 1 for bucket; +1 each for naming/shape
        if votes < 2:
            continue
        # Dominant template for human-readable description
        templates = Counter(_classes(m.stem) for m in members)
        dom = templates.most_common(1)[0][0]
        families.append({
            "family_id": _family_id(parent, ext),
            "parent": parent,
            "ext": ext,
            "members": [str(m) for m in members],
            "size": len(members),
            "samples": [str(m) for m in members[: min(5, len(members))]],
            "naming_match": naming,
            "shape_match": shape,
            "votes": votes,
            "dominant_template": "/".join(dom),
        })

    families.sort(key=lambda f: -f["size"])
    logger.info(
        "family_detector.detected total_paths=%d families=%d members_in_families=%d",
        len(paths),
        len(families),
        sum(f["size"] for f in families),
    )
    return families
