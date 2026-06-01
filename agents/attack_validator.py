"""ATTCKValidatorAgent — step 6j.

Deterministic check + tactic derivation. No LLM. Two responsibilities:
  1. Every technique id produced by 6i must exist in techniques_all_50.json.
  2. The associated tactic ids are looked up from that same file and returned
     so the threat finding can store them without ever letting the LLM
     pick tactics directly (eliminates one hallucination surface entirely).

Returned as plain functions (no model call, no concurrency slot). The
deep_phase orchestrator decides whether to re-run 6i based on the result.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_ATTCK_LIST_PATH = (
    Path(__file__).parent.parent
    / "infrastructure"
    / "attack"
    / "techniques_all_50.json"
)


@lru_cache(maxsize=1)
def _technique_index() -> dict[str, tuple[str, ...]]:
    """id -> tuple of tactic ids. Frozen so it can live in lru_cache."""
    entries = json.loads(_ATTCK_LIST_PATH.read_text(encoding="utf-8"))
    return {e["id"]: tuple(e.get("tactics", [])) for e in entries}


@dataclass(frozen=True)
class ATTCKValidationResult:
    valid: bool
    rejected_ids: list[str]
    derived_tactics: list[str]


def validate_attack_technique_ids(technique_ids: list[str]) -> ATTCKValidationResult:
    """Return (valid, rejected_ids, derived_tactics).

    An empty technique_ids list is valid (matches the "no clean fit" outcome
    explicitly allowed by the 6i prompt). In that case derived_tactics is
    also empty.

    Tactic derivation collects the union of tactic ids across all accepted
    techniques, preserving first-seen order so the output is stable.
    """
    index = _technique_index()
    rejected: list[str] = []
    seen_tactics: list[str] = []
    seen_set: set[str] = set()

    for tid in technique_ids:
        if tid not in index:
            rejected.append(tid)
            continue
        for tactic in index[tid]:
            if tactic not in seen_set:
                seen_set.add(tactic)
                seen_tactics.append(tactic)

    return ATTCKValidationResult(
        valid=not rejected,
        rejected_ids=rejected,
        derived_tactics=seen_tactics,
    )
