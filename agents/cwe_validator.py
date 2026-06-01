"""CWEValidatorAgent — step 6h.

Deterministic check, no LLM. Every cwe_id produced by 6g must exist in
weaknesses_all_stripped.json or it is rejected.

Returned as a function (no model call, no concurrency slot, no retry plumbing).
The deep_phase orchestrator decides whether to re-run 6g based on the result.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_CWE_LIST_PATH = (
    Path(__file__).parent.parent / "infrastructure" / "cwe" / "weaknesses_all_stripped_50.json"
)


@lru_cache(maxsize=1)
def _valid_ids() -> frozenset[str]:
    entries = json.loads(_CWE_LIST_PATH.read_text(encoding="utf-8"))
    return frozenset(w["id"] for w in entries)


@dataclass(frozen=True)
class CWEValidationResult:
    valid: bool
    rejected_ids: list[str]


def validate_cwe_ids(cwe_ids: list[str]) -> CWEValidationResult:
    """Return (valid, rejected_ids).

    An empty cwe_ids list is valid (matches the "no clean fit" outcome
    explicitly allowed by the 6g prompt).
    """
    catalog = _valid_ids()
    rejected = [c for c in cwe_ids if c not in catalog]
    return CWEValidationResult(valid=not rejected, rejected_ids=rejected)
