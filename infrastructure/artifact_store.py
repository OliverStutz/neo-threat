"""ArtifactStore — atomic read/write/exists/list for all pipeline artifacts.

All artifact I/O must go through this class. No raw open() calls outside this module.
Writes are atomic: write to .tmp sibling, fsync, os.replace onto canonical path.
Reads always validate via model_validate_json — corrupt files raise immediately.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import TypeVar, Type

from pydantic import BaseModel

from infrastructure.errors import ArtifactValidationError

logger = logging.getLogger(__name__)

M = TypeVar("M", bound=BaseModel)


class ArtifactStore:
    """Central persistence primitive for one pipeline run."""

    def __init__(self, run_dir: Path) -> None:
        self._run_dir = run_dir
        self._run_dir.mkdir(parents=True, exist_ok=True)

    @property
    def run_dir(self) -> Path:
        return self._run_dir

    def _resolve(self, relative: str) -> Path:
        """Resolve a relative artifact path to an absolute path under run_dir."""
        p = self._run_dir / relative
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def exists(self, relative: str) -> bool:
        """Return True if the artifact file exists."""
        return (self._run_dir / relative).exists()

    def write(self, relative: str, model: BaseModel) -> Path:
        """Atomically write a Pydantic model as JSON to the artifact path.

        Strategy: write to <path>.tmp, fsync, os.replace onto canonical path.
        """
        canonical = self._resolve(relative)
        tmp = canonical.with_suffix(canonical.suffix + ".tmp")
        json_bytes = model.model_dump_json(indent=2).encode("utf-8")
        try:
            with tmp.open("wb") as fh:
                fh.write(json_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, canonical)
        except Exception:
            # Clean up orphaned tmp file if possible
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        logger.debug("artifact.write path=%s bytes=%d", canonical, len(json_bytes))
        return canonical

    def read(self, relative: str, model_class: Type[M]) -> M:
        """Read and validate a JSON artifact into the given Pydantic model class."""
        path = self._run_dir / relative
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise ArtifactValidationError(str(path), "file not found")
        try:
            return model_class.model_validate_json(raw)
        except Exception as exc:
            raise ArtifactValidationError(str(path), str(exc)) from exc

    def list_dir(self, relative_dir: str) -> list[str]:
        """Return relative paths (as strings) of all .json files in a sub-directory.

        Returns an empty list if the directory does not exist.
        """
        d = self._run_dir / relative_dir
        if not d.exists():
            return []
        return sorted(
            str(f.relative_to(self._run_dir))
            for f in d.iterdir()
            if f.suffix == ".json"
        )

    def delete(self, relative: str) -> None:
        """Delete an artifact file (used only in tests to simulate resume scenarios)."""
        path = self._run_dir / relative
        path.unlink(missing_ok=True)
