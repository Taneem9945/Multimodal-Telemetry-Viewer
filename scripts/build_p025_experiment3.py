"""Compatibility entry point for the dataset-generic Experiment 3 builder."""

from __future__ import annotations

import sys
from pathlib import Path


_WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
if str(_WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(_WORKSPACE_ROOT))

_IMPLEMENTATION = (
    _WORKSPACE_ROOT / "dataset_pipeline" / "dataset_builder.py"
)
exec(compile(_IMPLEMENTATION.read_text(encoding="utf-8"), str(_IMPLEMENTATION), "exec"), globals())
