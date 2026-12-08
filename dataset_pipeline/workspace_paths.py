"""Shared path discovery for the external Experiment 3 workspace."""

from __future__ import annotations

import os
from pathlib import Path


EXPERIMENT3_ROOT = Path(
    os.environ.get("EXPERIMENT3_CLEANED_ROOT", Path(__file__).resolve().parents[1])
).resolve()


def _find_watcher_agent_root() -> Path:
    configured = os.environ.get("WATCHER_AGENT_ROOT")
    if configured:
        return Path(configured).resolve()

    candidates = [EXPERIMENT3_ROOT.parent / "Watcher Agent", *EXPERIMENT3_ROOT.parents]
    for candidate in candidates:
        if (candidate / "src").is_dir():
            return candidate.resolve()
    raise FileNotFoundError(
        "Watcher Agent source folder was not found. Set WATCHER_AGENT_ROOT."
    )


WATCHER_AGENT_ROOT = _find_watcher_agent_root()
_DEFAULT_DATA_ROOT = EXPERIMENT3_ROOT.parent / "Experiment 3 Data Raw"
if not _DEFAULT_DATA_ROOT.exists():
    _DEFAULT_DATA_ROOT = WATCHER_AGENT_ROOT / "data"
WATCHER_DATA_ROOT = Path(os.environ.get("WATCHER_DATA_ROOT", _DEFAULT_DATA_ROOT)).resolve()
