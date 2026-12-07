"""Allow this external test suite to exercise the Watcher Agent source tree."""

from __future__ import annotations

import sys
from pathlib import Path


EXPERIMENT3_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_ROOT = EXPERIMENT3_ROOT / "scripts"
if str(SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_ROOT))

from dataset_pipeline.paths import WATCHER_AGENT_ROOT

if str(WATCHER_AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(WATCHER_AGENT_ROOT))
REPOSITORY_SCRIPTS = WATCHER_AGENT_ROOT / "scripts"
if str(REPOSITORY_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_SCRIPTS))

