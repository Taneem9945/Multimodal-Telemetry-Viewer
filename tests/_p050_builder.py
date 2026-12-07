"""Shared loader for tests that exercise the legacy P050 builder surface."""

from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BUILDER_PATH = ROOT / "scripts" / "build_experiment3.py"
SPEC = importlib.util.spec_from_file_location("experiment3_builder_shared", BUILDER_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MODULE)
