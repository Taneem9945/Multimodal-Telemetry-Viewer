"""Shared loader for tests that exercise the legacy P050 builder surface."""

from __future__ import annotations

from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dataset_pipeline import p050_event_pipeline as MODULE
