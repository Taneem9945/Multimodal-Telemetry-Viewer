"""Shared event-pipeline module fixture for focused unit tests."""

from __future__ import annotations

from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from dataset_pipeline import event_builder as MODULE
