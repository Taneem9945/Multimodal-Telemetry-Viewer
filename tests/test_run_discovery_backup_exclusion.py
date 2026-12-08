from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BUILDER_PATH = ROOT / "dataset_pipeline" / "dataset_normalizer.py"
SPEC = importlib.util.spec_from_file_location("backup_exclusion_builder", BUILDER_PATH)
BUILDER = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = BUILDER
SPEC.loader.exec_module(BUILDER)


def test_discover_runs_excludes_orig_snapshots_at_every_directory_level(tmp_path):
    data_root = tmp_path / "P056"
    for run_path in (
        "user0056/training/1",
        "user0056/training/1.orig",
        "user0056/training.orig/2",
        "user0056.orig/training/3",
    ):
        raw_file = data_root / run_path / "host" / "syslog"
        raw_file.parent.mkdir(parents=True, exist_ok=True)
        raw_file.write_text("sample\n", encoding="utf-8")

    runs = BUILDER.discover_runs(data_root, "P056")

    assert [(run.participant, run.scenario, run.run) for run in runs] == [
        ("user0056", "training", "1")
    ]


def test_run_discovery_ignores_bak_and_orig_snapshots(tmp_path: Path):
    root = tmp_path / "dataset"
    for relative in (
        "user0060/training/1/events.log",
        "user0060/training/1.bak/events.log",
        "user0060/training/1.orig/events.log",
        "user1044/ckc1c/1/events.log",
    ):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("event\n", encoding="utf-8")

    runs = BUILDER.discover_runs(root, "P060")

    assert [(run.participant, run.scenario, run.run) for run in runs] == [
        ("user0060", "training", "1"),
        ("user1044", "ckc1c", "1"),
    ]


def test_run_discovery_includes_empty_numbered_run(tmp_path: Path):
    empty_run = tmp_path / "dataset" / "user0066" / "training" / "1"
    empty_run.mkdir(parents=True)
    (empty_run.parent / "vmlist-training").write_text("LINUX_VMS=atkr-kali\n", encoding="utf-8")
    (empty_run.parent / "notes").mkdir()

    runs = BUILDER.discover_runs(empty_run.parents[2], "P066")

    assert [(run.participant, run.scenario, run.run) for run in runs] == [
        ("user0066", "training", "1"),
    ]


def test_run_discovery_accepts_puser_participant_prefix(tmp_path: Path):
    run_dir = tmp_path / "dataset" / "puser2001" / "ckc1" / "1"
    run_dir.mkdir(parents=True)
    (run_dir / "event.log").write_text("event\n", encoding="utf-8")

    runs = BUILDER.discover_runs(run_dir.parents[2], "Pilot001")

    assert [(run.participant, run.scenario, run.run) for run in runs] == [
        ("puser2001", "ckc1", "1"),
    ]
