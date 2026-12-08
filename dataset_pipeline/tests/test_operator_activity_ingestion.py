from __future__ import annotations

import json
from pathlib import Path

from src.mixed_data.parsers import normalize_manifest_events
from src.mixed_data.source_manifest import load_manifest, source_inventory, validate_manifest_files
from dataset_pipeline.workspace_paths import WATCHER_AGENT_ROOT, WATCHER_DATA_ROOT


def _write_manifest(root: Path) -> Path:
    manifest = root / "manifest.yaml"
    manifest.write_text(
        f"""
prototype:
  name: p050-fixture
  dataset_root: {root.as_posix()}
  scenario_path: user0001/ckc1/1
  window_seconds: 30
  log_year: 2025
selected_sources:
  - id: uat
    source_type: uat
    parser: uat_tsv
    role: operator_input
    path: atkr-kali/UAT-*.tsv*
  - id: cast
    source_type: terminal_recording
    parser: terminal_cast
    role: operator_terminal
    path: atkr-kali/experiment-*.cast
""",
        encoding="utf-8",
    )
    return manifest


def test_uat_reconstructs_submitted_commands_without_keystroke_events(tmp_path: Path):
    source_dir = tmp_path / "user0001" / "ckc1" / "1" / "atkr-kali"
    source_dir.mkdir(parents=True)
    (source_dir / "UAT-test.tsv").write_text(
        "\n".join(
            [
                "1753841539000\t1\tqterminal\tattacker@atkr-kali: ~\tKU\t0,n,Letter\tqterminal",
                "1753841539010\t1\tqterminal\tattacker@atkr-kali: ~\tKU\t0,m,Letter\tqterminal",
                "1753841539020\t1\tqterminal\tattacker@atkr-kali: ~\tKU\t0,d,Letter\tqterminal",
                "1753841539030\t1\tqterminal\tattacker@atkr-kali: ~\tKU\t0,Return,Return\tqterminal",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (source_dir / "UAT-test.tsv.1").write_text(
        "1753841539100\t1\tqterminal\tattacker@atkr-kali: ~\tKU\t0,l,Letter\tqterminal\n",
        encoding="utf-8",
    )
    manifest = load_manifest(_write_manifest(tmp_path))
    events = normalize_manifest_events(manifest)

    assert [event.event_type for event in events] == ["terminal_input", "terminal_input"]
    assert [event.command for event in events] == ["nmd", "l"]
    assert all(event.source_type == "uat" for event in events)
    assert all(event.source_file.startswith("atkr-kali/UAT-test.tsv") for event in events)
    assert all("source_row" in event.stable_ids for event in events)


def test_terminal_cast_extracts_prompt_commands_and_strips_ansi(tmp_path: Path):
    source_dir = tmp_path / "user0001" / "ckc1" / "1" / "atkr-kali"
    source_dir.mkdir(parents=True)
    cast = source_dir / "experiment-test.cast"
    cast.write_text(
        "\n".join(
            [
                json.dumps({"version": 2, "timestamp": 1753841539, "env": {"SHELL": "/bin/bash"}}),
                json.dumps([1.25, "o", "\x1b[32mattacker@host:~$ \x1b[0mwhoami\r\n"]),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    manifest = load_manifest(_write_manifest(tmp_path))
    events = normalize_manifest_events(manifest)

    assert len(events) == 1
    assert events[0].event_type == "terminal_command"
    assert events[0].command == "whoami"
    assert events[0].timestamp_epoch == 1753841540.25
    assert events[0].tool == "terminal"


def test_operator_manifest_selects_only_operator_recordings(tmp_path: Path):
    source_dir = tmp_path / "user0001" / "ckc1" / "1" / "atkr-kali"
    source_dir.mkdir(parents=True)
    (source_dir / "UAT-test.tsv").write_text("", encoding="utf-8")
    (source_dir / "experiment-test.cast").write_text("", encoding="utf-8")
    (source_dir / "recording.ogv").write_bytes(b"video")
    (source_dir / "capture.pcap").write_bytes(b"pcap")
    manifest = load_manifest(_write_manifest(tmp_path))

    assert validate_manifest_files(manifest) == []
    selected = {path.name for source in manifest.selected_sources for path in [source.resolved_path]}
    assert all(not name.endswith((".ogv", ".pcap")) for name in selected)
    events = normalize_manifest_events(manifest)
    assert {event.source_type for event in events} == set()


def test_source_inventory_reports_missing_and_present_empty_sources(tmp_path: Path):
    source_dir = tmp_path / "user0001" / "ckc1" / "1" / "atkr-kali"
    source_dir.mkdir(parents=True)
    (source_dir / "UAT-test.tsv").write_text("", encoding="utf-8")
    (source_dir / "experiment-test.cast").write_text("", encoding="utf-8")
    manifest_path = _write_manifest(tmp_path)
    manifest_path.write_text(
        manifest_path.read_text(encoding="utf-8")
        + """
  - id: suricata_eve
    source_type: suricata_event
    parser: suricata_eve
    role: network_detection
    path: suricata/eve.json
    required: false
""",
        encoding="utf-8",
    )
    manifest = load_manifest(manifest_path)

    inventory = source_inventory(manifest, {"uat": 0, "terminal_recording": 0})
    by_type = {item["source_type"]: item for item in inventory}

    assert by_type["uat"]["status"] == "present"
    assert by_type["uat"]["event_count"] == 0
    assert "no normalized events" in by_type["uat"]["message"]
    assert by_type["suricata_event"]["status"] == "missing"
    assert "No files were found" in by_type["suricata_event"]["message"]


def test_participant_manifests_resolve_inside_the_selected_dataset_root():
    for manifest_name, participant_path in (
        ("p050_user1025.yaml", "user1025/ckc1c/1"),
        ("p050_user3025.yaml", "user3025/ckc2c/1"),
    ):
        manifest = load_manifest(WATCHER_AGENT_ROOT / manifest_name)
        assert manifest.dataset_root == WATCHER_DATA_ROOT / "P050_COMPLETE/P050"
        assert manifest.scenario_root.as_posix().endswith(participant_path)
        assert "P050_COMPLETE.csv" not in manifest.dataset_root.as_posix()
        assert "P050_COMPLETE.csv" not in manifest.scenario_root.as_posix()
