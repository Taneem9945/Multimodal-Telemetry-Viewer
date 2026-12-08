from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

import yaml


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "dataset_pipeline" / "dataset_normalizer.py"
SPEC = importlib.util.spec_from_file_location("experiment3_p025_builder", SCRIPT)
P025 = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = P025
SPEC.loader.exec_module(P025)


def test_discovery_finds_each_p025_run_and_ignores_non_run_metadata(tmp_path: Path):
    first = tmp_path / "user1014" / "ckc1c" / "1"
    second = tmp_path / "user3013" / "ckc2c" / "1"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    (first / "record").touch()
    (second / "record").touch()
    (tmp_path / "user3013" / "ckc2c" / "vmlist-ckc2c").write_text("metadata")

    runs = P025.discover_runs(tmp_path)

    assert [(run.participant, run.scenario, run.run) for run in runs] == [
        ("user1014", "ckc1c", "1"),
        ("user3013", "ckc2c", "1"),
    ]


def test_manifest_covers_p050_families_and_does_not_select_fast_log(tmp_path: Path):
    run = P025.P025Run("user3013", "ckc2c", "1")
    manifest = P025.manifest_data(tmp_path, run)
    specs = {item["id"]: item for item in manifest["selected_sources"]}

    assert specs["uat"]["path"] == "*/UAT-*.tsv*"
    assert specs["terminal_recording"]["path"] == "*/experiment-*.cast"
    assert specs["background_telemetry_text"]["parser"] == "background_text"
    assert specs["suricata_eve"]["path"] == "suricata/eve.json"
    assert specs["zeek_conn"]["path"] == "zeek/conn.log"
    assert all("fast.log" not in item["path"] for item in specs.values())
    assert all(item["required"] is False for item in specs.values())


def test_background_text_parser_preserves_timestamp_and_components(tmp_path: Path):
    from src.mixed_data.source_manifest import iter_source_specs, load_manifest

    scenario = tmp_path / "user3013" / "ckc2c" / "1"
    source_dir = scenario / "dmz-hp"
    source_dir.mkdir(parents=True)
    log = source_dir / "bt.log"
    log.write_text(
        "\x1b[0;36m[2025-07-20T13:56:22Z][NOTICE][DockerAgent][DockerInterfacing] port scan finished\x1b[0m\n",
        encoding="utf-8",
    )
    manifest_path = tmp_path / "manifest.yaml"
    data = P025.manifest_data(tmp_path, P025.P025Run("user3013", "ckc2c", "1"))
    data["prototype"]["dataset_root"] = str(tmp_path)
    manifest_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    manifest = load_manifest(manifest_path)
    spec = next(item for item in manifest.selected_sources if item.id == "background_telemetry_text")
    source = iter_source_specs(manifest, spec)[0]
    events = list(P025.parse_background_text(source, manifest))

    assert len(events) == 1
    assert events[0].timestamp == "2025-07-20T13:56:22Z"
    assert events[0].source_type == "background_telemetry"
    assert events[0].features["level"] == "NOTICE"
    assert events[0].features["component"] == "DockerAgent"
    assert events[0].features["subcomponent"] == "DockerInterfacing"
    assert events[0].features["message"] == "port scan finished"


def test_p025_event_identity_is_namespaced_and_marks_project():
    event = {"event_id": "old-id", "stable_record_id": "old-stable", "source_type": "host_auth"}

    P025.identify_p025_event(event, "user1014", "ckc1c", "1")

    assert event["project_id"] == "P025"
    assert event["event_id"].startswith("p025-event-")
    assert event["stable_record_id"].startswith("p025-record-")
    assert P025.EXPERIMENT3._base_event_csv_row(event)["project_id"] == "P025"


def test_dataset_identity_supports_p003_without_changing_p025_default():
    event = {"event_id": "old-id", "source_type": "host_auth"}

    P025.identify_p025_event(event, "user2003", "ckc1", "1", "P003")

    assert event["project_id"] == "P003"
    assert event["event_id"].startswith("p003-event-")
    assert event["stable_record_id"].startswith("p003-record-")


def test_dataset_source_availability_uses_schema_numeric_codes():
    availability = P025.source_availability(
        {"host_auth": 2, "zeek_conn": 3, "suricata_event": 4, "uat": 1},
        {"zeek": 1, "suricata": 4},
    )

    assert availability["host"] == 1
    assert availability["zeek"] == 2
    assert availability["suricata"] == 2
    assert availability["uat"] == 1
    assert set(availability.values()) <= {0, 1, 2}
