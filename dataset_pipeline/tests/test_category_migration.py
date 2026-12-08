import csv
import importlib.util
from pathlib import Path


SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "dataset_pipeline"
    / "tools"
    / "sann_category_enrichment.py"
)
SPEC = importlib.util.spec_from_file_location("apply_p050_categories", SCRIPT)
MIGRATION = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MIGRATION)


FIELDS = [
    "source_type", "event_type", "command", "tool", "event_summary",
    "attack_phase", "mitre_tactic", "mitre_technique",
    "host_availability", "zeek_availability", "suricata_availability", "uat_availability",
    "terminal_availability", "background_telemetry_availability", "apt_repo_availability",
    "hacktools_availability", "sensor_packet_availability",
]


def _write_csv(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def test_csv_migration_enriches_labels_codes_availability_and_rebuilds_parts(tmp_path):
    user1025_dir = tmp_path / "user1025"
    user3025_dir = tmp_path / "user3025"
    user1025_dir.mkdir()
    user3025_dir.mkdir()
    _write_csv(user1025_dir / "p050_user1025_experiment3_events.csv", [
        {"source_type": "terminal_recording", "event_type": "terminal_command", "command": "nmap -sV 10.0.0.2"},
    ])
    _write_csv(user3025_dir / "p050_user3025_experiment3_events.csv", [
        {"source_type": "host_auth", "event_type": "session", "event_summary": "sudo session opened"},
        {"source_type": "host_auth", "event_type": "login", "event_summary": "ordinary login"},
        {"source_type": "host_syslog", "event_type": "message"},
    ])
    for index in (1, 2):
        _write_csv(user3025_dir / f"p050_user3025_experiment3_events_part{index}.csv", [])

    status = {
        participant: {
            "host": 1, "zeek": 2, "suricata": 2, "uat": 1,
            "terminal_recording": 1, "background_telemetry": 1,
            "apt_repo": 0, "hacktools": 0, "sensor_packet": 0,
        }
        for participant in ("user1025", "user3025")
    }
    result = MIGRATION.apply_p050_enrichment(
        tmp_path, participants=("user1025", "user3025"), part_rows=2, availability=status
    )

    with (user1025_dir / "p050_user1025_experiment3_events.csv").open(encoding="utf-8-sig", newline="") as file:
        row = next(csv.DictReader(file))
    assert (row["attack_phase"], row["mitre_tactic"], row["mitre_technique"]) == (
        "reconnaissance", "TA0043", "T1595"
    )
    assert (row["zeek_availability"], row["suricata_availability"], row["sensor_packet_availability"]) == ("2", "2", "0")
    assert result["participants"]["user3025"]["rows"] == 3
    assert result["participants"]["user3025"]["part_count"] == 2

    parts = [user3025_dir / f"p050_user3025_experiment3_events_part{i}.csv" for i in (1, 2)]
    part_rows = []
    for path in parts:
        with path.open(encoding="utf-8-sig", newline="") as file:
            part_rows.extend(csv.DictReader(file))
    assert len(part_rows) == 3
    assert all(row["zeek_availability"] == "2" for row in part_rows)


def test_csv_migration_accepts_large_preserved_json_cells(tmp_path):
    large_value = "x" * 150_000
    user1025_dir = tmp_path / "user1025"
    user1025_dir.mkdir()
    _write_csv(user1025_dir / "p050_user1025_experiment3_events.csv", [
        {"source_type": "sensor_packet", "event_summary": large_value},
    ])
    MIGRATION.apply_p050_enrichment(
        tmp_path,
        participants=("user1025",),
        availability={"user1025": {"sensor_packet": 1}},
    )
    with (user1025_dir / "p050_user1025_experiment3_events.csv").open(
        encoding="utf-8-sig", newline=""
    ) as file:
        row = next(csv.DictReader(file))
    assert row["event_summary"] == large_value
