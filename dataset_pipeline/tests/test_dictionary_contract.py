import csv
import importlib.util
import json
from pathlib import Path
import sys

import pytest


SCRIPT_PATH = (
    Path(__file__).resolve().parents[2]
    / "dataset_pipeline"
    / "tools"
    / "export_dictionary_and_counts.py"
)
SPEC = importlib.util.spec_from_file_location("export_data_dictionary", SCRIPT_PATH)
EXPORTER = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(EXPORTER)

BUILDER_PATH = Path(__file__).resolve().parents[2] / "dataset_pipeline" / "event_builder.py"
BUILDER_SPEC = importlib.util.spec_from_file_location("dictionary_schema_builder", BUILDER_PATH)
BUILDER = importlib.util.module_from_spec(BUILDER_SPEC)
assert BUILDER_SPEC and BUILDER_SPEC.loader
sys.modules[BUILDER_SPEC.name] = BUILDER
BUILDER_SPEC.loader.exec_module(BUILDER)


@pytest.fixture
def exporter_files(tmp_path, monkeypatch):
    output = tmp_path / "outputs"
    dataset_output = output / "P050"
    dataset_output.mkdir(parents=True)
    schema_path = tmp_path / "schema.json"
    columns = [
        "timestamp_epoch", "timestamp_utc", "suricata_availability",
        "zeek_availability", "attack_phase", "mitre_tactic", "mitre_technique",
        "action_category", "event_id",
    ]
    schema_path.write_text(
        json.dumps({
            "schema_version": 1,
            "columns": columns,
            "data_columns": columns[:4],
            "metadata_columns": columns[4:],
        }),
        encoding="utf-8",
    )
    notes = tmp_path / "notes"
    notes.mkdir()
    dictionary_path = notes / "data_dictionary.csv"
    dictionary_fields = [
        "column_name", "column_group", "column_role", "meaning", "value_format", "value_meanings"
    ]
    with dictionary_path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=dictionary_fields)
        writer.writeheader()
        for column in columns:
            group = EXPORTER.group_for(column)
            role = "Observation / data" if column in columns[:4] else "Metadata / provenance"
            writer.writerow({
                "column_name": column,
                "column_group": group,
                "column_role": role,
                "meaning": EXPORTER.column_meaning(column, group, role),
                "value_format": (
                    "Unix epoch timestamp in seconds" if column == "timestamp_epoch"
                    else "UTC timestamp" if column == "timestamp_utc"
                    else "source value"
                ),
                "value_meanings": EXPORTER.value_meanings(column),
            })
    for participant, event_count, sources in (
        ("user1025", 3, {"suricata_event": 2, "zeek_conn": 1}),
        ("user3025", 1, {"host_auth": 1}),
    ):
        participant_output = dataset_output / participant
        participant_output.mkdir()
        with (participant_output / f"p050_{participant}_participant_metadata.csv").open(
            "w", encoding="utf-8", newline=""
        ) as file:
            writer = csv.DictWriter(file, fieldnames=["event_count", "source_types"])
            writer.writeheader()
            writer.writerow({"event_count": event_count, "source_types": json.dumps(sources)})
        with (participant_output / f"p050_{participant}_experiment3_events.csv").open(
            "w", encoding="utf-8", newline=""
        ) as file:
            csv.writer(file).writerow(columns)

    monkeypatch.setattr(EXPORTER, "OUTPUT_ROOT", output)
    monkeypatch.setattr(EXPORTER, "DATASET_OUTPUT_ROOT", dataset_output)
    monkeypatch.setattr(EXPORTER, "SCHEMA_PATH", schema_path)
    monkeypatch.setattr(EXPORTER, "MASTER_DICTIONARY_PATH", dictionary_path)
    monkeypatch.setattr(EXPORTER, "PARTICIPANTS", ("user1025", "user3025"))
    return output, columns


def test_dictionary_and_group_counts_match_schema_and_metadata(exporter_files):
    output, columns = exporter_files
    dictionary_path = EXPORTER.MASTER_DICTIONARY_PATH
    original_dictionary = dictionary_path.read_bytes()
    dictionary_path, counts_path = EXPORTER.build_outputs()

    with dictionary_path.open(encoding="utf-8-sig", newline="") as file:
        dictionary = list(csv.DictReader(file))
    with counts_path.open(encoding="utf-8-sig", newline="") as file:
        counts = {row["source_group"]: row for row in csv.DictReader(file)}

    assert [row["column_name"] for row in dictionary] == columns
    assert dictionary_path.read_bytes() == original_dictionary
    assert all(row["meaning"] and row["value_format"] and row["value_meanings"] for row in dictionary)
    formats = {row["column_name"]: row["value_format"] for row in dictionary}
    assert formats["timestamp_epoch"] == "Unix epoch timestamp in seconds"
    assert formats["timestamp_utc"] == "UTC timestamp"
    meanings = {row["column_name"]: row["value_meanings"] for row in dictionary}
    assert "0 = absent" in meanings["suricata_availability"]
    assert "2 = generated" in meanings["suricata_availability"]
    assert "reconnaissance" in meanings["attack_phase"]
    assert "TA0043" in meanings["mitre_tactic"]
    assert "T1078 = Valid Accounts" in meanings["mitre_technique"]
    assert "T1098 = Account Manipulation" in meanings["mitre_technique"]
    assert "detection" in meanings["action_category"]
    assert counts["Suricata"]["csv_column_count"] == "1"
    assert counts["Zeek"]["csv_column_count"] == "1"
    assert counts["Shared / normalized"]["user1025_event_count"] == "3"
    assert counts["Suricata"]["user1025_event_count"] == "2"
    assert counts["Zeek"]["user1025_event_count"] == "1"


def test_export_rejects_unmapped_source_types(exporter_files):
    output, _ = exporter_files
    path = output / "P050" / "user1025" / "p050_user1025_participant_metadata.csv"
    rows = list(csv.DictReader(path.open(encoding="utf-8", newline="")))
    rows[0]["source_types"] = json.dumps({"new_family": 3})
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    with pytest.raises(ValueError, match="Unmapped source type"):
        EXPORTER.build_outputs()


def test_export_rejects_metadata_count_mismatch(exporter_files):
    output, _ = exporter_files
    path = output / "P050" / "user1025" / "p050_user1025_participant_metadata.csv"
    rows = list(csv.DictReader(path.open(encoding="utf-8", newline="")))
    rows[0]["event_count"] = "4"
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    with pytest.raises(ValueError, match="source_types sum"):
        EXPORTER.build_outputs()


def test_export_rejects_event_csv_header_mismatch(exporter_files):
    output, _ = exporter_files
    path = output / "P050" / "user3025" / "p050_user3025_experiment3_events.csv"
    path.write_text("wrong,header\n", encoding="utf-8")

    with pytest.raises(ValueError, match="header does not match"):
        EXPORTER.build_outputs()


def test_export_uses_one_shared_dictionary_without_dataset_copies(exporter_files):
    output, _ = exporter_files
    dictionary_path = EXPORTER.MASTER_DICTIONARY_PATH
    original_dictionary = dictionary_path.read_bytes()

    returned_dictionary, _ = EXPORTER.build_outputs()

    assert returned_dictionary == dictionary_path
    assert dictionary_path.read_bytes() == original_dictionary
    assert not list((output / "P050").glob("*data_dictionary*.csv"))
    assert not (output / "P050" / "Data Dictionary.csv").exists()


@pytest.mark.parametrize(
    "misspelled_column",
    [
        "feature_sensor_packet_payload_passowrd_json",
        "feature_sensor_packet_payload_passwprd_json",
        "feature_sensor_packet_payload_passsword_json",
    ],
)
def test_sensor_packet_password_spelling_variants_map_to_canonical_column(misspelled_column):
    source = {misspelled_column: '["password"]'}

    BUILDER.canonicalize_csv_fields({}, source, {}, {})

    assert source == {"feature_sensor_packet_payload_password_json": '["password"]'}


def test_zeek_ssl_ja3_is_documented_in_master_dictionary():
    dictionary = Path(__file__).resolve().parents[2] / "notes" / "data_dictionary.csv"
    with dictionary.open("r", newline="", encoding="utf-8-sig") as file:
        columns = [row["column_name"] for row in csv.DictReader(file)]

    assert columns.count("zeek_ssl_ja3") == 1
