from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from _event_pipeline_support import MODULE


def test_uat_detail_preserves_key_metadata_and_reconstructs_command(tmp_path: Path):
    path = tmp_path / "UAT-test.tsv"
    path.write_text(
        "1753841539000\t42\tqterminal\troot@host: /tmp\tKU\t0,l,Letter\tqterminal\n"
        "1753841539010\t42\tqterminal\troot@host: /tmp\tKU\t0,s,Letter\tqterminal\n"
        "1753841539020\t42\tqterminal\troot@host: /tmp\tKU\t0,Return,Return\tqterminal\n",
        encoding="utf-8",
    )
    old_root = MODULE.DATA_ROOT
    MODULE.DATA_ROOT = tmp_path
    try:
        events = MODULE.parse_uat_detail(path, "user1", "scenario")
    finally:
        MODULE.DATA_ROOT = old_root
    assert len(events) == 1
    assert events[0]["typed_text"] == "ls"
    assert events[0]["source_specific_fields"]["key_events"][0]["process_id"] == "42"
    assert events[0]["source_specific_fields"]["key_events"][0]["window_title"] == "root@host: /tmp"


def test_cast_detail_emits_header_commands_and_chunks_as_separate_events(tmp_path: Path):
    path = tmp_path / "experiment-test.cast"
    path.write_text(
        json.dumps({"version": 2, "width": 80, "height": 24, "timestamp": 1753841539, "env": {"SHELL": "/bin/bash"}})
        + "\n"
        + json.dumps([0.1, "o", "user@host:~$ ls\r\nfile.txt\r\n"])
        + "\n"
        + json.dumps([0.3, "o", "done\r\n"])
        + "\n",
        encoding="utf-8",
    )
    old_root = MODULE.DATA_ROOT
    MODULE.DATA_ROOT = tmp_path
    try:
        events = MODULE.parse_cast_detail(path, "user1", "scenario")
    finally:
        MODULE.DATA_ROOT = old_root
    commands = [event for event in events if event["event_type"] == "terminal_command"]
    chunks = [event for event in events if event["event_type"] == "terminal_cast_event"]
    session = next(event for event in events if event["event_type"] == "terminal_session")
    assert len(commands) == 1
    assert commands[0]["command"] == "ls"
    assert commands[0]["timestamp_epoch"] == MODULE._event_timestamp_seconds(
        {"timestamp": commands[0]["timestamp"]}
    )
    assert commands[0]["source_specific_fields"] == {}
    assert len(chunks) == 2
    assert chunks[0]["source_specific_fields"]["text"].startswith("user@host")
    assert chunks[1]["source_specific_fields"]["relative_seconds"] == 0.3
    assert session["source_specific_fields"]["cast_header"]["width"] == 80
    assert "commands" not in session["source_specific_fields"]
    assert "output_chunks" not in session["source_specific_fields"]
    assert len({event["session_id"] for event in events}) == 1

    schema = MODULE.build_csv_schema(events)
    rows = [MODULE.event_to_sann_csv_row(event, schema) for event in events]
    assert "terminal_commands_json" not in schema["columns"]
    assert "terminal_output_chunks_json" in schema["columns"]
    assert "terminal_command_line" not in schema["columns"]
    assert "terminal_cast_header_timestamp" not in schema["columns"]
    chunk_row = next(row for row in rows if row["event_type"] == "terminal_cast_event")
    assert chunk_row["terminal_cast_event_type"] == "o"
    assert chunk_row["terminal_text"].startswith("user@host")
    session_row = next(row for row in rows if row["event_type"] == "terminal_session")
    assert session_row["terminal_cast_header_env_shell"] == "/bin/bash"
    assert session_row["terminal_cast_header_width"] == 80
    assert not any(
        row["terminal_cast_header_env_shell"] or row["terminal_cast_header_width"]
        for row in rows if row["event_type"] != "terminal_session"
    )


def test_event_from_normalized_adds_participant_path_and_unique_identity(tmp_path: Path):
    class ParsedEvent:
        def __init__(self, source_id: str):
            self.source_id = source_id

        def to_dict(self):
            return {
                "event_id": "host_syslog:syslog:1:0123456789ab",
                "timestamp": "2025-07-29T13:30:05Z",
                "timestamp_epoch": 1753795805.0,
                "source_id": "host_syslog:syslog",
                "source_type": "host_syslog",
                "parser": "linux_syslog",
                "role": "host_system",
                "host": "host-a",
                "event_type": "syslog_message",
                "summary": "host-a: message",
                "features": {"message": "message"},
                "source_file": None,
            }

    source_root = tmp_path / "scenario"
    first_path = source_root / "host-a" / "syslog"
    second_path = source_root / "host-b" / "syslog"
    first_path.parent.mkdir(parents=True)
    second_path.parent.mkdir(parents=True)
    first_path.write_text("raw first line\n", encoding="utf-8")
    second_path.write_text("raw second line\n", encoding="utf-8")

    first = MODULE.event_from_normalized(
        ParsedEvent("host_syslog:syslog"), source_root,
        "user1", "scenario1", first_path,
    )
    second = MODULE.event_from_normalized(
        ParsedEvent("host_syslog:syslog"), source_root,
        "user1", "scenario1", second_path,
    )

    assert first["participant_id"] == second["participant_id"] == "user1"
    assert first["scenario_name"] == second["scenario_name"] == "scenario1"
    assert first["source_file"] == "host-a/syslog"
    assert second["source_file"] == "host-b/syslog"
    assert first["raw_record"]["features"] == {"message": "message"}
    assert second["raw_record"]["features"] == {"message": "message"}
    assert first["event_id"] != second["event_id"]


def test_repair_saved_event_fields_restores_identity_path_and_timestamp(tmp_path: Path):
    source_root = tmp_path / "scenario"
    host_path = source_root / "host-a" / "auth.log"
    host_path.parent.mkdir(parents=True)
    host_path.write_text("raw auth line\n", encoding="utf-8")
    event = {
        "event_id": "old-id",
        "stable_record_id": "old-stable-id",
        "source_type": "host_auth",
        "source_origin": "original_source",
        "host": "host-a",
        "source_row": 1,
        "timestamp": "2025-07-29T13:30:05Z",
        "timestamp_epoch": 1,
    }

    repaired = MODULE.repair_saved_event_fields(event, "user1", "scenario1", source_root)
    event_id = event["event_id"]
    repaired_again = MODULE.repair_saved_event_fields(event, "user1", "scenario1", source_root)

    assert event["participant_id"] == "user1"
    assert event["scenario_name"] == "scenario1"
    assert event["source_file"] == "host-a/auth.log"
    assert event["timestamp_epoch"] == MODULE._event_timestamp_seconds({"timestamp": event["timestamp"]})
    assert event["event_id"] == event_id
    assert repaired["participant_id"] == 1
    assert repaired["source_file"] == 1
    assert repaired["timestamp_epoch"] == 1
    assert not repaired_again


def test_infer_missing_host_log_path_handles_dataset_host_alias(tmp_path: Path):
    host_dir = tmp_path / "sec-workstation-1"
    host_dir.mkdir()
    (host_dir / "syslog").write_text("log line\n", encoding="utf-8")
    event = {"source_type": "host_syslog", "host": "sec-user-workstation-1"}

    assert MODULE.infer_missing_source_file(event, tmp_path) == "sec-workstation-1/syslog"


def test_canonical_event_ids_distinguish_host_records_from_same_log_row():
    base = {
        "participant_id": "user1",
        "scenario_name": "scenario1",
        "source_type": "host_syslog",
        "source_file": "",
        "source_row": 9,
        "event_type": "syslog_message",
        "timestamp": "2025-07-29T13:27:00Z",
        "source_id": "host_syslog:syslog",
        "summary": "service started",
    }

    first = {**base, "host": "host-a"}
    second = {**base, "host": "host-b"}

    assert MODULE.canonical_event_id(first) != MODULE.canonical_event_id(second)


def test_terminal_command_line_source_pointer_uses_source_row_once():
    event = {
        "source_type": "terminal_recording",
        "source_row": 64,
        "command": "nmap --script vuln 192.0.2.1",
        "source_specific_fields": {"command_line": 64},
    }

    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert "terminal_command_line" not in schema["columns"]
    assert row["command"] == "nmap --script vuln 192.0.2.1"

    event["source_specific_fields"]["command_line"] = "distinct terminal content"
    with pytest.raises(ValueError, match="differs from its source_row"):
        MODULE._flatten_event_data(event)


def test_terminal_command_array_is_removed_only_when_matching_event_rows(tmp_path: Path):
    source_file = "participant/experiment.cast"
    events = [
        {
            "source_type": "terminal_recording",
            "event_type": "terminal_session",
            "source_file": source_file,
            "source_specific_fields": {
                "commands": [{"line_number": 7, "command": "id"}],
                "output_chunks": [{"time": 0.2, "text": "uid=1000"}],
            },
        },
        {
            "source_type": "terminal_recording",
            "event_type": "terminal_command",
            "source_file": source_file,
            "source_row": 7,
            "command": "id",
        },
    ]
    input_path = tmp_path / "events.jsonl"
    output_path = tmp_path / "events.csv"
    input_path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    schema = MODULE.build_csv_schema(events)

    MODULE.write_event_csv_from_jsonl(input_path, output_path, schema)

    with output_path.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))
    assert "terminal_commands_json" not in schema["columns"]
    assert "terminal_output_chunks_json" in schema["columns"]
    assert rows[0]["terminal_output_chunks_json"] == '[{"time":0.2,"text":"uid=1000"}]'

    events[1]["command"] = "whoami"
    input_path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    with pytest.raises(ValueError, match="command array does not match"):
        MODULE.write_event_csv_from_jsonl(input_path, output_path, schema)
