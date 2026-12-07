from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from _p050_builder import MODULE


def test_csv_safe_value_escapes_nul_without_changing_other_text():
    assert MODULE.csv_safe_value("before\x00after") == r"before\u0000after"
    assert MODULE.csv_safe_value(12) == 12


def test_csv_export_keeps_p050_events_separate_by_participant(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(MODULE, "DATASET_OUTPUT_ROOT", tmp_path)
    monkeypatch.setattr(MODULE, "OUTPUT_ROOT", tmp_path)
    monkeypatch.setattr(MODULE, "CSV_SCHEMA_PATH", tmp_path / "schemas" / "p050_event_csv_schema_v1.json")
    monkeypatch.setattr(MODULE, "PARTICIPANTS", (("user1025", "ckc1c", "1"),))
    participant_dir = tmp_path / "user1025"
    participant_dir.mkdir()
    event_path = participant_dir / "p050_user1025_experiment3_events.jsonl"
    event_path.write_text(
        '{"participant_id":"user1025","timestamp":"2025-01-01T00:00:00Z","source_type":"host_auth"}\n',
        encoding="utf-8",
    )
    status_path = tmp_path / "p050_experiment3_extraction_status.json"
    status_path.write_text(
        json.dumps({"participants": [{
            "participant_id": "user1025",
            "pcap_count": 0,
            "pcaps": [],
            "source_coverage": {
                "host": {"event_count": 1},
                "zeek": {"event_count": 0},
                "suricata": {"event_count": 0},
            },
        }]}),
        encoding="utf-8",
    )
    with (participant_dir / "p050_user1025_participant_metadata.csv").open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.writer(file)
        writer.writerow(["source_types", "source_coverage"])
        writer.writerow([
            json.dumps({"host_auth": 1}),
            json.dumps({"host": {"event_count": 1}}),
        ])
    inventory_path = tmp_path / "p050_experiment3_source_inventory.json"
    inventory_path.write_text("{}", encoding="utf-8")
    comparison_path = tmp_path / "p025_suricata_et_open_comparison.json"
    comparison_path.write_text("{}", encoding="utf-8")
    stale_names = (
        "p050_experiment3_combined_events.jsonl",
        "p050_experiment3_combined_events.csv",
        "p050_experiment3_participant_metadata.csv",
    )
    for name in stale_names:
        (tmp_path / name).write_text("stale", encoding="utf-8")

    summary = MODULE.export_csv_only()

    assert summary["event_count"] == 1
    assert "combined_output" not in summary
    assert "combined_csv_output" not in summary
    assert set(summary["event_outputs"]) == {"user1025"}
    assert Path(summary["event_outputs"]["user1025"]).name == "p050_user1025_experiment3_events.csv"
    assert all((tmp_path / name).read_text(encoding="utf-8") == "stale" for name in stale_names)
    assert event_path.exists()
    output_csv = participant_dir / "p050_user1025_experiment3_events.csv"
    assert output_csv.exists()
    assert status_path.exists()
    assert inventory_path.exists()
    assert comparison_path.exists()
    with output_csv.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        assert "raw_record" not in reader.fieldnames
        assert "source_specific_fields" not in reader.fieldnames
        assert "zeek_uid" in reader.fieldnames
        assert "zeek_irc_uid" not in reader.fieldnames
        assert "suricata_availability" in reader.fieldnames
        assert "zeek_availability" in reader.fieldnames
        assert "suricata_dns_query_availability" not in reader.fieldnames
        rows = list(reader)
        assert len(rows) == 1
        assert "timestamp_utc_availability" not in reader.fieldnames
        assert rows[0]["host_availability"] == "1"
        assert rows[0]["uat_availability"] == "0"
        assert rows[0]["zeek_dns_query"] == ""
        assert rows[0]["zeek_availability"] == "0"
        assert rows[0]["suricata_availability"] == "0"


def test_flattened_csv_uses_source_level_availability_for_ids():
    event = {
        "event_id": "event-1",
        "participant_id": "user1",
        "timestamp": "2025-01-01T00:00:00Z",
        "source_type": "suricata_event",
        "event_type": "alert",
        "source_origin": "pcap_suricata",
        "features": {
            "confidence": 0.8,
            "src_ip": "192.0.2.1",
            "alert": {"signature_id": 123, "signature": "Example alert"},
        },
        "source_specific_fields": {
            "src_ip": "192.0.2.1",
            "alert": {"signature_id": 123, "signature": "Example alert"},
            "labels": ["one", "two"],
        },
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["suricata_alert_signature_id"] == 123
    assert row["suricata_availability"] == 2
    assert "suricata_alert_signature_id_availability" not in row
    assert row["src_ip"] == "192.0.2.1"
    assert "suricata_src_ip" not in row
    assert "feature_suricata_event_src_ip" not in row
    assert "feature_suricata_event_alert_signature_id" not in row
    assert row["feature_suricata_event_confidence"] == 0.8
    assert "feature_suricata_event_confidence_availability" not in row
    assert row["suricata_labels_json"] == '["one","two"]'
    assert "suricata_labels_json_availability" not in row
    assert row["zeek_dns_query"] == ""
    assert "zeek_dns_query_availability" not in row
    assert not {"raw_data", "extra_data", "source_specific_fields", "raw_record"}.intersection(row)


def test_flattened_csv_omits_zeek_and_host_mirrors_but_keeps_derived_fields():
    zeek_event = {
        "source_type": "zeek_conn",
        "source_origin": "pcap_zeek",
        "features": {"duration": 5.0, "src_ip_present": 1},
        "source_specific_fields": {
            "features": {"duration": 5.0, "src_ip_present": 1},
            "id.orig_h": "192.0.2.4",
        },
    }
    host_event = {
        "source_type": "host_auth",
        "source_origin": "original_source",
        "features": {"command_present": 1},
        "source_specific_fields": {"features": {"command_present": 1}},
    }
    schema = MODULE.build_csv_schema([zeek_event, host_event])
    zeek_row = MODULE.event_to_sann_csv_row(zeek_event, schema)
    host_row = MODULE.event_to_sann_csv_row(host_event, schema)

    assert "feature_zeek_conn_duration" not in zeek_row
    assert zeek_row["zeek_conn_features_duration"] == 5.0
    assert "feature_zeek_conn_src_ip_present" not in zeek_row
    assert "feature_host_auth_command_present" not in host_row
    assert host_row["host_features_command_present"] == 1
    assert "host_auth_features_command_present" not in host_row


def test_host_fields_share_common_identity_and_behavior_columns():
    auth_features = {
        "command_present": 1,
        "event_sudo_used": 1,
        "event_session_opened": 0,
        "event_session_closed": 0,
        "event_user_created": 0,
        "event_group_created": 0,
        "event_password_changed": 0,
        "event_ssh_keygen": 0,
        "username_present": 1,
        "src_ip_present": 0,
        "dst_ip_present": 0,
    }
    syslog_features = {**auth_features, "command_present": 0, "event_sudo_used": 0, "message": "service started"}
    events = [
        {
            "source_type": "host_auth", "host": "host-a", "username": "root",
            "summary": "host-a: sudo command", "features": auth_features,
            "stable_ids": {"host": "host-a", "username": "root"},
            "source_specific_fields": {"summary": "host-a: sudo command", "features": auth_features},
        },
        {
            "source_type": "host_syslog", "host": "host-b", "username": "daemon",
            "summary": "host-b: service started", "features": syslog_features,
            "stable_ids": {"host": "host-b", "username": "daemon"},
            "source_specific_fields": {"summary": "host-b: service started", "features": syslog_features},
        },
    ]
    schema = MODULE.build_csv_schema(events)
    auth_row, syslog_row = [MODULE.event_to_sann_csv_row(event, schema) for event in events]

    assert auth_row["source_host"] == "host-a"
    assert auth_row["user"] == "root"
    assert auth_row["event_summary"] == "host-a: sudo command"
    assert auth_row["host_features_command_present"] == 1
    assert auth_row["host_features_event_sudo_used"] == 1
    assert syslog_row["source_host"] == "host-b"
    assert syslog_row["user"] == "daemon"
    assert syslog_row["host_features_command_present"] == 0
    assert syslog_row["host_syslog_message"] == "service started"
    assert not {
        "host_auth_host", "host_syslog_host", "host_auth_username", "host_syslog_username",
        "host_auth_summary", "host_syslog_summary", "host_auth_features_username_present",
        "host_auth_features_src_ip_present", "host_auth_features_dst_ip_present",
        "host_syslog_features_username_present", "host_auth_features_command_present",
        "host_syslog_features_command_present", "host_syslog_features_message",
    }.intersection(schema["columns"])


def test_sensor_packet_rows_use_common_fields_and_drop_duplicate_copies():
    event = {
        "source_type": "sensor_packet",
        "host": "dmz-jumpbox-2",
        "src_ip": "122.10.11.102",
        "dst_ip": "10.0.200.50",
        "event_type": "PACKET",
        "features": {
            "message": "PACKET",
            "payload": {"username": ["test"], "password": ["test"]},
        },
        "stable_ids": {
            "src_ip": "122.10.11.102", "dst_ip": "10.0.200.50",
            "host": "dmz-jumpbox-2", "hostname": "dmz-jumpbox-2",
        },
        "source_specific_fields": {
            "inline_record": False,
            "raw_file": "user3025/ckc2c/1/dmz-jumpbox-2/sensor.log",
            "raw_line_number": 4,
            "raw_line": "{'time': 1, 'type': 'PACKET'}",
            "normalized_features": {
                "message": "PACKET",
                "payload": {"username": ["test"], "password": ["test"]},
            },
        },
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["source_host"] == "dmz-jumpbox-2"
    assert row["src_ip"] == "122.10.11.102"
    assert row["dest_ip"] == "10.0.200.50"
    assert row["event_type"] == "PACKET"
    assert row["sensor_packet_raw_line"] == "{'time': 1, 'type': 'PACKET'}"
    assert row["feature_sensor_packet_payload_password_json"] == '["test"]'
    assert not {
        "sensor_packet_src_ip", "sensor_packet_dst_ip", "sensor_packet_host",
        "sensor_packet_hostname", "sensor_packet_raw_file", "sensor_packet_raw_line_number",
        "sensor_packet_normalized_features_message", "sensor_packet_normalized_features_payload",
        "feature_sensor_packet_message",
    }.intersection(schema["columns"])


def test_hacktools_raw_line_is_omitted_but_parsed_http_fields_remain():
    event = {
        "source_type": "hacktools",
        "timestamp": "2025-07-29T19:13:00Z",
        "src_ip": "114.0.194.2",
        "features": {"method": "GET", "uri": "/exploits/CVE-2022-30781.py", "status_code": 200},
        "source_specific_fields": {
            "raw_line": '114.0.194.2 - - [29/Jul/2025 19:13:00] "GET /exploits/CVE-2022-30781.py HTTP/1.1" 200 -',
            "method": "GET", "uri": "/exploits/CVE-2022-30781.py", "status_code": 200,
        },
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["src_ip"] == "114.0.194.2"
    assert row["hacktools_http_method"] == "GET"
    assert row["hacktools_http_status"] == 200
    assert row["hacktools_url"] == "/exploits/CVE-2022-30781.py"
    assert "hacktools_raw_line" not in schema["columns"]


def test_apt_and_hacktools_reuse_common_ip_and_summary_fields():
    events = []
    for source_type, host, method, uri in (
        ("apt_repo", "122.10.11.101", "GET", "/key.asc"),
        ("hacktools", "114.0.194.2", "GET", "/exploits/CVE-2022-30781.py"),
    ):
        line = f'{host} - - [29/Jul/2025 13:27:08] "{method} {uri} HTTP/1.1" 200 -'
        events.append({
            "source_type": source_type,
            "timestamp": "2025-07-29T13:27:08Z",
            "src_ip": host,
            "summary": line,
            "features": {"message": line, "method": method, "uri": uri, "status_code": 200},
            "stable_ids": {"src_ip": host},
            "source_specific_fields": {"raw_line": line},
        })
    schema = MODULE.build_csv_schema(events)
    rows = [MODULE.event_to_sann_csv_row(event, schema) for event in events]

    assert rows[0]["src_ip"] == "122.10.11.101"
    assert rows[1]["src_ip"] == "114.0.194.2"
    assert rows[0]["event_summary"] == events[0]["summary"]
    assert rows[1]["event_summary"] == events[1]["summary"]
    assert "apt_repo_src_ip" not in schema["columns"]
    assert "hacktools_src_ip" not in schema["columns"]
    assert "apt_repo_raw_line" not in schema["columns"]
    assert "hacktools_raw_line" not in schema["columns"]
    assert "feature_apt_repo_message" not in schema["columns"]
    assert "feature_hacktools_message" not in schema["columns"]
    assert rows[0]["apt_repo_http_method"] == "GET"
    assert rows[1]["hacktools_http_method"] == "GET"


def test_zeek_endpoint_presence_features_are_omitted_but_endpoint_values_remain():
    event = {
        "source_type": "zeek_conn",
        "source_origin": "pcap_zeek",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "features": {"src_ip_present": 1, "dst_ip_present": 1},
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["src_ip"] == "192.0.2.10"
    assert row["dest_ip"] == "198.51.100.20"
    assert "feature_zeek_conn_src_ip_present" not in schema["columns"]
    assert "feature_zeek_conn_dst_ip_present" not in schema["columns"]


def test_background_telemetry_uses_canonical_host_time_and_message_fields():
    event = {
        "source_type": "background_telemetry",
        "timestamp": "2025-07-29T13:29:52Z",
        "host": "ccr15y",
        "event_type": "background_telemetry",
        "summary": "Starting Daemon...",
        "features": {"message": "Starting Daemon..."},
        "stable_ids": {"host": "ccr15y", "hostname": "ccr15y"},
        "source_specific_fields": {
            "hostname": "ccr15y",
            "index": "rootkit-daemon",
            "interfacename": "eth0",
            "ipv4": "128.16.11.6",
            "level": "1",
            "macaddress": "00:16:3e:06:4d:87",
            "message": "Starting Daemon...",
            "timestamp": "2025-07-29T13:29:52Z",
            "normalized_features": {"message": "Starting Daemon..."},
            "raw_file": "user1025/ckc1c/1/ccr15y/bt.jsonl",
            "raw_line_number": 1,
            "inline_record": False,
            "source": "Daemon",
            "IniContext": "context",
            "IniMethod": "method",
            "IniResponse": "response",
            "IniState": "state",
        },
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["source_host"] == "ccr15y"
    assert row["timestamp_utc"] == "2025-07-29T13:29:52Z"
    assert row["background_telemetry_message"] == "Starting Daemon..."
    assert row["background_telemetry_index"] == "rootkit-daemon"
    assert row["background_telemetry_source"] == "Daemon"
    assert row["background_telemetry_inicontext"] == "context"
    assert row["background_telemetry_inimethod"] == "method"
    assert row["background_telemetry_iniresponse"] == "response"
    assert row["background_telemetry_inistate"] == "state"
    assert not {
        "background_telemetry_host", "background_telemetry_hostname",
        "background_telemetry_timestamp", "background_telemetry_inline_record",
        "background_telemetry_raw_file", "background_telemetry_raw_line_number",
        "background_telemetry_normalized_features_message", "feature_background_telemetry_message",
    }.intersection(schema["columns"])


def test_flattened_csv_keeps_repeated_uat_fields_in_named_json_cell():
    event = {
        "source_type": "uat",
        "source_origin": "original_source",
        "event_type": "terminal_input",
        "command": "ls",
        "source_specific_fields": {
            "key_events": [{"key_name": "l"}, {"key_name": "s"}],
        },
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["uat_key_events_json"] == '[{"key_name":"l"},{"key_name":"s"}]'
    assert row["uat_availability"] == 1
    assert row["terminal_availability"] == 0
    assert "uat_key_events_json_availability" not in row
    assert "command_availability" not in row


def test_csv_schema_is_ordered_shared_and_contains_empty_supported_families():
    schema = MODULE.build_csv_schema([])
    assert schema["schema_version"] == MODULE.CSV_SCHEMA_VERSION
    assert schema["family_availability_values"] == {"absent": 0, "present": 1, "generated": 2}
    assert schema["columns"] == MODULE.csv_columns_from_data_columns(schema["data_columns"], schema["metadata_columns"])
    assert not MODULE.GENERIC_FLOW_COUNTER_COLUMNS.intersection(schema["columns"])
    assert "zeek_uid" in schema["data_columns"]
    assert "zeek_irc_uid" not in schema["data_columns"]
    assert "zeek_irc_uid_availability" not in schema["columns"]
    assert "suricata_dns_query_name" in schema["data_columns"]
    assert "suricata_dns_query_name_availability" not in schema["columns"]
    assert "suricata_fileinfo_filename_availability" not in schema["columns"]
    assert "suricata_app_layer_events_event_availability" not in schema["columns"]
    assert "zeek_availability" in schema["columns"]
    assert "suricata_availability" in schema["columns"]
    assert "host_availability" in schema["columns"]
    assert "uat_availability" in schema["columns"]
    assert "terminal_availability" in schema["columns"]
    assert "host_auth_username_availability" not in schema["columns"]
    assert "command_availability" not in schema["columns"]
    assert [column for column in schema["columns"] if column.endswith("_availability")] == [
        "host_availability", "zeek_availability", "suricata_availability", "uat_availability",
        "terminal_availability", "background_telemetry_availability", "apt_repo_availability",
        "hacktools_availability", "sensor_packet_availability",
    ]
    assert len(schema["columns"]) == len(set(schema["columns"]))


def test_existing_csv_schema_rejects_unregistered_source_fields():
    schema = MODULE.build_csv_schema([])
    event = {
        "source_type": "zeek_conn",
        "source_specific_fields": {"new_unregistered_field": "value"},
    }
    with pytest.raises(ValueError, match="schema update required"):
        MODULE.event_to_sann_csv_row(event, schema)


def test_builder_schema_version_matches_checked_in_p050_schema():
    checked_in = json.loads(MODULE.CSV_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert checked_in["schema_version"] == MODULE.CSV_SCHEMA_VERSION


@pytest.mark.parametrize("legacy_version", [1, 20])
def test_p050_schema_rejects_retired_legacy_versions(tmp_path: Path, monkeypatch, legacy_version):
    schema = MODULE.build_csv_schema([])
    schema["schema_version"] = legacy_version
    schema_path = tmp_path / "schema.json"
    schema_path.write_text(json.dumps(schema), encoding="utf-8")
    monkeypatch.setattr(MODULE, "CSV_SCHEMA_PATH", schema_path)

    with pytest.raises(ValueError, match=f"unsupported P050 CSV schema version: {legacy_version}"):
        MODULE.ensure_csv_schema()


@pytest.mark.parametrize("previous_version", [21, 22])
def test_p050_schema_upgrades_current_legacy_versions(previous_version, tmp_path: Path, monkeypatch):
    schema = MODULE.build_csv_schema([])
    schema["schema_version"] = previous_version
    schema_path = tmp_path / "schema.json"
    schema_path.write_text(json.dumps(schema), encoding="utf-8")
    monkeypatch.setattr(MODULE, "CSV_SCHEMA_PATH", schema_path)

    upgraded = MODULE.ensure_csv_schema()

    assert upgraded["schema_version"] == MODULE.CSV_SCHEMA_VERSION
    assert upgraded["family_availability_values"] == MODULE.FAMILY_AVAILABILITY_VALUES


def test_csv_uses_namespaced_identifiers_and_protocol_fields_only():
    event = {
        "source_type": "zeek_conn",
        "uid": "C1",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "protocol": "tcp",
        "community_id": "1:abc",
        "stable_ids": {
            "uid": "C1",
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.20",
            "community_id": "1:abc",
        },
        "source_specific_fields": {"service": "http", "proto": "tcp"},
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["zeek_uid"] == "C1"
    assert row["src_ip"] == "192.0.2.10"
    assert row["dest_ip"] == "198.51.100.20"
    assert row["zeek_conn_community_id"] == "1:abc"
    assert row["zeek_conn_proto"] == "tcp"
    assert row["zeek_conn_service"] == "http"
    assert not any(name.startswith("stable_id_") for name in schema["columns"])
    assert not {
        "protocol", "application_protocol", "flow_id", "community_id",
        "http_method", "url", "user_agent", "http_status",
    }.intersection(schema["columns"])


def test_csv_rejects_conflicting_stable_identifier_copy():
    with pytest.raises(ValueError, match="stable identifier.*conflicts"):
        MODULE._flatten_event_data(
            {
                "source_type": "zeek_conn",
                "uid": "C1",
                "stable_ids": {"uid": "different-uid"},
                "source_specific_fields": {"uid": "C1"},
            }
        )


def test_namespaced_feature_aliases_use_family_level_availability():
    row = MODULE.event_to_sann_csv_row(
        {
            "source_type": "zeek_conn",
            "source_origin": "original_source",
            "features": {"protocol": "tcp"},
        }
    )

    assert row["zeek_conn_proto"] == "tcp"
    assert row["zeek_availability"] == 1
    assert "zeek_conn_proto_availability" not in row


def test_zeek_common_identity_fields_use_shared_columns():
    timestamp_epoch = 1753304480.95728
    event = {
        "source_type": "zeek_conn",
        "timestamp": MODULE.iso_epoch(timestamp_epoch),
        "timestamp_epoch": timestamp_epoch,
        "src_ip": "128.16.11.9",
        "src_port": 38388,
        "dst_ip": "128.16.11.7",
        "dst_port": 22,
        "uid": "C90lpX2rBsL83dytQk",
        "source_specific_fields": {
            "ts": timestamp_epoch,
            "uid": "C90lpX2rBsL83dytQk",
            "id.orig_h": "128.16.11.9",
            "id.orig_p": 38388,
            "id.resp_h": "128.16.11.7",
            "id.resp_p": 22,
            "conn_state": "S2",
        },
        "features": {
            "ts": timestamp_epoch,
            "uid": "C90lpX2rBsL83dytQk",
            "id.orig_h": "128.16.11.9",
            "id.orig_p": 38388,
            "id.resp_h": "128.16.11.7",
            "id.resp_p": 22,
            "conn_state": "S2",
        },
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["timestamp_utc"] == MODULE.iso_epoch(timestamp_epoch)
    assert (row["src_ip"], row["src_port"], row["dest_ip"], row["dest_port"]) == (
        "128.16.11.9", 38388, "128.16.11.7", 22,
    )
    assert row["zeek_uid"] == "C90lpX2rBsL83dytQk"
    assert row["zeek_conn_conn_state"] == "S2"
    for name in (
        "zeek_conn_ts", "zeek_conn_id_orig_h", "zeek_conn_id_orig_p",
        "zeek_conn_id_resp_h", "zeek_conn_id_resp_p", "zeek_conn_uid",
        "feature_zeek_conn_ts", "feature_zeek_conn_id_orig_h",
        "feature_zeek_conn_id_orig_p", "feature_zeek_conn_id_resp_h",
        "feature_zeek_conn_id_resp_p", "feature_zeek_conn_uid",
    ):
        assert name not in schema["columns"]


def test_zeek_shared_identity_feature_promotes_to_common_column_when_needed():
    event = {
        "source_type": "zeek_conn",
        "features": {"id_resp_p": 5353},
    }

    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["dest_port"] == 5353
    assert "feature_zeek_conn_id_resp_p" not in schema["columns"]


def test_csv_row_uses_sann_header_and_experiment3_provenance():
    event = {
            "event_id": "event-1",
            "participant_id": "user1025",
            "scenario_name": "ckc1c",
            "timestamp": "2025-07-29T00:00:00Z",
            "source_type": "zeek_conn",
            "source_file": "zeek/conn.log",
            "source_origin": "original_source",
            "extraction_method": "existing_manifest_parser",
            "source_row": 1,
            "stable_record_id": "stable-1",
            "source_specific_fields": {"uid": "C1", "community_id": "1:abc"},
            "raw_record": {"uid": "C1"},
            "features": {"protocol": "tcp"},
        }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)
    assert list(row) == schema["columns"]
    assert row["timestamp_utc"] == "2025-07-29T00:00:00Z"
    assert row["zeek_conn_proto"] == "tcp"
    assert row["project_id"] == "P050"
    assert row["zeek_uid"] == "C1"
    assert row["zeek_availability"] == 1
    assert "zeek_conn_uid_availability" not in row
    assert "raw_record" not in row
