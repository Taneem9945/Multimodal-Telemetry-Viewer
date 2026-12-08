from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from _event_pipeline_support import MODULE


def test_suricata_stats_engine_objects_flatten_to_named_scalar_columns():
    event = {
        "source_type": "suricata_event",
        "event_type": "stats",
        "source_specific_fields": {
            "stats": {"detect": {"engines": [
                {"id": 0, "last_reload": "2025-07-23T10:09:00Z", "rules_loaded": 41119, "rules_failed": 0, "rules_skipped": 2},
                {"id": 1, "last_reload": "2025-07-23T10:10:00Z", "rules_loaded": 41120, "rules_failed": 1, "rules_skipped": 3},
            ]}},
        },
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["suricata_stats_detect_engine_id"] == "0;1"
    assert row["suricata_stats_detect_engine_rules_loaded"] == "41119;41120"
    assert row["suricata_stats_detect_engine_rules_failed"] == "0;1"
    assert "suricata_stats_detect_engines_json" not in schema["columns"]
    assert not any(name.startswith("suricata_stats_detect_engine_") and name.endswith("_json") for name in schema["columns"])


def test_tool_status_reports_missing_tools(monkeypatch):
    monkeypatch.setattr(MODULE.shutil, "which", lambda name: None)
    status = MODULE.tool_status("zeek")
    assert status["available"] is False
    assert status["status"] == "unavailable"


def test_generated_event_preserves_zeek_identifiers(tmp_path: Path):
    pcap = tmp_path / "eth0.pcap"
    pcap.write_bytes(b"pcap")
    old_root = MODULE.DATA_ROOT
    MODULE.DATA_ROOT = tmp_path
    try:
        event = MODULE.generated_event(
            {"ts": 1753841539, "uid": "C123", "community_id": "1:abc", "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2"},
            "zeek_conn", "pcap_zeek", "zeek", pcap, "conn.log", 1, "user1", "scenario",
        )
    finally:
        MODULE.DATA_ROOT = old_root
    assert event["stable_ids"] == {"uid": "C123", "community_id": "1:abc"}
    assert event["pcap_source_file"] == "eth0.pcap"


def test_suricata_zero_timestamp_flow_uses_flow_start_and_preserves_raw_timestamp(tmp_path: Path):
    pcap = tmp_path / "eth0.pcap"
    pcap.write_bytes(b"pcap")
    old_root = MODULE.DATA_ROOT
    MODULE.DATA_ROOT = tmp_path
    try:
        event = MODULE.generated_event(
            {
                "timestamp": "1969-12-31T17:00:00.000000-0700",
                "event_type": "flow",
                "flow": {"start": "2025-07-29T20:40:06.206198-0600", "end": "2025-07-29T20:40:08.529985-0600"},
            },
            "suricata_event", "pcap_suricata", "suricata", pcap, "eve.json", 1, "user1", "scenario",
        )
    finally:
        MODULE.DATA_ROOT = old_root

    assert event["timestamp"] == "2025-07-30T02:40:06.206198Z"
    assert event["raw_record"]["timestamp"] == "1969-12-31T17:00:00.000000-0700"


def test_saved_suricata_flow_timestamp_repair_updates_only_normalized_fields():
    event = {
        "source_type": "suricata_event",
        "event_type": "flow",
        "timestamp": "1970-01-01T00:00:00Z",
        "timestamp_epoch": None,
        "raw_record": {
            "timestamp": "1969-12-31T17:00:00.000000-0700",
            "event_type": "flow",
            "flow": {"start": "2025-07-29T20:40:06.206198-0600"},
        },
    }

    assert MODULE.repair_saved_suricata_flow_timestamp(event) is True
    assert event["timestamp"] == "2025-07-30T02:40:06.206198Z"
    assert event["timestamp_epoch"] == 1753843206.206198
    assert event["raw_record"]["timestamp"] == "1969-12-31T17:00:00.000000-0700"


def test_generated_events_keep_same_timestamp_rows_separate_and_ids_pcap_specific(tmp_path: Path):
    first_pcap = tmp_path / "eth0.pcap"
    second_pcap = tmp_path / "eth1.pcap"
    first_pcap.write_bytes(b"pcap")
    second_pcap.write_bytes(b"pcap")
    old_root = MODULE.DATA_ROOT
    MODULE.DATA_ROOT = tmp_path
    try:
        record = {"ts": "2025-07-29T00:00:00-06:00", "uid": "C1", "proto": "tcp"}
        first = MODULE.generated_event(record, "zeek_conn", "pcap_zeek", "zeek", first_pcap, "conn.log", 1, "user1", "scenario")
        second = MODULE.generated_event(record, "zeek_conn", "pcap_zeek", "zeek", second_pcap, "conn.log", 1, "user1", "scenario")
    finally:
        MODULE.DATA_ROOT = old_root

    assert first["timestamp"] == "2025-07-29T06:00:00Z"
    assert first["raw_record"]["ts"] == "2025-07-29T00:00:00-06:00"
    assert first["event_id"] != second["event_id"]
    assert first["stable_record_id"] != second["stable_record_id"]
    assert first["timestamp"] == second["timestamp"]


def test_generated_family_list_includes_dhcp_but_excludes_sensor_runtime_metrics():
    assert "zeek_dhcp" in MODULE.GENERATABLE_ZEEK_FAMILIES
    assert "zeek_capture_loss" not in MODULE.GENERATABLE_ZEEK_FAMILIES
    assert "zeek_telemetry" not in MODULE.GENERATABLE_ZEEK_FAMILIES
    assert "zeek_stats" not in MODULE.GENERATABLE_ZEEK_FAMILIES


def test_missing_family_detection_respects_original_nonempty_families(tmp_path: Path):
    zeek = tmp_path / "zeek"
    zeek.mkdir()
    (zeek / "conn.log").write_text('#separator \\x09\n{"ts": 1, "uid": "C1"}\n', encoding="utf-8")
    (zeek / "dns.log").write_text("#separator \\x09\n", encoding="utf-8")
    missing = MODULE.missing_zeek_families(tmp_path, [])
    assert "zeek_conn" not in missing
    assert "zeek_dns" in missing


def test_empty_eve_is_not_considered_authoritative(tmp_path: Path):
    suricata = tmp_path / "suricata"
    suricata.mkdir()
    (suricata / "eve.json").write_text("", encoding="utf-8")
    assert MODULE.has_valid_suricata_eve(tmp_path, []) is False
    (suricata / "eve.json").write_text('{"event_type":"flow","timestamp":"2025-01-01T00:00:00Z"}\n', encoding="utf-8")
    assert MODULE.has_valid_suricata_eve(tmp_path, []) is True


def test_temporary_work_directory_uses_output_filesystem(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(MODULE, "DATASET_OUTPUT_ROOT", tmp_path)
    with MODULE.temporary_work_directory("test-") as work_path:
        assert Path(work_path).parent == tmp_path


def test_suricata_endpoint_aliases_use_shared_columns_only():
    event = {
        "source_type": "suricata_event",
        "src_ip": "192.0.2.1", "src_port": 1234,
        "dst_ip": "198.51.100.2", "dst_port": 443,
        "source_specific_fields": {
            "src_ip": "192.0.2.1", "src_port": 1234,
            "dest_ip": "198.51.100.2", "dest_port": 443,
        },
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert [row[name] for name in ("src_ip", "src_port", "dest_ip", "dest_port")] == [
        "192.0.2.1", 1234, "198.51.100.2", 443,
    ]
    assert not {"suricata_src_ip", "suricata_src_port", "suricata_dest_ip", "suricata_dest_port"}.intersection(schema["columns"])


def test_source_coverage_accepts_streamed_source_counts(tmp_path: Path):
    counts = {"host_syslog": 3, "zeek_conn": 2, "suricata_event": 4}
    coverage = MODULE.build_source_coverage(counts, tmp_path, {"pcaps": []})
    assert coverage["host"]["event_count"] == 3
    assert coverage["zeek"]["event_count"] == 2
    assert coverage["suricata"]["event_count"] == 4


def test_generated_log_reader_streams_selected_families_without_cross_pass_duplicates(tmp_path: Path):
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"pcap")
    (tmp_path / "conn.log").write_text('{"ts":1,"uid":"C1"}\n', encoding="utf-8")
    (tmp_path / "eve.json").write_text('{"timestamp":"2025-01-01T00:00:00Z","event_type":"flow"}\n', encoding="utf-8")
    old_root = MODULE.DATA_ROOT
    MODULE.DATA_ROOT = tmp_path
    try:
        zeek_events = list(MODULE.read_generated_json_logs(tmp_path, pcap, "user1", "scenario", include_suricata=False))
        suricata_events = list(MODULE.read_generated_json_logs(tmp_path, pcap, "user1", "scenario", include_zeek=False))
    finally:
        MODULE.DATA_ROOT = old_root

    assert [event["source_type"] for event in zeek_events] == ["zeek_conn"]
    assert [event["source_type"] for event in suricata_events] == ["suricata_event"]


def test_suricata_eve_configuration_preflight_reports_enabled_outputs(tmp_path: Path):
    config = tmp_path / "suricata.yaml"
    config.write_text(
        "outputs:\n"
        "  - eve-log:\n"
        "      enabled: true\n"
        "      types:\n"
        "        - alert:\n"
        "            enabled: true\n"
        "        - flow:\n"
        "            enabled: true\n",
        encoding="utf-8",
    )
    status = MODULE.suricata_eve_configuration(str(config))
    assert status["status"] == "enabled"
    assert status["enabled"] is True
    assert status["event_types"] == ["alert", "flow"]


def test_csv_maps_flat_zeek_and_suricata_fields():
    row = MODULE.event_to_sann_csv_row(
        {
            "event_type": "conn",
            "source_type": "zeek_conn",
            "application": "terminal",
            "window_title": "shell",
            "source_specific_fields": {
                "uid": "C1", "community_id": "1:abc", "service": "ssh", "history": "ShADad",
                "proto": "tcp", "duration": 3.5, "orig_bytes": 10, "resp_bytes": 20,
                "orig_pkts": 2, "resp_pkts": 3, "missed_bytes": 0, "trans_depth": 1,
                "alert": {"signature_id": 123, "rev": 2, "category": "test", "action": "allowed"},
                "flow_id": 99,
            },
        }
    )
    assert row["event_type"] == "conn"
    assert row["zeek_uid"] == "C1"
    assert row["zeek_conn_community_id"] == "1:abc"
    assert row["zeek_conn_history"] == "ShADad"
    assert row["zeek_conn_duration"] == 3.5
    assert row["zeek_conn_orig_bytes"] == 10
    assert row["zeek_conn_resp_bytes"] == 20
    assert row["zeek_conn_orig_pkts"] == 2
    assert row["zeek_conn_resp_pkts"] == 3
    assert not MODULE.GENERIC_FLOW_COUNTER_COLUMNS.intersection(row)
    assert row["zeek_conn_alert_signature_id"] == 123
    assert row["transaction_id"] == 1


def test_suricata_flow_counters_use_suricata_names_without_generic_duplicates():
    row = MODULE.event_to_sann_csv_row({
        "source_type": "suricata_event",
        "event_type": "flow",
        "source_specific_fields": {
            "flow": {
                "bytes_toserver": 100, "bytes_toclient": 250,
                "pkts_toserver": 2, "pkts_toclient": 5,
            },
        },
    })

    assert row["suricata_flow_bytes_toserver"] == 100
    assert row["suricata_flow_bytes_toclient"] == 250
    assert row["suricata_flow_pkts_toserver"] == 2
    assert row["suricata_flow_pkts_toclient"] == 5
    assert not MODULE.GENERIC_FLOW_COUNTER_COLUMNS.intersection(row)


def test_suricata_aliases_are_kept_under_suricata_namespace():
    event = {
        "source_type": "suricata_event",
        "flow_id": 42,
        "protocol": "tcp",
        "http_method": "GET",
        "url": "/status",
        "user_agent": "test-agent",
        "http_status": 200,
        "alert_type": "Example signature",
        "alert_severity": 2,
        "stable_ids": {"flow_id": 42},
        "source_specific_fields": {
            "flow_id": 42,
            "proto": "TCP",
            "http": {
                "http_method": "GET", "url": "/status", "http_user_agent": "test-agent", "status": 200,
            },
            "alert": {
                "signature": "Example signature", "severity": 2, "signature_id": 7,
                "category": "test", "action": "allowed", "rev": 3,
            },
        },
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["suricata_flow_id"] == 42
    assert row["suricata_proto"] == "TCP"
    assert row["suricata_http_method"] == "GET"
    assert row["suricata_http_url"] == "/status"
    assert row["suricata_http_user_agent"] == "test-agent"
    assert row["suricata_http_status"] == 200
    assert row["suricata_alert_signature_id"] == 7
    assert row["suricata_alert_category"] == "test"
    assert row["suricata_alert_action"] == "allowed"
    assert row["suricata_alert_rev"] == 3
    assert row["suricata_alert_severity"] == 2
    assert not {
        "flow_id", "protocol", "http_method", "url", "user_agent", "http_status",
        "alert_type", "alert_severity", "alert_signature_id", "alert_category",
        "alert_action", "alert_revision",
    }.intersection(schema["columns"])


@pytest.mark.parametrize(
    ("event_type", "payload"),
    [
        ("http", {"url": "/a", "http_method": "GET", "status": 200, "hostname": "x", "protocol": "HTTP/1.1", "http_user_agent": "ua"}),
        ("http2", {"url": "/b", "http_method": "POST", "status": 201, "hostname": "y", "protocol": "HTTP/2"}),
        ("http3", {"url": "/c", "http_method": "GET", "status": 204, "hostname": "z", "protocol": "HTTP/3"}),
        ("doh2", {"url": "/dns-query", "http_method": "POST", "status": 200, "hostname": "dns.example"}),
    ],
)
def test_suricata_http_variants_use_shared_http_columns(event_type, payload):
    event = {
        "source_type": "suricata_event",
        "event_type": event_type,
        "source_specific_fields": {event_type: payload},
    }
    schema = MODULE.build_csv_schema([event])
    row = MODULE.event_to_sann_csv_row(event, schema)

    assert row["suricata_http_url"] == payload["url"]
    assert row["suricata_http_method"] == payload["http_method"]
    assert row["suricata_http_status"] == payload["status"]
    assert row["suricata_http_hostname"] == payload["hostname"]
    assert row["suricata_http_protocol"] == payload.get("protocol", "")
    assert row["suricata_http_user_agent"] == payload.get("http_user_agent", "")
    assert not MODULE.SURICATA_HTTP_LEGACY_COLUMNS.intersection(schema["columns"])


def test_suricata_dns_and_mdns_share_scalar_columns_and_keep_same_time_events_separate():
    dns_event = {
        "event_id": "dns-1", "timestamp": "2025-07-29T13:31:59Z",
        "source_type": "suricata_event", "event_type": "dns",
        "source_specific_fields": {"dns": {
            "type": "answer", "id": 8, "rrname": "example.test", "rrtype": "A",
            "answers": [{"rrname": "example.test", "rrtype": "A", "ttl": 60, "rdata": "192.0.2.1"}],
        }},
    }
    mdns_event = {
        "event_id": "mdns-1", "timestamp": "2025-07-29T13:31:59Z",
        "source_type": "suricata_event", "event_type": "mdns",
        "features": {"mdns": {
            "type": "request", "id": 0, "opcode": 0, "flags": ["rd"],
            "queries": [
                {"rrname": "_ipp._tcp.local", "rrtype": "PTR"},
                {"rrname": "_ipps._tcp.local", "rrtype": "PTR"},
            ],
        }},
        "source_specific_fields": {"mdns": {
            "type": "request", "id": 0, "opcode": 0, "flags": ["rd"],
            "queries": [
                {"rrname": "_ipp._tcp.local", "rrtype": "PTR"},
                {"rrname": "_ipps._tcp.local", "rrtype": "PTR"},
            ],
        }},
    }

    schema = MODULE.build_csv_schema([dns_event, mdns_event])
    dns_row = MODULE.event_to_sann_csv_row(dns_event, schema)
    mdns_row = MODULE.event_to_sann_csv_row(mdns_event, schema)

    assert dns_row["timestamp_utc"] == mdns_row["timestamp_utc"]
    assert dns_row["event_id"] != mdns_row["event_id"]
    assert dns_row["event_type"] == "dns"
    assert mdns_row["event_type"] == "mdns"
    assert dns_row["suricata_dns_type"] == "answer"
    assert mdns_row["suricata_dns_type"] == "request"
    assert mdns_row["suricata_dns_id"] == 0
    assert mdns_row["suricata_dns_opcode"] == 0
    assert mdns_row["suricata_dns_flags"] == "rd"
    assert mdns_row["suricata_dns_query_name"] == "_ipp._tcp.local;_ipps._tcp.local"
    assert mdns_row["suricata_dns_query_type"] == "PTR;PTR"
    assert dns_row["suricata_dns_answer_rrname"] == "example.test"
    assert dns_row["suricata_dns_answer_rdata"] == "192.0.2.1"
    assert not any(isinstance(value, str) and value.startswith("[") for value in mdns_row.values())
    assert not {"suricata_mdns_type", "suricata_mdns_id", "suricata_mdns_queries_json"}.intersection(schema["columns"])
    assert not any(name.startswith("feature_suricata_event_mdns_") for name in schema["columns"])


def test_suricata_mdns_feature_mirror_must_match_source_record():
    event = {
        "source_type": "suricata_event",
        "event_type": "mdns",
        "features": {"mdns": {"type": "response"}},
        "source_specific_fields": {"mdns": {"type": "request"}},
    }

    with pytest.raises(ValueError, match="feature mirror conflicts"):
        MODULE._flatten_event_data(event)


@pytest.mark.parametrize(
    ("coverage", "expected"),
    [
        ({"event_count": 3, "pcap_fallback": "pcap_extraction_completed"}, "Yes"),
        ({"event_count": 0, "pcap_fallback": "pcap_extraction_completed"}, ""),
        ({"event_count": 0, "pcap_fallback": "pcap_fallback_unavailable"}, "N/A"),
        ({"event_count": 0, "pcap_fallback": "pcap_extraction_failed"}, "N/A"),
        ({"event_count": 0, "pcap_fallback": "no_pcap_fallback"}, "N/A"),
    ],
)
def test_family_availability_collapses_to_one_status(coverage, expected):
    assert MODULE.source_family_availability(coverage) == expected


def test_participant_source_availability_is_one_status_per_source_family(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(MODULE, "DATASET_OUTPUT_ROOT", tmp_path)
    monkeypatch.setattr(MODULE, "PARTICIPANTS", (("user1", "scenario", "1"),))
    participant_dir = tmp_path / "user1"
    participant_dir.mkdir()
    metadata = participant_dir / "metadata.csv"
    with metadata.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["source_types", "source_coverage"])
        writer.writerow([
            json.dumps({"host_auth": 2, "zeek_conn": 3, "suricata_event": 4, "uat": 1}),
            json.dumps({"zeek": {"event_count": 3}, "suricata": {"event_count": 4}}),
        ])
    metadata.rename(participant_dir / "p050_user1_participant_metadata.csv")

    status = MODULE._participant_source_availability("user1")

    assert status == {
        "host": 1, "zeek": 1, "suricata": 1, "uat": 1,
        "terminal_recording": 0, "background_telemetry": 0, "apt_repo": 0,
        "hacktools": 0, "sensor_packet": 0,
    }


def test_video_suffix_is_excluded():
    assert ".ogv" in MODULE.IGNORED_SUFFIXES
    assert ".webm" in MODULE.IGNORED_SUFFIXES


def test_large_source_file_still_preserves_the_exact_raw_line(tmp_path: Path, monkeypatch):
    path = tmp_path / "sensor.log"
    path.write_text('{"event":"first"}\n{"event":"target"}\n', encoding="utf-8")
    monkeypatch.setattr(MODULE, "MAX_INLINE_RAW_BYTES", 1)
    monkeypatch.setattr(MODULE, "DATA_ROOT", tmp_path)

    raw = MODULE.raw_record_for_line(path, 2)

    assert raw == {"event": "target"}


def test_raw_line_cache_reads_each_source_file_once(tmp_path: Path, monkeypatch):
    path = tmp_path / "events.jsonl"
    path.write_text('{"event":"one"}\n{"event":"two"}\n', encoding="utf-8")
    MODULE._RAW_LINE_CACHE.clear()
    original_read_text = Path.read_text
    calls = 0

    def counted_read_text(self: Path, *args, **kwargs):
        nonlocal calls
        if self == path:
            calls += 1
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", counted_read_text)
    assert MODULE.raw_record_for_line(path, 1) == {"event": "one"}
    assert MODULE.raw_record_for_line(path, 2) == {"event": "two"}
    assert calls == 1
    MODULE._RAW_LINE_CACHE.clear()


def test_source_coverage_separates_host_zeek_suricata_and_missing_sources(tmp_path: Path):
    (tmp_path / "zeek").mkdir()
    (tmp_path / "suricata").mkdir()
    (tmp_path / "zeek" / "conn.log").write_text("#empty\n", encoding="utf-8")
    (tmp_path / "suricata" / "eve.json").write_text("", encoding="utf-8")
    events = [
        {"source_type": "host_syslog"},
        {"source_type": "zeek_conn"},
    ]
    extraction = {"pcaps": [], "limitations": []}

    coverage = MODULE.build_source_coverage(events, tmp_path, extraction)

    assert coverage["host"]["status"] == "present"
    assert coverage["host"]["event_count"] == 1
    assert coverage["zeek"]["status"] == "present"
    assert coverage["suricata"]["status"] == "empty_original_and_no_pcap_fallback"


def test_suricata_pcap_replay_uses_single_thread_runmode(monkeypatch, tmp_path):
    from contextlib import nullcontext
    from types import SimpleNamespace

    commands = []
    monkeypatch.setattr(
        MODULE,
        "tool_status",
        lambda name: {
            "tool": name,
            "available": name == "suricata",
            "path": "/usr/bin/suricata" if name == "suricata" else None,
            "version": "test-version",
        },
    )
    monkeypatch.setattr(MODULE, "temporary_work_directory", lambda _prefix: nullcontext(str(tmp_path)))
    monkeypatch.setattr(MODULE, "read_generated_json_logs", lambda *_args, **_kwargs: [])

    def fake_run(command, **_kwargs):
        commands.append(command)
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(MODULE.subprocess, "run", fake_run)

    _, status = MODULE.run_pcap_tools(
        tmp_path / "capture.pcap",
        "user4029",
        "ckc2",
        set(),
        True,
        "/rules/suricata.rules",
    )

    assert status["suricata"]["status"] == "completed"
    assert commands[0][-2:] == ["--runmode", "single"]
