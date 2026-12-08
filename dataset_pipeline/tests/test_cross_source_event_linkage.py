from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from _event_pipeline_support import MODULE


def test_event_type_pairing_matches_http_across_small_timestamp_difference():
    zeek = {
        "event_id": "z-http", "timestamp": "2025-07-29T13:30:14.352853Z",
        "timestamp_epoch": 1753795814.352853, "source_type": "zeek_http",
        "event_type": "http_request", "pcap_source_file": "eth0.pcap",
        "raw_record": {
            "id.orig_h": "192.0.2.10", "id.orig_p": 51000,
            "id.resp_h": "198.51.100.20", "id.resp_p": 80,
            "proto": "tcp", "method": "GET", "uri": "/status", "status_code": 200,
        },
    }
    suricata = {
        "event_id": "s-http", "timestamp": "2025-07-29T13:30:14.418801Z",
        "timestamp_epoch": 1753795814.418801, "source_type": "suricata_event",
        "event_type": "http", "pcap_source_file": "eth0.pcap",
        "raw_record": {
            "src_ip": "192.0.2.10", "src_port": 51000,
            "dest_ip": "198.51.100.20", "dest_port": 80,
            "proto": "TCP",
            "http": {"http_method": "GET", "url": "/status", "status": 200},
        },
    }

    assert MODULE._event_type_pair_signature(zeek)[1] == MODULE._event_type_pair_signature(suricata)[1]
    assert MODULE._mutual_nearest_time_pairs([(1, 1753795814.352853)], [(2, 1753795814.418801)]) == [(1, 2)]


def test_consolidation_pairs_different_event_types_in_same_second_by_network_identity(tmp_path: Path):
    base = {
        "participant_id": "user3025",
        "scenario_name": "ckc2c",
        "pcap_source_file": "capture.pcap",
    }
    zeek = {
        **base,
        "event_id": "z-conn",
        "timestamp": "2025-07-29T13:30:05.100000Z",
        "timestamp_epoch": 1753795805.1,
        "source_type": "zeek_conn",
        "source_id": "zeek_conn:conn.log",
        "event_type": "conn",
        "source_origin": "pcap_zeek",
        "raw_record": {
            "id.orig_h": "192.0.2.10", "id.orig_p": 51000,
            "id.resp_h": "198.51.100.20", "id.resp_p": 22,
            "proto": "tcp", "uid": "C-zeek-1",
        },
        "source_specific_fields": {
            "id.orig_h": "192.0.2.10", "id.orig_p": 51000,
            "id.resp_h": "198.51.100.20", "id.resp_p": 22,
            "proto": "tcp", "uid": "C-zeek-1",
        },
    }
    suricata = {
        **base,
        "event_id": "s-alert",
        "timestamp": "2025-07-29T13:30:05.850000Z",
        "timestamp_epoch": 1753795805.85,
        "source_type": "suricata_event",
        "source_id": "suricata_event:eve.json",
        "event_type": "alert",
        "source_origin": "pcap_suricata",
        "raw_record": {
            "src_ip": "192.0.2.10", "src_port": 51000,
            "dest_ip": "198.51.100.20", "dest_port": 22,
            "proto": "TCP", "flow_id": 42,
            "alert": {"signature": "SSH activity"},
        },
        "source_specific_fields": {
            "src_ip": "192.0.2.10", "src_port": 51000,
            "dest_ip": "198.51.100.20", "dest_port": 22,
            "proto": "TCP", "flow_id": 42,
            "alert": {"signature": "SSH activity"},
        },
    }
    events = [zeek, suricata]
    source_path = tmp_path / "cross-type.jsonl"
    output_path = tmp_path / "cross-type.csv"
    source_path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    schema = MODULE.build_csv_schema(events)

    summary = MODULE.write_event_type_consolidated_csv_from_jsonl(source_path, output_path, schema)

    with output_path.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))
    assert summary["output_row_count"] == 1
    assert summary["rows_removed"] == 1
    row = rows[0]
    assert row["zeek_event_type"] == "conn"
    assert row["suricata_event_type"] == "alert"
    assert row["zeek_timestamp_utc"] == zeek["timestamp"]
    assert row["suricata_timestamp_utc"] == suricata["timestamp"]
    assert row["source_type"] == "zeek_suricata"
    assert row["attack_phase"] == "lateral_movement"
    assert row["mitre_tactic"] == "TA0008"
    assert row["mitre_technique"] == "T1021"
    assert row["zeek_availability"] == row["suricata_availability"] == "2"


def test_event_type_pairing_keeps_nat_translated_http_events_separate():
    zeek = {
        "event_id": "z-http-nat", "timestamp": "2025-07-29T13:30:14.352853Z",
        "timestamp_epoch": 1753795814.352853, "source_type": "zeek_http",
        "event_type": "http", "pcap_source_file": "eth0.pcap",
        "source_specific_fields": {
            "id.orig_h": "122.10.11.101", "id.orig_p": 46276,
            "id.resp_h": "122.10.11.60", "id.resp_p": 3000,
            "proto": "tcp", "method": "GET", "uri": "/health", "status_code": 200,
        },
    }
    suricata = {
        "event_id": "s-http-nat", "timestamp": "2025-07-29T13:30:14.418801Z",
        "source_type": "suricata_event", "event_type": "http",
        "pcap_source_file": "eth0.pcap",
        "source_specific_fields": {
            "src_ip": "122.10.11.15", "src_port": 54750,
            "dest_ip": "122.10.11.20", "dest_port": 32323,
            "proto": "tcp",
            "http": {"http_method": "GET", "url": "/health", "status": 200},
        },
    }

    assert MODULE._event_type_pair_signature(zeek)[1] != MODULE._event_type_pair_signature(suricata)[1]


def test_event_type_pairing_leaves_ambiguous_rows_unmerged():
    assert MODULE._mutual_nearest_time_pairs(
        [(1, 10.0), (2, 10.04)],
        [(3, 10.02)],
    ) == []


def test_consolidated_csv_pairs_zeek_suricata_and_preserves_source_types(tmp_path: Path):
    zeek = {
        "event_id": "z-http", "timestamp": "2025-07-29T13:30:14.352853Z",
        "timestamp_epoch": 1753795814.352853, "source_type": "zeek_http",
        "event_type": "http_request", "source_id": "zeek_http:http.log",
        "source_file": "http.log", "source_row": 4, "source_origin": "pcap_zeek",
        "extraction_method": "zeek", "pcap_source_file": "eth0.pcap",
        "raw_record": {
            "id.orig_h": "192.0.2.10", "id.orig_p": 51000,
            "id.resp_h": "198.51.100.20", "id.resp_p": 80,
            "proto": "tcp", "method": "GET", "uri": "/status", "status_code": 200,
            "ts": 1753795814.352853, "uid": "C-z-http",
        },
        "features": {
            "id.orig_h": "192.0.2.10", "id.orig_p": 51000,
            "id.resp_h": "198.51.100.20", "id.resp_p": 80,
            "proto": "tcp", "method": "GET", "uri": "/status", "status_code": 200,
            "ts": 1753795814.352853, "uid": "C-z-http",
        },
        "available_fields": ["method", "uri", "status_code"], "missing_fields": [],
        "summary": "GET /status",
    }
    suricata = {
        "event_id": "s-http", "timestamp": "2025-07-29T13:30:14.418801Z",
        "timestamp_epoch": 1753795814.418801, "source_type": "suricata_event",
        "event_type": "http", "source_id": "suricata_event:eve.json",
        "source_file": "eve.json", "source_row": 7, "source_origin": "pcap_suricata",
        "extraction_method": "suricata", "pcap_source_file": "eth0.pcap",
        "raw_record": {
            "src_ip": "192.0.2.10", "src_port": 51000,
            "dest_ip": "198.51.100.20", "dest_port": 80,
                "proto": "TCP", "event_type": "http", "flow_id": 99,
            "http": {"http_method": "GET", "url": "/status", "status": 200},
            "timestamp": "2025-07-29T13:30:14.418801Z",
        },
        "features": {
            "src_ip": "192.0.2.10", "src_port": 51000,
            "dest_ip": "198.51.100.20", "dest_port": 80,
                "proto": "TCP", "event_type": "http", "flow_id": 99,
            "http": {"http_method": "GET", "url": "/status", "status": 200},
            "timestamp": "2025-07-29T13:30:14.418801Z",
        },
        "available_fields": ["http_method", "url", "status"], "missing_fields": [],
        "summary": "HTTP GET /status",
    }
    zeek["source_specific_fields"] = zeek["raw_record"]
    suricata["source_specific_fields"] = suricata["raw_record"]
    unmatched = {
        "event_id": "z-files", "timestamp": "2025-07-29T13:31:00Z",
        "source_type": "zeek_files", "event_type": "files", "pcap_source_file": "eth0.pcap",
        "raw_record": {"fuid": "F1", "total_bytes": 12},
        "features": {"fuid": "F1", "total_bytes": 12},
    }
    input_path = tmp_path / "events.jsonl"
    output_path = tmp_path / "events.csv"
    events = [zeek, suricata, unmatched]
    input_path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    schema = MODULE.build_csv_schema(events)

    summary = MODULE.write_event_type_consolidated_csv_from_jsonl(input_path, output_path, schema)

    with output_path.open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))
    assert summary["input_event_count"] == 3
    assert summary["output_row_count"] == 2
    assert summary["rows_removed"] == 1
    paired = next(row for row in rows if row["source_type"] == "zeek_suricata")
    assert paired["zeek_event_type"] == "http_request"
    assert paired["suricata_event_type"] == "http"
    assert paired["zeek_timestamp_utc"] == zeek["timestamp"]
    assert paired["suricata_timestamp_utc"] == suricata["timestamp"]
    assert paired["zeek_event_id"] == "z-http"
    assert paired["suricata_event_id"] == "s-http"
    assert paired["zeek_http_method"] == "GET"
    assert paired["suricata_http_method"] == "GET"
    assert paired["suricata_flow_id"] == "99"
    assert next(row for row in rows if row["source_type"] == "zeek_files")["zeek_event_type"] == "files"
