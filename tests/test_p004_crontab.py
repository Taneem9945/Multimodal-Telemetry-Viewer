from __future__ import annotations

from pathlib import Path
import csv
import importlib.util
import sys

from src.mixed_data.parsers import parse_crontab_records
from src.mixed_data.source_manifest import P025PrototypeManifest, SourceSpec


EXPERIMENT3_ROOT = Path(__file__).resolve().parents[1]
BUILDER_PATH = EXPERIMENT3_ROOT / "dataset_pipeline" / "dataset_normalizer.py"
from dataset_pipeline.workspace_paths import WATCHER_DATA_ROOT
SPEC = importlib.util.spec_from_file_location("p004_shared_builder_tests", BUILDER_PATH)
BUILDER = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = BUILDER
SPEC.loader.exec_module(BUILDER)


def _manifest() -> P025PrototypeManifest:
    run_root = WATCHER_DATA_ROOT / "P004_COMPLETE/P004/user4003/ckc2/1"
    source = SourceSpec(
        id="host_crontab:root",
        source_type="host_crontab",
        parser="crontab_text",
        role="host_configuration",
        path=Path("dmz-jumpbox-1/root"),
        resolved_path=run_root / "dmz-jumpbox-1" / "root",
        required=False,
    )
    return P025PrototypeManifest(
        name="p004-test",
        description="fixture",
        dataset_root=WATCHER_DATA_ROOT / "P004_COMPLETE/P004",
        scenario_path=Path("user4003/ckc2/1"),
        scenario_root=run_root,
        window_seconds=30,
        log_year=2025,
        log_timezone="UTC",
        selected_sources=(source,),
        future_sources=(),
    )


def test_crontab_parser_emits_each_job_as_configuration_not_execution():
    source = _manifest().selected_sources[0]
    events = list(parse_crontab_records(
        source,
        [
            "# (- installed on Tue Jul 22 21:16:43 2025)\n",
            "# m h dom mon dow command\n",
            "*/20 * * * * /bin/connection_check.sh\n",
            "@reboot /usr/local/bin/agent-start\n",
        ]
    ))

    assert len(events) == 2
    assert events[0].timestamp == "2025-07-22T21:16:43Z"
    assert events[0].source_type == "host_crontab"
    assert events[0].event_type == "crontab_entry"
    assert events[0].action_name == "configuration_entry"
    assert events[0].command == "/bin/connection_check.sh"
    assert events[0].features["schedule"] == "*/20 * * * *"
    assert "configured" in events[0].summary.lower()
    assert "executed" not in events[0].summary.lower()
    labeled = BUILDER.EXPERIMENT3.enrich_csv_row({
        "action_name": events[0].action_name,
        "action_category": events[0].action_category,
        "command": events[0].command,
        "event_summary": events[0].summary,
        "source_type": events[0].source_type,
    })
    assert labeled["attack_phase"] == "unknown"


def test_crontab_parser_skips_comments_and_requires_snapshot_time():
    assert list(parse_crontab_records(
        _manifest().selected_sources[0], ["# m h dom mon dow command\n", "*/20 * * * * /bin/check\n"]
    )) == []


def test_schedule_flattens_once_into_the_named_source_column():
    source_values, derived_values, _ = BUILDER.EXPERIMENT3._flatten_event_data({
        "source_type": "host_crontab",
        "features": {"schedule": "*/20 * * * *"},
        "source_specific_fields": {"schedule": "*/20 * * * *"},
    })

    assert source_values["host_crontab_schedule"] == "*/20 * * * *"
    assert "feature_host_crontab_schedule" not in derived_values


def test_only_p004_manifest_selects_crontab_snapshots():
    data_root = WATCHER_DATA_ROOT / "P004_COMPLETE/P004"
    p004 = BUILDER.manifest_data(data_root, BUILDER.P025Run("user4003", "ckc2", "1", "P004"))
    p022 = BUILDER.manifest_data(data_root, BUILDER.P025Run("user3011", "ckc2c", "1", "P022"))
    pilot003 = BUILDER.manifest_data(data_root, BUILDER.P025Run("puser3002", "ckc2c", "1", "Pilot003"))
    pilot004 = BUILDER.manifest_data(data_root, BUILDER.P025Run("puser0004", "ckc2", "1", "Pilot004"))
    p050 = BUILDER.manifest_data(data_root, BUILDER.P025Run("user1025", "ckc1c", "1", "P050"))

    assert any(source["source_type"] == "host_crontab" for source in p004["selected_sources"])
    assert any(source["source_type"] == "host_crontab" for source in p022["selected_sources"])
    assert any(source["source_type"] == "host_crontab" for source in pilot003["selected_sources"])
    assert any(source["source_type"] == "host_crontab" for source in pilot004["selected_sources"])
    assert not any(source["source_type"] == "host_crontab" for source in p050["selected_sources"])


def test_p022_manifest_selects_zeek_analyzer_diagnostics():
    data_root = WATCHER_DATA_ROOT / "P022_COMPLETE/P022"
    p022 = BUILDER.manifest_data(data_root, BUILDER.P025Run("user3011", "ckc2c", "1", "P022"))
    analyzer = [source for source in p022["selected_sources"] if source["source_type"] == "zeek_analyzer"]

    assert analyzer == [{
        "id": "zeek_analyzer",
        "source_type": "zeek_analyzer",
        "parser": "zeek_json",
        "role": "sensor_diagnostic",
        "path": "zeek/analyzer.log",
        "required": False,
    }]


def test_jsonl_cleanup_removes_root_and_participant_intermediates(tmp_path):
    run = BUILDER.P025Run("user3011", "ckc2c", "1", "P022")
    root_jsonl = tmp_path / f"{run.stem}_experiment3_events.jsonl"
    participant_jsonl = tmp_path / run.participant / root_jsonl.name
    root_jsonl.parent.mkdir(parents=True, exist_ok=True)
    participant_jsonl.parent.mkdir(parents=True, exist_ok=True)
    root_jsonl.write_text("intermediate\n", encoding="utf-8")
    participant_jsonl.write_text("intermediate\n", encoding="utf-8")

    BUILDER.discard_event_jsonl_intermediates(tmp_path, [run], participant_subdirs=True)

    assert not root_jsonl.exists()
    assert not participant_jsonl.exists()


def test_zeek_analyzer_fields_flatten_into_source_named_columns():
    source_values, derived_values, _ = BUILDER.EXPERIMENT3._flatten_event_data({
        "source_type": "zeek_analyzer",
        "features": {
            "cause": "violation",
            "analyzer_kind": "protocol",
            "analyzer_name": "SSH",
            "failure_reason": "invalid SSH key exchange",
        },
    })

    assert source_values == {
        "zeek_analyzer_analyzer_kind": "protocol",
        "zeek_analyzer_analyzer_name": "SSH",
        "zeek_analyzer_cause": "violation",
        "zeek_analyzer_failure_reason": "invalid SSH key exchange",
    }
    assert not derived_values


def test_zeek_analyzer_parser_preserves_diagnostic_fields():
    from src.mixed_data.parsers import _json_event_values

    record = {
        "ts": 1752984097.217435,
        "cause": "violation",
        "analyzer_kind": "protocol",
        "analyzer_name": "SSH",
        "uid": "C2MN8RcK9Ock7gMYe",
        "id.orig_h": "128.16.11.9",
        "id.orig_p": 52768,
        "id.resp_h": "128.16.11.6",
        "id.resp_p": 22,
        "failure_reason": "invalid SSH key exchange",
    }
    source = _manifest().selected_sources[0]
    source = source.__class__(
        id="zeek_analyzer",
        source_type="zeek_analyzer",
        parser="zeek_json",
        role="sensor_diagnostic",
        path=Path("zeek/analyzer.log"),
        resolved_path=Path("analyzer.log"),
        required=False,
    )
    event = _json_event_values(source, record, 2025, 1)

    assert event.event_type == "analyzer_violation"
    assert event.uid == record["uid"]
    assert event.src_ip == record["id.orig_h"]
    assert event.features["cause"] == "violation"
    assert event.features["analyzer_name"] == "SSH"
    assert event.features["failure_reason"] == "invalid SSH key exchange"


def test_original_zeek_sensor_logs_are_selected_but_not_pcap_generated():
    data_root = WATCHER_DATA_ROOT / "P008_COMPLETE/P008"
    manifest = BUILDER.manifest_data(
        data_root, BUILDER.P025Run("user1003", "ckc1c", "1", "P008")
    )
    selected = {
        source["source_type"]: source
        for source in manifest["selected_sources"]
        if source["source_type"] in {"zeek_capture_loss", "zeek_stats", "zeek_telemetry"}
    }

    assert set(selected) == {"zeek_capture_loss", "zeek_stats", "zeek_telemetry"}
    assert selected["zeek_capture_loss"]["path"] == "zeek/capture_loss.log"
    assert selected["zeek_stats"]["path"] == "zeek/stats.log"
    assert selected["zeek_telemetry"]["path"] == "zeek/telemetry.log"
    assert all(item["parser"] == "zeek_json" and item["required"] is False for item in selected.values())
    assert selected.keys().isdisjoint(BUILDER.EXPERIMENT3.GENERATABLE_ZEEK_FAMILIES)
    assert BUILDER.EXPERIMENT3.PCAP_TOOL_TIMEOUT_SECONDS >= 3600


def test_dictionary_schema_keeps_order_and_rejects_unregistered_fields():
    dictionary = EXPERIMENT3_ROOT / "notes" / "data_dictionary.csv"
    rows = list(csv.DictReader(dictionary.open("r", newline="", encoding="utf-8-sig")))
    expected = [row["column_name"] for row in rows]
    fixed, _ = BUILDER.apply_dictionary_schema({"columns": ["event_id"]}, dictionary)
    assert fixed["columns"] == expected
    assert fixed["dictionary_column_count"] == len(expected)
    assert "background_telemetry_features_component" in fixed["data_columns"]
    assert "background_telemetry_features_subcomponent" in fixed["data_columns"]

    schema = {"columns": ["undocumented"]}
    try:
        BUILDER.apply_dictionary_schema(schema, dictionary)
    except ValueError as error:
        assert "undocumented" in str(error)
    else:
        raise AssertionError("undocumented columns must not be silently dropped")


def test_p004_source_aliases_are_mapped_without_duplicate_columns():
    experiment3 = BUILDER.EXPERIMENT3
    base = {
        "command": "/bin/connection_check.sh",
        "source_host": "dmz-jumpbox-1",
        "event_summary": "dmz-jumpbox-1: scheduled connection check",
    }
    source = {
        "host_crontab_command": "/bin/connection_check.sh",
        "host_crontab_host": "dmz-jumpbox-1",
        "background_telemetry_summary": "dmz-jumpbox-1: scheduled connection check",
        "background_telemetry_features_level": "INFO",
        "background_telemetry_features_message": "Starting service",
        "feature_background_telemetry_component": "HTTPAPIServer",
        "feature_background_telemetry_level": "INFO",
        "feature_background_telemetry_subcomponent": "DockerInterfacing",
        "feature_zeek_dns_dns_query": "_ipps._tcp.local",
        "feature_zeek_dns_query_type": "PTR",
        "zeek_http_proxied_json": '["proxy-a"]',
        "suricata_metadata_json": "{}",
        "suricata_smb_server_guid": "",
    }

    experiment3.canonicalize_csv_fields(base, source, {}, {})

    assert "host_crontab_command" not in source
    assert "host_crontab_host" not in source
    assert "background_telemetry_summary" not in source
    assert "feature_background_telemetry_component" not in source
    assert "feature_background_telemetry_level" not in source
    assert "feature_background_telemetry_subcomponent" not in source
    assert "feature_zeek_dns_dns_query" not in source
    assert "feature_zeek_dns_query_type" not in source
    assert "suricata_metadata_json" not in source
    assert "suricata_smb_server_guid" not in source
    assert source["background_telemetry_level"] == "INFO"
    assert source["background_telemetry_message"] == "Starting service"
    assert source["background_telemetry_features_component"] == "HTTPAPIServer"
    assert source["background_telemetry_features_subcomponent"] == "DockerInterfacing"
    assert source["zeek_dns_query"] == "_ipps._tcp.local"
    assert source["zeek_dns_qtype_name"] == "PTR"
    assert source["zeek_http_proxied"] == '["proxy-a"]'

    p008_base = {"process_id": 2857, "source_host": "sensor-host", "event_summary": "Notice started"}
    p008_source = {
        "feature_suricata_event_signature_id": 2221010,
        "feature_suricata_runtime_process_id": 2857,
        "suricata_runtime_features_process_id": 2857,
        "suricata_runtime_host": "sensor-host",
        "suricata_runtime_summary": "Notice started",
        "background_telemetry_alert_action": "Observed action",
        "suricata_capture_file": "/var/log/suricata/log.pcap",
    }
    experiment3.canonicalize_csv_fields(p008_base, p008_source, {}, {})
    assert p008_source["suricata_alert_signature_id"] == 2221010
    assert p008_base["process_id"] == 2857
    assert p008_base["source_host"] == "sensor-host"
    assert p008_base["event_summary"] == "Notice started"
    assert p008_source["background_telemetry_action"] == "Observed action"
    assert p008_source["suricata_capture_file"] == "/var/log/suricata/log.pcap"


def test_p004_alias_mapping_rejects_conflicting_shared_values():
    try:
        BUILDER.EXPERIMENT3.canonicalize_csv_fields(
            {"command": "different-command"},
            {"host_crontab_command": "/bin/connection_check.sh"},
            {},
            {},
        )
    except ValueError as error:
        assert "host_crontab_command" in str(error)
    else:
        raise AssertionError("conflicting alias values must not be silently overwritten")


def test_sensor_packet_password_typo_aliases_to_dictionary_column():
    source = {"feature_sensor_packet_payload_passsword_json": '["password"]'}
    BUILDER.EXPERIMENT3.canonicalize_csv_fields({}, source, {}, {})
    assert source == {"feature_sensor_packet_payload_password_json": '["password"]'}


def test_dictionary_schema_accepts_only_explicit_aliases_and_reconstruction_fields():
    dictionary = EXPERIMENT3_ROOT / "notes" / "data_dictionary.csv"
    source_schema = {
        "columns": [
            "host_crontab_command",
            "feature_zeek_dns_dns_query",
            "suricata_metadata_json",
            "suricata_smb_server_guid",
            "suricata_http_content_range_raw",
        ]
    }
    fixed, _ = BUILDER.apply_dictionary_schema(source_schema, dictionary)

    assert fixed["source_column_aliases"] == {
        "feature_zeek_dns_dns_query": "zeek_dns_query",
        "host_crontab_command": "command",
    }
    assert fixed["omitted_empty_object_columns"] == ["suricata_metadata_json"]
    assert fixed["omitted_unpopulated_schema_columns"] == ["suricata_smb_server_guid"]
    assert fixed["omitted_reconstructed_columns"] == ["suricata_http_content_range_raw"]


def test_zeek_x509_mirrors_canonicalize_and_distinct_tls_fields_are_documented():
    source = {
        "zeek_x509_certificate_issuer": "Example CA",
        "zeek_x509_certificate_subject": "example.test",
        "zeek_x509_certificate_serial": "01:23",
        "zeek_x509_certificate_version": 3,
        "zeek_x509_certificate_not_valid_after": "2027-01-01T00:00:00Z",
        "zeek_x509_certificate_not_valid_before": "2026-01-01T00:00:00Z",
        "zeek_ssl_cert_chain_fps_json": '["abc"]',
        "zeek_ssl_client_cert_chain_fps_json": '["def"]',
        "zeek_ssl_last_alert": "unknown_ca",
        "zeek_x509_certificate_key_alg": "rsa",
    }
    BUILDER.EXPERIMENT3.canonicalize_csv_fields({}, source, {}, {})

    assert source["zeek_x509_issuer"] == "Example CA"
    assert source["zeek_x509_subject"] == "example.test"
    assert source["zeek_x509_serial"] == "01:23"
    assert source["zeek_x509_version"] == 3
    assert source["zeek_x509_validity_not_after"] == "2027-01-01T00:00:00Z"
    assert source["zeek_x509_validity_not_before"] == "2026-01-01T00:00:00Z"
    assert "zeek_x509_certificate_subject" not in source

    with (EXPERIMENT3_ROOT / "notes" / "data_dictionary.csv").open(
        "r", newline="", encoding="utf-8-sig"
    ) as file:
        dictionary_rows = list(csv.DictReader(file))
    documented = {row["column_name"] for row in dictionary_rows}
    roles = {row["column_name"]: row["column_role"] for row in dictionary_rows}
    assert {
        "zeek_ssl_cert_chain_fps_json",
        "zeek_ssl_client_cert_chain_fps_json",
        "zeek_ssl_last_alert",
        "zeek_x509_basic_constraints_ca",
        "zeek_x509_certificate_exponent",
        "zeek_x509_certificate_key_alg",
        "zeek_x509_certificate_key_length",
        "zeek_x509_certificate_key_type",
        "zeek_x509_certificate_sig_alg",
        "zeek_x509_client_cert",
        "zeek_x509_fingerprint",
        "zeek_x509_host_cert",
    } <= documented
    assert all(
        roles[column] == "Observation / data (P022 extension; not in P050 CSV)"
        for column in documented
        if column.startswith(("zeek_ssl_cert_chain_fps", "zeek_ssl_client_cert_chain_fps", "zeek_ssl_last_alert", "zeek_x509_basic_constraints_ca", "zeek_x509_certificate_exponent", "zeek_x509_certificate_key_alg", "zeek_x509_certificate_key_length", "zeek_x509_certificate_key_type", "zeek_x509_certificate_sig_alg", "zeek_x509_client_cert", "zeek_x509_fingerprint", "zeek_x509_host_cert"))
    )


def test_p004_unique_populated_fields_are_documented():
    with (EXPERIMENT3_ROOT / "notes" / "data_dictionary.csv").open(
        "r", newline="", encoding="utf-8-sig"
    ) as file:
        documented = {row["column_name"] for row in csv.DictReader(file)}
    expected = {
        "feature_sensor_packet_payload_get_cfide_adminapi_administrator_cfc_method_json",
        "feature_sensor_packet_payload_rdspasswordallowed_json",
        "suricata_alert_metadata_cve_json",
        "suricata_http_content_range_start",
        "suricata_http_content_range_end",
        "suricata_http_content_range_size",
        "suricata_smb_client_dialects_json",
        "suricata_smb_dialect",
        "suricata_smb_id",
        "suricata_smb_session_id",
        "suricata_smb_tree_id",
        "zeek_kerberos_till",
        "suricata_capture_file",
    }

    assert expected <= documented
