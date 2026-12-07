from __future__ import annotations

import argparse
import bisect
import csv
import gzip
import heapq
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

_MODULE_PATH = Path(__file__).resolve()
WORKSPACE_ROOT = _MODULE_PATH.parents[1]
SCRIPTS_DIR = WORKSPACE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
from dataset_pipeline.paths import EXPERIMENT3_ROOT, WATCHER_AGENT_ROOT, WATCHER_DATA_ROOT
from dataset_pipeline.event_stream import (
    event_sort_key,
    event_timestamp_seconds as _event_timestamp_seconds,
    has_value as _has_value,
    iter_jsonl_events,
    merge_sorted_jsonl,
    write_sorted_run,
)
from dataset_pipeline.operator_events import (
    ANSI_RE,
    PROMPT_RE,
    UAT_SPECIAL_KEYS,
    parse_cast_detail as _parse_cast_detail,
    parse_uat_detail as _parse_uat_detail,
    working_dir as _operator_working_dir,
)

ROOT = WATCHER_AGENT_ROOT
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
DATA_ROOT = WATCHER_DATA_ROOT / "P050_COMPLETE" / "P050"
OUTPUT_ROOT = EXPERIMENT3_ROOT / "outputs"
DATASET_OUTPUT_ROOT = OUTPUT_ROOT / "P050"
CSV_SCHEMA_PATH = EXPERIMENT3_ROOT / "schemas" / "p050_event_csv_schema.json"
CSV_SCHEMA_VERSION = 23
FAMILY_AVAILABILITY_VALUES = {"absent": 0, "present": 1, "generated": 2}
from dataset_pipeline.inference import availability_code, enrich_csv_row
from src.mixed_data.source_manifest import open_source_text
SURICATA_FEATURE_PREFIX = "feature_suricata_event_"
ZEEK_FEATURE_PREFIX = "feature_zeek_"
HOST_FEATURE_PREFIXES = ("feature_host_auth_", "feature_host_syslog_")
ZEEK_DERIVED_FEATURES = {
    "feature_zeek_conn_dst_ip_present",
    "feature_zeek_conn_src_ip_present",
    "feature_zeek_http_file_extension_jsp",
    "feature_zeek_http_file_extension_py",
    "feature_zeek_http_has_cmd_param",
    "feature_zeek_http_has_passwd_keyword",
    "feature_zeek_http_has_query_string",
    "feature_zeek_http_has_shadow_keyword",
    "feature_zeek_http_path_depth",
    "feature_zeek_http_uri_length",
    "feature_zeek_http_uri_present",
    "feature_zeek_http_user_agent_cli_tool",
    "feature_zeek_http_user_agent_python_requests",
    "feature_zeek_http_user_agent_wget",
}

PARTICIPANTS = (
    ("user1025", "ckc1c", "1"),
    ("user3025", "ckc2c", "1"),
)

SANN_EVENT_COLUMNS = [
    "event_id", "participant_id", "scenario_name", "timestamp_utc", "source_type", "source_file",
    "source_host", "src_ip", "src_port", "dest_ip", "dest_port", "user",
    "action_category", "action_name", "tool", "result", "command", "typed_text", "arguments",
    "working_dir", "process_id", "attack_phase", "mitre_tactic", "mitre_technique",
    "detection_source", "project_id",
]

EXPERIMENT3_COLUMNS = [
    "source_origin", "extraction_method", "source_row", "pcap_source_file", "stable_record_id",
    "host_availability", "zeek_availability", "suricata_availability", "uat_availability",
    "terminal_availability", "background_telemetry_availability", "apt_repo_availability",
    "hacktools_availability", "sensor_packet_availability",
]

DETAIL_COLUMNS = [
    "event_type", "application", "window_title", "service", "connection_history",
    "duration_seconds", "missed_bytes", "transaction_id",
    "zeek_event_type", "suricata_event_type", "zeek_timestamp_utc", "suricata_timestamp_utc",
]
EVENT_METADATA_COLUMNS = [
    "timestamp_epoch", "source_id", "parser", "role", "event_summary",
    "available_fields_json", "missing_fields_json", "session_id",
    "zeek_event_id", "suricata_event_id", "zeek_source_file", "suricata_source_file",
    "zeek_source_row", "suricata_source_row", "zeek_source_id", "suricata_source_id",
    "zeek_source_origin", "suricata_source_origin", "zeek_extraction_method",
    "suricata_extraction_method", "zeek_available_fields_json", "suricata_available_fields_json",
    "zeek_missing_fields_json", "suricata_missing_fields_json", "zeek_transaction_id",
    "suricata_transaction_id",
]

BASE_CSV_COLUMNS = SANN_EVENT_COLUMNS + EVENT_METADATA_COLUMNS + EXPERIMENT3_COLUMNS + DETAIL_COLUMNS
CSV_COLUMNS = BASE_CSV_COLUMNS

BASE_DATA_COLUMNS = {
    "timestamp_utc", "source_host", "src_ip", "src_port", "dest_ip", "dest_port",
    "user", "action_category", "action_name", "tool", "result", "command", "typed_text",
    "arguments", "working_dir", "process_id", "attack_phase", "mitre_tactic", "mitre_technique",
    "detection_source", "event_type", "application", "window_title", "service",
    "connection_history", "duration_seconds", "missed_bytes", "transaction_id",
    "zeek_event_type", "suricata_event_type", "zeek_timestamp_utc", "suricata_timestamp_utc",
    "terminal_relative_seconds", "terminal_cast_event_type", "terminal_text",
    "zeek_uid",
}

CSV_GENERIC_ALIAS_COLUMNS = {
    "protocol", "application_protocol", "flow_id", "community_id",
    "http_method", "url", "user_agent", "http_status", "alert_type", "alert_signature_id",
    "alert_category", "alert_action", "alert_revision", "alert_severity",
}
CSV_FIELD_ALIASES = {
    "background_telemetry_features_level": "background_telemetry_level",
    "background_telemetry_features_message": "background_telemetry_message",
    "background_telemetry_alert_action": "background_telemetry_action",
    "background_telemetry_summary": "event_summary",
    "feature_background_telemetry_component": "background_telemetry_features_component",
    "feature_background_telemetry_level": "background_telemetry_level",
    "feature_background_telemetry_subcomponent": "background_telemetry_features_subcomponent",
    "feature_suricata_event_severity": "suricata_alert_severity",
    "feature_suricata_event_signature": "suricata_alert_signature",
    "feature_suricata_event_signature_id": "suricata_alert_signature_id",
    "feature_suricata_runtime_component": "suricata_runtime_features_component",
    "feature_suricata_runtime_level": "suricata_runtime_features_level",
    "feature_suricata_runtime_message": "suricata_runtime_features_message",
    "feature_suricata_runtime_process_id": "process_id",
    "feature_suricata_runtime_thread": "suricata_runtime_features_thread",
    "feature_sensor_packet_payload_passsword_json": "feature_sensor_packet_payload_password_json",
    "feature_sensor_packet_payload_passowrd_json": "feature_sensor_packet_payload_password_json",
    "feature_sensor_packet_payload_passwprd_json": "feature_sensor_packet_payload_password_json",
    "feature_zeek_dns_dns_query": "zeek_dns_query",
    "feature_zeek_dns_query_type": "zeek_dns_qtype_name",
    "host_crontab_command": "command",
    "host_crontab_host": "source_host",
    "suricata_runtime_features_process_id": "process_id",
    "suricata_runtime_host": "source_host",
    "suricata_runtime_summary": "event_summary",
    "zeek_http_proxied_json": "zeek_http_proxied",
    "zeek_x509_certificate_issuer": "zeek_x509_issuer",
    "zeek_x509_certificate_not_valid_after": "zeek_x509_validity_not_after",
    "zeek_x509_certificate_not_valid_before": "zeek_x509_validity_not_before",
    "zeek_x509_certificate_serial": "zeek_x509_serial",
    "zeek_x509_certificate_subject": "zeek_x509_subject",
    "zeek_x509_certificate_version": "zeek_x509_version",
}
CSV_EMPTY_OBJECT_COLUMNS = {"suricata_metadata_json"}
CSV_UNPOPULATED_SCHEMA_COLUMNS = {"suricata_smb_server_guid"}
CSV_RECONSTRUCTED_COLUMNS = {"suricata_http_content_range_raw"}

GENERATABLE_ZEEK_FAMILIES = {
    "zeek_conn", "zeek_dhcp", "zeek_dns", "zeek_files", "zeek_ftp", "zeek_http", "zeek_irc",
    "zeek_kerberos", "zeek_modbus", "zeek_mysql", "zeek_ntlm", "zeek_notice", "zeek_radius",
    "zeek_rdp", "zeek_sip", "zeek_smb_files", "zeek_smb_mapping", "zeek_smtp", "zeek_snmp",
    "zeek_ssh", "zeek_ssl", "zeek_weird", "zeek_x509",
}
SUPPORTED_ZEEK_FAMILIES = GENERATABLE_ZEEK_FAMILIES | {"zeek_capture_loss", "zeek_stats", "zeek_telemetry"}
ZEEK_SHARED_IDENTITY_FIELDS = {"ts", "uid", "id_orig_h", "id_orig_p", "id_resp_h", "id_resp_p"}
ZEEK_SHARED_IDENTITY_COLUMNS = {
    f"{family}_{field}"
    for family in SUPPORTED_ZEEK_FAMILIES
    for field in ZEEK_SHARED_IDENTITY_FIELDS
}

COMMON_ZEEK_FIELDS = (
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service",
    "duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "missed_bytes", "history",
    "community_id",
)
HOST_SHARED_FEATURE_FIELDS = (
    "event_user_created", "event_group_created", "event_password_changed", "event_sudo_used",
    "event_ssh_keygen", "event_session_opened", "event_session_closed", "command_present",
)
HOST_DROPPED_FEATURE_FIELDS = {"username_present", "src_ip_present", "dst_ip_present"}
HOST_SOURCE_TYPES = {"host_auth", "host_syslog"}
HOST_COLUMN_RENAMES = {
    f"{family}_features_{field}": f"host_features_{field}"
    for family in HOST_SOURCE_TYPES
    for field in HOST_SHARED_FEATURE_FIELDS
} | {"host_syslog_features_message": "host_syslog_message"}
HOST_REMOVED_COLUMNS = {
    "host_auth_host", "host_syslog_host", "host_auth_username", "host_syslog_username",
    "host_auth_summary", "host_syslog_summary",
    *(
        f"{family}_features_{field}"
        for family in HOST_SOURCE_TYPES
        for field in HOST_DROPPED_FEATURE_FIELDS
    ),
    *(
        f"feature_{family}_{field}"
        for family in HOST_SOURCE_TYPES
        for field in HOST_DROPPED_FEATURE_FIELDS
    ),
}
SENSOR_PACKET_REMOVED_COLUMNS = {
    "sensor_packet_src_ip", "sensor_packet_dst_ip", "sensor_packet_host",
    "sensor_packet_hostname", "sensor_packet_raw_file", "sensor_packet_raw_line_number",
    "sensor_packet_inline_record", "feature_sensor_packet_message",
}
BACKGROUND_TELEMETRY_REMOVED_COLUMNS = {
    "background_telemetry_host", "background_telemetry_hostname",
    "background_telemetry_timestamp", "background_telemetry_inline_record",
    "background_telemetry_raw_file", "background_telemetry_raw_line_number",
    "feature_background_telemetry_message",
}
SENSOR_PACKET_REMOVED_PREFIXES = ("sensor_packet_normalized_features_",)
BACKGROUND_TELEMETRY_REMOVED_PREFIXES = ("background_telemetry_normalized_features_",)
AUDIT_ONLY_REMOVED_COLUMNS = {"hacktools_raw_line"}
APT_TOOL_DUPLICATE_COLUMNS = {
    "apt_repo_src_ip", "hacktools_src_ip", "apt_repo_raw_line",
    "feature_apt_repo_message", "feature_hacktools_message",
}
ZEEK_ENDPOINT_PRESENCE_FEATURES = {
    "feature_zeek_conn_src_ip_present", "feature_zeek_conn_dst_ip_present",
}
ZEEK_FAMILY_FIELDS = {
    "zeek_conn": ("conn_state", "local_orig", "local_resp", "orig_ip_bytes", "resp_ip_bytes", "tunnel_parents", "vlan", "inner_vlan"),
    "zeek_dhcp": ("mac", "assigned_addr", "lease_time", "trans_id", "host_name", "client_addr", "server_addr", "requested_addr", "msg_types", "subnet_mask", "routers", "domain", "dns_servers"),
    "zeek_dns": ("trans_id", "rtt", "query", "qclass", "qclass_name", "qtype", "qtype_name", "rcode", "rcode_name", "AA", "TC", "RD", "RA", "Z", "answers", "TTLs", "rejected"),
    "zeek_files": ("fuid", "tx_hosts", "rx_hosts", "conn_uids", "source", "depth", "analyzers", "mime_type", "filename", "duration", "local_orig", "is_orig", "seen_bytes", "total_bytes", "missing_bytes", "overflow_bytes", "timedout", "parent_fuid", "md5", "sha1", "sha256"),
    "zeek_ftp": ("user", "password", "command", "arg", "mime_type", "file_size", "reply_code", "reply_msg", "data_channel", "passive"),
    "zeek_http": ("trans_depth", "method", "host", "uri", "referrer", "version", "user_agent", "request_body_len", "response_body_len", "status_code", "status_msg", "info_code", "info_msg", "tags", "username", "password", "proxied", "orig_fuids", "resp_fuids"),
    "zeek_irc": ("nick", "user", "host", "command", "value", "addl", "dcc_file_name", "dcc_file_size"),
    "zeek_kerberos": ("request_type", "client", "service", "success", "error_msg", "forwardable", "renewable", "cipher", "mode", "auth_ticket", "encrypt_ticket", "auth_ticket_decryptable"),
    "zeek_modbus": ("unit", "function", "exception", "exception_code", "transaction_id", "register", "coil", "address", "quantity", "value"),
    "zeek_mysql": ("cmd", "arg", "success", "rows", "database", "username"),
    "zeek_ntlm": ("username", "hostname", "domainname", "success", "status", "challenge", "server_nb_computer_name", "server_dns_computer_name", "server_tree_name", "client_nb_computer_name", "client_dns_computer_name", "client_tree_name"),
    "zeek_notice": ("note", "msg", "sub", "src", "dst", "p", "src_orig", "p_orig", "actions", "suppress_for", "dropped"),
    "zeek_radius": ("username", "mac", "reply_msg", "result", "ttl", "connect_info", "framed_ip", "called_station_id", "calling_station_id"),
    "zeek_rdp": ("cookie", "result", "security_protocol", "client_name", "client_build", "desktop_width", "desktop_height", "requested_color_depth", "keyboard_layout", "client_product_id", "performance_flags", "requested_protocols", "selected_protocol"),
    "zeek_sip": ("trans_depth", "method", "uri", "date", "request_from", "request_to", "response_from", "response_to", "reply_to", "call_id", "seq", "subject", "request_path", "response_path", "user_agent", "status_code", "status_msg"),
    "zeek_smb_files": ("fuid", "file_name", "path", "name", "size", "action", "times_accessed", "times_modified", "times_created", "times_changed"),
    "zeek_smb_mapping": ("path", "service", "native_file_system", "share_type"),
    "zeek_smtp": ("trans_depth", "helo", "mailfrom", "rcptto", "date", "from", "to", "reply_to", "msg_id", "in_reply_to", "subject", "cc", "bcc", "message", "filename", "mime_type", "tls"),
    "zeek_snmp": ("version", "community", "get_requests", "get_bulk_requests", "get_responses", "set_requests", "display_string", "up_time", "oid"),
    "zeek_ssh": ("version", "auth_success", "auth_attempts", "direction", "client", "server", "cipher_alg", "host_key_alg", "mac_alg", "compression_alg", "kex_alg", "host_key", "key", "exchange"),
    "zeek_ssl": ("version", "cipher", "curve", "server_name", "resumed", "established", "cert_chain_fuids", "client_cert_chain_fuids", "subject", "issuer", "validation_status"),
    "zeek_weird": ("name", "addl", "notice", "peer"),
    "zeek_x509": ("id", "cert_chain_fuid", "certificate", "version", "serial", "subject", "issuer", "validity_not_before", "validity_not_after", "subject_country", "subject_org", "subject_common_name", "subject_alt_name", "issuer_country", "issuer_org", "issuer_common_name"),
    "zeek_capture_loss": ("ts", "ts_delta", "peer", "gaps", "acks", "percent_lost"),
    "zeek_stats": ("ts", "peer", "name", "value"),
    "zeek_telemetry": ("ts", "peer", "name", "value", "metrics"),
}

SURICATA_EVE_FIELDS = {
    "alert": ("action", "gid", "signature_id", "rev", "signature", "category", "severity", "metadata"),
    "anomaly": ("type", "event", "layer", "message"), "arp": ("type", "src_mac", "dst_mac", "operation", "src_ip", "dest_ip"),
    "bittorrent-dht": ("type", "transaction_id", "info_hash", "target", "nodes"), "dcerpc": ("type", "request", "response", "interface", "operation"),
    "dhcp": ("type", "id", "client_mac", "client_ip", "assigned_ip", "hostname", "lease_time"),
    "dns": ("type", "id", "rrname", "rrtype", "rrclass", "rcode", "query", "answers", "authorities", "additionals"),
    "doh2": ("type", "url", "http_method", "status", "hostname"), "files": ("filename", "magic", "md5", "sha1", "sha256", "state", "size", "stored"),
    "flow": ("start", "end", "age", "bytes_toserver", "bytes_toclient", "pkts_toserver", "pkts_toclient", "reason", "state", "alerted"),
    "frame": ("type", "time", "linktype", "length"), "ftp": ("command", "command_line", "completion_code", "reply"),
    "http": ("hostname", "url", "http_user_agent", "http_method", "protocol", "status", "content_type", "length"),
    "http2": ("hostname", "url", "http_method", "status", "protocol"), "ike": ("exchange_type", "initiator_spi", "responder_spi", "message_id"),
    "krb5": ("msg_type", "client", "server", "cname", "sname", "realm"), "ldap": ("message_type", "operation", "result", "base_dn"),
    "mdns": ("type", "id", "rrname", "rrtype", "answers"), "mqtt": ("type", "client_id", "topic", "message"),
    "nfs": ("version", "procedure", "filename", "status"), "pgsql": ("version", "command", "database", "user"),
    "pop3": ("command", "user", "reply"), "quic": ("version", "sni", "ja3"), "rdp": ("cookie", "version", "client_name"),
    "rfb": ("version", "client_protocol", "server_protocol"), "sip": ("method", "uri", "status", "call_id"),
    "smb": ("command", "status", "share", "filename"), "smtp": ("helo", "mail_from", "rcpt_to", "subject", "msg_id"),
    "snmp": ("version", "community", "get", "set", "oid"), "ssh": ("client", "server", "client_proto", "server_proto"),
    "stats": ("uptime", "capture", "decoder", "tcp", "udp", "flow"), "tftp": ("filename", "mode", "opcode"),
    "fileinfo": ("filename", "magic", "md5", "sha1", "sha256", "state", "size", "stored"),
    "netflow": ("version", "src_as", "dest_as", "in_bytes", "out_bytes", "in_pkts", "out_pkts", "start", "end"),
    "ntp": ("version", "mode", "stratum", "poll", "precision", "root_delay", "root_dispersion", "ref_id"),
    "dnp3": ("src", "dst", "function", "object", "ind", "ctl", "seq"),
    "enip": ("command", "length", "session", "status", "sender_context", "options"),
    "modbus": ("function", "unit", "length", "transaction_id", "protocol_id", "exception"),
    "drop": ("reason", "action", "direction", "rule", "verdict"),
    "metadata": ("flowints", "flowbits", "tx_id"),
    "http3": ("hostname", "url", "http_method", "status", "protocol"),
    "app-layer-events": ("event", "protocol", "tx_id"),
    "vlan": ("vlan_id", "pcp", "dei"),
    "tls": ("subject", "issuer", "serial", "fingerprint", "sni", "version", "notbefore", "notafter", "alpn", "ja3", "ja3s"),
    "websocket": ("type", "message", "opcode", "length"),
}
SURICATA_COMMON_FIELDS = ("timestamp", "flow_id", "in_iface", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "vlan", "app_proto", "community_id")
SURICATA_DUPLICATE_ENDPOINT_FIELDS = {"src_ip", "src_port", "dest_ip", "dest_port"}
SURICATA_HTTP_FIELD_ALIASES = {
    "hostname": "suricata_http_hostname",
    "url": "suricata_http_url",
    "http_method": "suricata_http_method",
    "http_user_agent": "suricata_http_user_agent",
    "status": "suricata_http_status",
    "protocol": "suricata_http_protocol",
}
SURICATA_HTTP_EVENT_TYPES = {"http", "http2", "http3", "doh2"}
SURICATA_DNS_EVENT_TYPES = {"dns", "mdns"}
SURICATA_DNS_REPEATED_FIELDS = {
    "queries": ("name", "type", "class"),
    "answers": ("rrname", "rrtype", "rrclass", "ttl", "rdata"),
    "authorities": ("rrname", "rrtype", "rrclass", "ttl", "rdata"),
    "additionals": ("rrname", "rrtype", "rrclass", "ttl", "rdata"),
}
SURICATA_DNS_REPEATED_LEGACY_COLUMNS = {
    f"suricata_{event_type}_{field}_json"
    for event_type, fields in (("dns", ("answers", "authorities", "additionals")), ("mdns", ("answers", "queries")))
    for field in fields
} | {
    f"suricata_{event_type}_{field}"
    for event_type, fields in (("dns", ("answers", "authorities", "additionals")), ("mdns", ("answers", "queries")))
    for field in fields
} | {"suricata_dns_queries_json", "suricata_dns_query"}
SURICATA_HTTP_LEGACY_COLUMNS = {
    f"suricata_{event_type}_{field}"
    for event_type in SURICATA_HTTP_EVENT_TYPES
    for field in SURICATA_HTTP_FIELD_ALIASES
    if f"suricata_{event_type}_{field}" != SURICATA_HTTP_FIELD_ALIASES[field]
} | {
    "suricata_http_http_method", "suricata_http_http_user_agent",
}
SURICATA_REMOVED_DUPLICATE_COLUMNS = {
    f"suricata_{field}" for field in SURICATA_DUPLICATE_ENDPOINT_FIELDS
} | SURICATA_HTTP_LEGACY_COLUMNS
SURICATA_REMOVED_DUPLICATE_COLUMNS |= {
    name for name in SURICATA_DNS_REPEATED_LEGACY_COLUMNS
} | {
    f"suricata_mdns_{field}"
    for field in SURICATA_EVE_FIELDS["mdns"]
}
GENERIC_FLOW_COUNTER_COLUMNS = {"orig_bytes", "resp_bytes", "orig_packets", "resp_packets"}
TERMINAL_REPLACED_COLUMNS = {
    "terminal_command_line", "terminal_commands_json",
    "terminal_cast_header_timestamp",
}
CSV_REPLACED_JSON_COLUMNS = {"suricata_stats_detect_engines_json"}
CSV_REMOVED_REDUNDANT_COLUMNS = (
    SURICATA_REMOVED_DUPLICATE_COLUMNS
    | GENERIC_FLOW_COUNTER_COLUMNS
    | TERMINAL_REPLACED_COLUMNS
    | CSV_REPLACED_JSON_COLUMNS
    | ZEEK_SHARED_IDENTITY_COLUMNS
    | HOST_REMOVED_COLUMNS
    | SENSOR_PACKET_REMOVED_COLUMNS
    | BACKGROUND_TELEMETRY_REMOVED_COLUMNS
    | AUDIT_ONLY_REMOVED_COLUMNS
    | APT_TOOL_DUPLICATE_COLUMNS
    | ZEEK_ENDPOINT_PRESENCE_FEATURES
)
SURICATA_STATS_ENGINE_FIELDS = ("id", "last_reload", "rules_loaded", "rules_failed", "rules_skipped")


def _join_scalar_values(values: list[Any]) -> str:
    def escape(value: Any) -> str:
        return str(value).replace("\\", "\\\\").replace(";", "\\;")

    return ";".join("" if value is None else escape(value) for value in values)


def _flatten_suricata_dns_payload(payload: dict[str, Any], source_values: dict[str, Any]) -> None:
    for key, value in sorted(payload.items(), key=lambda pair: str(pair[0])):
        token = _column_token(key)
        if token == "flags" and isinstance(value, list) and all(
            not isinstance(item, (dict, list)) for item in value
        ):
            _store_flat_value("suricata_dns_flags", _join_scalar_values(value), source_values)
            continue
        if token == "query":
            _store_flat_value("suricata_dns_query_name", value, source_values)
            continue
        if token in SURICATA_DNS_REPEATED_FIELDS and isinstance(value, list):
            if value and all(isinstance(item, dict) for item in value):
                section = {"queries": "query", "answers": "answer", "authorities": "authority", "additionals": "additional"}[token]
                fields = sorted({str(field) for item in value for field in item})
                for input_field in fields:
                    field = ({"rrname": "name", "rrtype": "type", "rrclass": "class"}.get(input_field, input_field)
                             if token == "queries" else input_field)
                    column = f"suricata_dns_{section}_{_column_token(field)}"
                    items = [item.get(input_field) for item in value]
                    if any(isinstance(item, (dict, list)) for item in items if item is not None):
                        raise ValueError(
                            f"unsupported nested Suricata DNS value at {token}.{input_field}; "
                            "refusing to serialize it into a CSV cell"
                        )
                    if any(item not in (None, "") for item in items):
                        _store_flat_value(column, _join_scalar_values(items), source_values)
                continue
            if value and all(not isinstance(item, (dict, list)) for item in value):
                _store_flat_value(f"suricata_dns_{token[:-1]}_value", _join_scalar_values(value), source_values)
                continue
            if not value:
                continue
            raise ValueError(f"unsupported nested Suricata DNS list at {token!r}; refusing to serialize objects into a CSV cell")
        target = f"suricata_dns_{token}"
        _flatten_value(target, value, source_values)


def _flatten_suricata_stats_payload(payload: dict[str, Any], source_values: dict[str, Any]) -> None:
    stats = dict(payload)
    detect = stats.get("detect")
    engines = None
    if isinstance(detect, dict) and "engines" in detect:
        detect = dict(detect)
        engines = detect.pop("engines")
        stats["detect"] = detect
    _flatten_value("suricata_stats", stats, source_values)
    if engines is None:
        return
    if not isinstance(engines, list) or any(not isinstance(item, dict) for item in engines):
        raise ValueError("Suricata stats.detect.engines must be a list of objects")
    fields = sorted({str(key) for item in engines for key in item})
    for field in fields:
        values = [item.get(field) for item in engines]
        if any(isinstance(value, (dict, list)) for value in values if value is not None):
            raise ValueError(f"unsupported nested Suricata engine field {field!r}; refusing JSON cell")
        target = f"suricata_stats_detect_engine_{_column_token(field)}"
        _store_flat_value(target, _join_scalar_values(values), source_values)

ZEEK_LOG_TO_FAMILY = {f"{source[5:]}.log": source for source in GENERATABLE_ZEEK_FAMILIES}

IGNORED_SUFFIXES = {".ogv", ".webm", ".mp4"}
MAX_INLINE_RAW_BYTES = 10_000_000
MAX_EVENTS_PER_SORT_RUN = 20_000
PCAP_TOOL_TIMEOUT_SECONDS = int(os.environ.get("EXPERIMENT3_PCAP_TIMEOUT_SECONDS", "3600"))
_RAW_LINE_CACHE: dict[Path, list[str]] = {}
STALE_COMBINED_OUTPUTS = (
    "p050_experiment3_combined_events.jsonl",
    "p050_experiment3_combined_events.csv",
    "p050_experiment3_participant_metadata.csv",
)


def temporary_work_directory(prefix: str) -> tempfile.TemporaryDirectory[str]:
    DATASET_OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix=prefix, dir=DATASET_OUTPUT_ROOT)


def participant_output_dir(participant: str) -> Path:
    return DATASET_OUTPUT_ROOT / participant


def participant_csv_path(participant: str) -> Path:
    return participant_output_dir(participant) / f"p050_{participant}_experiment3_events.csv"


def participant_metadata_path(participant: str) -> Path:
    return participant_output_dir(participant) / f"p050_{participant}_participant_metadata.csv"


def participant_jsonl_path(participant: str) -> Path:
    return participant_output_dir(participant) / f"p050_{participant}_experiment3_events.jsonl"


def iso_epoch(value: float | int | str | None) -> str | None:
    if value in (None, ""):
        return None
    try:
        if isinstance(value, str):
            try:
                numeric = float(value)
            except ValueError:
                iso_value = value.replace("Z", "+00:00")
                iso_value = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", iso_value)
                parsed = datetime.fromisoformat(iso_value)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            value = numeric
        return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError):
        return None


def stable_id(*parts: Any) -> str:
    raw = "|".join(str(part) for part in parts)
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:24]


def canonical_event_id(event: dict[str, Any]) -> str:
    return stable_id(
        "p050-event", event.get("participant_id"), event.get("scenario_name"),
        event.get("source_type"), event.get("source_file"), event.get("source_row"),
        event.get("pcap_source_file"), event.get("event_type"), event.get("timestamp"),
        event.get("source_id"), event.get("session_id"), event.get("command"),
        event.get("host"), event.get("summary"), event.get("stable_ids"),
    )


def executable(name: str) -> str | None:
    configured = os.environ.get(f"EXPERIMENT3_{name.upper()}")
    if configured:
        return configured
    found = shutil.which(name)
    if found:
        return found
    fallbacks = {"zeek": "/opt/zeek/bin/zeek", "suricata": "/usr/bin/suricata", "suricata-update": "/usr/bin/suricata-update"}
    fallback = fallbacks.get(name)
    return fallback if fallback and Path(fallback).is_file() else None


def tool_status(name: str) -> dict[str, Any]:
    path = executable(name)
    result: dict[str, Any] = {"tool": name, "available": bool(path), "path": path, "version": None}
    if not path:
        result["status"] = "unavailable"
        result["message"] = f"{name} was not found on PATH or EXPERIMENT3_{name.upper()}."
        return result
    try:
        completed = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15, check=False)
        result["version"] = (completed.stdout or completed.stderr).strip().splitlines()[0][:300]
        result["status"] = "available"
    except (OSError, subprocess.SubprocessError) as exc:
        result["status"] = "error"
        result["message"] = str(exc)
    return result


def suricata_rules_metadata() -> dict[str, Any]:
    default_rules = Path.home() / ".local" / "share" / "watcher-agent" / "suricata-rules" / "suricata.rules"
    rules_path = os.environ.get("EXPERIMENT3_SURICATA_RULES", str(default_rules))
    config_path = os.environ.get("EXPERIMENT3_SURICATA_CONFIG", "/etc/suricata/suricata.yaml")
    result: dict[str, Any] = {
        "source": "ET Open (suricata-update default source; closest reproducible choice, not verified as P025's original feed)",
        "path": rules_path,
        "config_path": config_path,
        "available": False,
        "sha256": None,
        "loaded_rule_count": None,
        "engine_version": tool_status("suricata").get("version"),
        "eve_configuration": suricata_eve_configuration(config_path),
    }
    rules_file = Path(rules_path)
    if not rules_file.is_file():
        result["status"] = "rules_missing"
        result["message"] = "Run suricata-update explicitly in WSL before building; no Suricata PCAP alerts will be generated without rules."
        return result
    digest = hashlib.sha256()
    with rules_file.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    result["sha256"] = digest.hexdigest()
    with rules_file.open("r", encoding="utf-8", errors="replace") as file:
        lines = file.readlines()
    result["rule_line_count"] = sum(1 for line in lines if line.lstrip().startswith(("alert ", "pass ", "drop ", "reject ", "rejectsrc ", "rejectdst ", "rejectboth ")) or line.lstrip().startswith(("# alert ", "# pass ", "# drop ", "# reject ", "# rejectsrc ", "# rejectdst ", "# rejectboth ")))
    result["loaded_rule_count"] = sum(1 for line in lines if re.match(r"^(?:alert|pass|drop|reject|rejectsrc|rejectdst|rejectboth)\s", line))
    try:
        result["rules_file_mtime_utc"] = datetime.fromtimestamp(rules_file.stat().st_mtime, timezone.utc).isoformat().replace("+00:00", "Z")
    except OSError:
        pass
    result["available"] = True
    result["status"] = "available"
    updater = executable("suricata-update")
    if updater:
        result["updater_path"] = updater
        try:
            completed = subprocess.run([updater, "--version"], capture_output=True, text=True, timeout=15, check=False)
            result["suricata_update_version"] = (completed.stdout or completed.stderr).strip().splitlines()[0][:300]
        except (OSError, subprocess.SubprocessError) as exc:
            result["suricata_update_version_error"] = str(exc)
    else:
        result["suricata_update_status"] = "unavailable"
    suricata = executable("suricata")
    if suricata and Path(config_path).is_file():
        with temporary_work_directory("experiment3-suricata-validation-") as temp:
            command = [suricata, "-T", "-c", config_path, "-S", rules_path, "-l", temp]
            try:
                completed = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
                output = (completed.stdout or "") + "\n" + (completed.stderr or "")
                result["validation"] = "passed" if completed.returncode == 0 else "failed"
                result["validation_returncode"] = completed.returncode
                result["validation_command"] = command
                result["validation_output_tail"] = output[-1500:]
            except (OSError, subprocess.SubprocessError) as exc:
                result["validation"] = "error"
                result["validation_error"] = str(exc)
    else:
        result["validation"] = "not_run_missing_config_or_engine"
    return result


def suricata_eve_configuration(config_path: str) -> dict[str, Any]:
    path = Path(config_path)
    if not path.is_file():
        return {"status": "unavailable_config_missing", "config_path": config_path}
    try:
        import yaml
        config = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace")) or {}
    except (OSError, ValueError, ImportError) as exc:
        return {"status": "error", "config_path": config_path, "error": str(exc)}
    outputs = config.get("outputs") if isinstance(config, dict) else None
    eve = next((item.get("eve-log") for item in outputs or [] if isinstance(item, dict) and isinstance(item.get("eve-log"), dict)), None)
    if eve is None:
        return {"status": "not_configured", "config_path": config_path, "enabled": False, "event_types": []}
    event_types = []
    for item in eve.get("types", []) or []:
        if isinstance(item, dict):
            event_types.extend(str(name) for name in item)
        elif isinstance(item, str):
            event_types.append(item)
    enabled = bool(eve.get("enabled", False))
    return {
        "status": "enabled" if enabled else "disabled",
        "config_path": config_path,
        "enabled": enabled,
        "event_types": sorted(set(event_types)),
    }


def prepare_et_open_rules() -> dict[str, Any]:
    updater = executable("suricata-update")
    if not updater:
        raise RuntimeError("suricata-update is unavailable; run this command from WSL where Suricata is installed.")
    default_rules = Path.home() / ".local" / "share" / "watcher-agent" / "suricata-rules"
    output_dir = Path(os.environ.get("EXPERIMENT3_SURICATA_RULES_DIR", str(default_rules)))
    output_dir.mkdir(parents=True, exist_ok=True)
    command = [updater, "update", "--output", str(output_dir), "--no-reload"]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=600, check=False)
    result = {"command": command, "returncode": completed.returncode, "rules_path": str(output_dir / "suricata.rules"), "retrieved_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "source": "ET Open (suricata-update default source)", "stdout": completed.stdout[-3000:], "stderr": completed.stderr[-3000:]}
    if completed.returncode:
        raise RuntimeError(json.dumps(result, indent=2))
    return result


def _json_cell(value: Any) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    return str(value)


def _first_value(*values: Any) -> Any:
    return next((value for value in values if value is not None and value != ""), None)


def _source_path_label(path: Path) -> str:
    try:
        return str(path.relative_to(DATA_ROOT)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


def _base_event_csv_row(event: dict[str, Any]) -> dict[str, Any]:
    features = event.get("features") if isinstance(event.get("features"), dict) else {}
    source_fields = event.get("source_specific_fields")
    source_record = source_fields if isinstance(source_fields, dict) else {}
    source_type = str(event.get("source_type") or "")
    row = {
        "event_id": event.get("event_id"),
        "participant_id": event.get("participant_id"),
        "scenario_name": event.get("scenario_name"),
        "timestamp_utc": event.get("timestamp"),
        "source_type": event.get("source_type"),
        "source_file": event.get("source_file"),
        "source_host": event.get("host") or source_record.get("host") or source_record.get("hostname"),
        "src_ip": event.get("src_ip") or source_record.get("id.orig_h") or source_record.get("src_ip"),
        "src_port": event.get("src_port") or source_record.get("id.orig_p") or source_record.get("src_port"),
        "dest_ip": event.get("dst_ip") or source_record.get("id.resp_h") or source_record.get("dest_ip"),
        "dest_port": event.get("dst_port") or source_record.get("id.resp_p") or source_record.get("dest_port"),
        "user": event.get("user") or event.get("username") or source_record.get("user") or source_record.get("username"),
        "action_category": event.get("action_category"),
        "action_name": event.get("action_name"),
        "tool": event.get("tool"),
        "result": event.get("result"),
        "command": event.get("command"),
        "typed_text": event.get("typed_text"),
        "arguments": features.get("arguments"),
        "working_dir": event.get("working_dir"),
        "process_id": features.get("process_id") or event.get("process_id") or source_record.get("process_id"),
        "attack_phase": features.get("attack_phase"),
        "mitre_tactic": features.get("mitre_tactic"),
        "mitre_technique": features.get("mitre_technique"),
        "detection_source": features.get("detection_source") or source_record.get("detection_source") or ("suricata" if source_type.startswith("suricata") else None),
        "project_id": event.get("project_id", "P050"),
        "source_origin": event.get("source_origin"),
        "extraction_method": event.get("extraction_method"),
        "source_row": event.get("source_row"),
        "pcap_source_file": event.get("pcap_source_file"),
        "stable_record_id": event.get("stable_record_id"),
        "event_type": event.get("event_type") or source_record.get("event_type"),
        "application": event.get("application") or source_record.get("application"),
        "window_title": event.get("window_title") or source_record.get("window_title"),
        "service": source_record.get("service") or source_record.get("service_name"),
        "connection_history": source_record.get("history"),
        "duration_seconds": source_record.get("duration"),
        "missed_bytes": source_record.get("missed_bytes"),
        "transaction_id": _first_value(source_record.get("tx_id"), source_record.get("trans_depth")),
    }
    if source_type.startswith("zeek_"):
        row.update(
            {
                "zeek_event_type": event.get("event_type") or source_record.get("event_type"),
                "zeek_timestamp_utc": event.get("timestamp"),
                "zeek_event_id": event.get("event_id"),
                "zeek_source_file": event.get("source_file"),
                "zeek_source_row": event.get("source_row"),
                "zeek_source_id": event.get("source_id"),
                "zeek_source_origin": event.get("source_origin"),
                "zeek_extraction_method": event.get("extraction_method"),
                "zeek_available_fields_json": _json_cell(event.get("available_fields")),
                "zeek_missing_fields_json": _json_cell(event.get("missing_fields")),
                "zeek_transaction_id": _first_value(source_record.get("trans_depth"), source_record.get("trans_id")),
            }
        )
    elif source_type == "suricata_event":
        row.update(
            {
                "suricata_event_type": event.get("event_type") or source_record.get("event_type"),
                "suricata_timestamp_utc": event.get("timestamp"),
                "suricata_event_id": event.get("event_id"),
                "suricata_source_file": event.get("source_file"),
                "suricata_source_row": event.get("source_row"),
                "suricata_source_id": event.get("source_id"),
                "suricata_source_origin": event.get("source_origin"),
                "suricata_extraction_method": event.get("extraction_method"),
                "suricata_available_fields_json": _json_cell(event.get("available_fields")),
                "suricata_missing_fields_json": _json_cell(event.get("missing_fields")),
                "suricata_transaction_id": source_record.get("tx_id"),
            }
        )
    return {key: row.get(key, "") for key in CSV_COLUMNS}


SOURCE_AVAILABILITY_COLUMNS = {
    "host": "host_availability",
    "zeek": "zeek_availability",
    "suricata": "suricata_availability",
    "uat": "uat_availability",
    "terminal_recording": "terminal_availability",
    "background_telemetry": "background_telemetry_availability",
    "apt_repo": "apt_repo_availability",
    "hacktools": "hacktools_availability",
    "sensor_packet": "sensor_packet_availability",
}
EVENT_TOP_LEVEL_FIELDS = {
    "event_id", "participant_id", "scenario_name", "timestamp", "timestamp_epoch", "source_id", "source_type",
    "project_id", "parser", "role", "host", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "username", "user",
    "uid", "event_type", "summary", "features", "stable_ids", "available_fields", "missing_fields", "source_file",
    "application", "window_title", "tool", "action_category", "action_name", "command", "typed_text", "working_dir",
    "source_origin", "extraction_method", "source_row", "pcap_source_file", "stable_record_id", "source_specific_fields",
    "raw_record", "flow_id", "community_id", "process_id", "result", "arguments", "attack_phase", "mitre_tactic",
    "mitre_technique", "alert_type", "alert_severity", "detection_source", "http_method", "url", "user_agent",
    "http_status", "service", "history", "duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
    "missed_bytes", "signature_id", "revision", "category", "action", "tx_id", "trans_depth",
}


def _column_token(value: Any) -> str:
    token = re.sub(r"[^0-9A-Za-z]+", "_", str(value)).strip("_").lower()
    return token or "value"


def _is_removed_csv_column(name: str) -> bool:
    return (
        name in CSV_REMOVED_REDUNDANT_COLUMNS
        or name.startswith(SENSOR_PACKET_REMOVED_PREFIXES)
        or name.startswith(BACKGROUND_TELEMETRY_REMOVED_PREFIXES)
    )


def _flatten_value(prefix: str, value: Any, output: dict[str, Any]) -> None:
    if isinstance(value, dict):
        if not value:
            _store_flat_value(f"{prefix}_json", "{}", output)
            return
        for key in sorted(value, key=str):
            _flatten_value(f"{prefix}_{_column_token(key)}", value[key], output)
    elif isinstance(value, list):
        _store_flat_value(f"{prefix}_json", _json_cell(value), output)
    else:
        _store_flat_value(prefix, "" if value is None else value, output)


def _store_flat_value(name: str, value: Any, output: dict[str, Any]) -> None:
    if name in output and output[name] != value:
        raise ValueError(f"flattened CSV field collision at {name!r}")
    output[name] = value


def _feature_counterpart_candidates(feature_name: str) -> tuple[str, ...]:
    candidates: tuple[str, ...] = ()
    if feature_name.startswith(SURICATA_FEATURE_PREFIX):
        suffix = feature_name.removeprefix(SURICATA_FEATURE_PREFIX)
        aliases = {
            "protocol": "suricata_proto", "app_proto": "suricata_app_proto",
            "flow_id": "suricata_flow_id", "community_id": "suricata_community_id",
            "http_method": "suricata_http_method", "url": "suricata_http_url",
            "user_agent": "suricata_http_user_agent", "http_status": "suricata_http_status",
            "alert_type": "suricata_alert_signature", "alert_signature_id": "suricata_alert_signature_id",
            "alert_category": "suricata_alert_category", "alert_action": "suricata_alert_action",
            "alert_revision": "suricata_alert_rev", "alert_severity": "suricata_alert_severity",
        }
        candidates = (aliases.get(suffix, f"suricata_{suffix}"), f"suricata_{suffix}", suffix)
    elif feature_name.startswith(ZEEK_FEATURE_PREFIX) and feature_name not in ZEEK_DERIVED_FEATURES:
        for family in sorted(SUPPORTED_ZEEK_FAMILIES, key=len, reverse=True):
            prefix = f"feature_{family}_"
            if feature_name.startswith(prefix):
                suffix = feature_name.removeprefix(prefix)
                shared_targets = {
                    "ts": "timestamp_epoch", "uid": "zeek_uid",
                    "id_orig_h": "src_ip", "id_orig_p": "src_port",
                    "id_resp_h": "dest_ip", "id_resp_p": "dest_port",
                }
                if suffix in shared_targets:
                    candidates = (shared_targets[suffix],)
                    break
                aliases = {
                    "protocol": "proto", "application_protocol": "service", "zeek_uid": "uid",
                    "http_method": "method", "url": "uri", "http_status": "status_code",
                }
                candidates = (
                    f"{family}_{aliases.get(suffix, suffix)}",
                    f"{family}_features_{suffix}",
                )
                break
    elif feature_name.startswith(HOST_FEATURE_PREFIXES):
        prefix = next(prefix for prefix in HOST_FEATURE_PREFIXES if feature_name.startswith(prefix))
        family = prefix.removeprefix("feature_").removesuffix("_")
        suffix = feature_name.removeprefix(prefix)
        if suffix in HOST_DROPPED_FEATURE_FIELDS:
            candidates = ()
        elif suffix in HOST_SHARED_FEATURE_FIELDS:
            candidates = (f"host_features_{suffix}",)
        elif family == "host_syslog" and suffix == "message":
            candidates = ("host_syslog_message",)
    elif feature_name.startswith("feature_sensor_packet_"):
        suffix = feature_name.removeprefix("feature_sensor_packet_")
        if suffix == "message":
            candidates = ("event_type",)
    elif feature_name == "feature_background_telemetry_message":
        candidates = ("background_telemetry_message",)
    else:
        for family in ("apt_repo", "hacktools"):
            prefix = f"feature_{family}_"
            if feature_name.startswith(prefix):
                suffix = feature_name.removeprefix(prefix)
                aliases = {"method": "http_method", "uri": "url", "status_code": "http_status"}
                if suffix in aliases:
                    candidates = (f"{family}_{aliases[suffix]}",)
                break
    return candidates


def _feature_source_counterpart(
    feature_name: str,
    source_values: dict[str, Any],
    event_values: dict[str, Any],
) -> str | None:
    candidates = _feature_counterpart_candidates(feature_name)
    for candidate in candidates:
        if candidate in source_values:
            return candidate
        if candidate in event_values and event_values[candidate] not in (None, ""):
            return candidate
    return None


def _namespaced_alias_targets(source_type: str) -> dict[str, str]:
    if source_type == "suricata_event":
        return {
            "protocol": "suricata_proto", "application_protocol": "suricata_app_proto",
            "flow_id": "suricata_flow_id", "community_id": "suricata_community_id",
            "http_method": "suricata_http_method", "url": "suricata_http_url",
            "user_agent": "suricata_http_user_agent", "http_status": "suricata_http_status",
            "alert_type": "suricata_alert_signature", "alert_signature_id": "suricata_alert_signature_id",
            "alert_category": "suricata_alert_category", "alert_action": "suricata_alert_action",
            "alert_revision": "suricata_alert_rev", "alert_severity": "suricata_alert_severity",
        }
    if source_type.startswith("zeek_"):
        family = source_type
        return {
            "protocol": f"{family}_proto", "application_protocol": f"{family}_service",
            "flow_id": f"{family}_flow_id", "community_id": f"{family}_community_id",
            "zeek_uid": "zeek_uid", "http_method": f"{family}_method",
            "url": f"{family}_uri", "user_agent": f"{family}_user_agent",
            "http_status": f"{family}_status_code",
            "alert_type": f"{family}_alert_signature", "alert_signature_id": f"{family}_alert_signature_id",
            "alert_category": f"{family}_alert_category", "alert_action": f"{family}_alert_action",
            "alert_revision": f"{family}_alert_revision", "alert_severity": f"{family}_alert_severity",
        }
    namespace = "terminal" if source_type == "terminal_recording" else source_type
    return {alias: f"{namespace}_{alias}" for alias in CSV_GENERIC_ALIAS_COLUMNS}


def _suricata_http_value(source_fields: dict[str, Any], *keys: str) -> Any:
    values = []
    for event_type in SURICATA_HTTP_EVENT_TYPES:
        payload = source_fields.get(event_type)
        if not isinstance(payload, dict):
            continue
        for key in keys:
            value = payload.get(key)
            if value not in (None, "", [], {}):
                values.append(value)
                break
    if values and any(value != values[0] for value in values[1:]):
        raise ValueError(f"conflicting Suricata HTTP-family values for fields {keys!r}")
    return values[0] if values else None


def _promote_source_aliases(
    event: dict[str, Any],
    source_type: str,
    source_fields: dict[str, Any],
    source_values: dict[str, Any],
) -> None:
    features = event.get("features") if isinstance(event.get("features"), dict) else {}
    alert = source_fields.get("alert") if isinstance(source_fields.get("alert"), dict) else {}
    flow = source_fields.get("flow") if isinstance(source_fields.get("flow"), dict) else {}
    raw_alias_values = {
        "protocol": _first_value(features.get("protocol"), features.get("proto"), event.get("protocol"), source_fields.get("proto"), source_fields.get("protocol")),
        "application_protocol": _first_value(source_fields.get("service"), source_fields.get("app_proto"), flow.get("app_proto")),
        "flow_id": _first_value(event.get("flow_id"), source_fields.get("flow_id")),
        "community_id": _first_value(event.get("community_id"), source_fields.get("community_id")),
        "zeek_uid": _first_value(event.get("uid"), source_fields.get("uid")) if source_type.startswith("zeek_") else None,
        "http_method": _first_value(features.get("http_method"), features.get("method"), event.get("http_method"), _suricata_http_value(source_fields, "http_method", "method"), source_fields.get("method")),
        "url": _first_value(features.get("url"), features.get("uri"), event.get("url"), _suricata_http_value(source_fields, "url", "http"), source_fields.get("uri")),
        "user_agent": _first_value(features.get("user_agent"), event.get("user_agent"), _suricata_http_value(source_fields, "http_user_agent", "user_agent"), source_fields.get("user_agent")),
        "http_status": _first_value(features.get("http_status"), features.get("status_code"), event.get("http_status"), _suricata_http_value(source_fields, "status", "status_code"), source_fields.get("status_code")),
        "alert_type": _first_value(features.get("alert_type"), event.get("alert_type"), alert.get("signature"), source_fields.get("alert_type")),
        "alert_signature_id": _first_value(alert.get("signature_id"), source_fields.get("signature_id")),
        "alert_category": _first_value(alert.get("category"), source_fields.get("category")),
        "alert_action": _first_value(alert.get("action"), source_fields.get("action")),
        "alert_revision": _first_value(alert.get("rev"), alert.get("revision"), source_fields.get("revision")),
        "alert_severity": _first_value(features.get("alert_severity"), event.get("alert_severity"), alert.get("severity"), source_fields.get("alert_severity")),
    }
    targets = _namespaced_alias_targets(source_type)
    for alias, value in raw_alias_values.items():
        if value in (None, ""):
            continue
        target = targets[alias]
        existing = source_values.get(target)
        if existing not in (None, ""):
            if existing != value and not (
                alias == "protocol" and str(existing).casefold() == str(value).casefold()
            ):
                raise ValueError(
                    f"source-prefixed field {target!r} conflicts with generic alias {alias!r}; "
                    "refusing to discard a differing value"
                )
            continue
        _store_flat_value(target, value, source_values)
    if source_type == "suricata_event":
        for field in ("hostname", "protocol"):
            value = _suricata_http_value(source_fields, field)
            if value in (None, ""):
                continue
            target = SURICATA_HTTP_FIELD_ALIASES[field]
            existing = source_values.get(target)
            if existing not in (None, "") and existing != value:
                raise ValueError(f"conflicting Suricata HTTP-family value for {field!r}")
            _store_flat_value(target, value, source_values)


def _stable_id_target(source_type: str, key: Any) -> str:
    token = _column_token(key)
    if source_type == "suricata_event":
        return {
            "dst_ip": "suricata_dest_ip", "dst_port": "suricata_dest_port",
            "src_ip": "suricata_src_ip", "src_port": "suricata_src_port",
        }.get(token, f"suricata_{token}")
    if source_type.startswith("zeek_"):
        return {
            "uid": "zeek_uid",
        }.get(token, f"{source_type}_{token}")
    namespace = "terminal" if source_type == "terminal_recording" else source_type
    return f"{namespace}_{token}"


def _flatten_event_data(event: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    source_type = _column_token(event.get("source_type") or "unknown")
    source_namespace = "terminal" if source_type == "terminal_recording" else source_type
    source_fields = event.get("source_specific_fields")
    source_fields = source_fields if isinstance(source_fields, dict) else {}
    source_values: dict[str, Any] = {}
    derived_values: dict[str, Any] = {}

    if source_type == "suricata_event":
        for key, value in sorted(source_fields.items(), key=lambda pair: str(pair[0])):
            token = _column_token(key)
            if token == "event_type":
                continue
            if token in SURICATA_DUPLICATE_ENDPOINT_FIELDS:
                continue
            if token in SURICATA_HTTP_EVENT_TYPES and isinstance(value, dict):
                retained = {
                    field: item for field, item in value.items()
                    if field not in SURICATA_HTTP_FIELD_ALIASES
                }
                if retained:
                    _flatten_value(f"suricata_{token}", retained, source_values)
                continue
            if token in SURICATA_DNS_EVENT_TYPES and isinstance(value, dict):
                _flatten_suricata_dns_payload(value, source_values)
                continue
            if token == "stats" and isinstance(value, dict):
                _flatten_suricata_stats_payload(value, source_values)
                continue
            namespace = f"suricata_{token}" if isinstance(value, dict) and token in SURICATA_EVE_FIELDS else "suricata"
            _flatten_value(f"{namespace}_{token}" if namespace == "suricata" else namespace, value, source_values)
    else:
        for key, value in sorted(source_fields.items(), key=lambda pair: str(pair[0])):
            if source_type == "sensor_packet" and key in {
                "normalized_features", "raw_file", "raw_line_number", "inline_record",
            }:
                continue
            if source_type in {"apt_repo", "hacktools"} and key == "raw_line":
                continue
            if source_type == "terminal_recording" and key == "command_line":
                if value != event.get("source_row"):
                    raise ValueError(
                        "terminal command_line source field differs from its source_row provenance"
                    )
                continue
            if source_type == "terminal_recording" and key == "commands":
                if event.get("event_type") != "terminal_session" or not isinstance(value, list):
                    raise ValueError("terminal commands array is only valid on a session record")
                continue
            if source_type == "background_telemetry":
                if key in {"host", "hostname", "timestamp", "inline_record", "raw_file", "raw_line_number"}:
                    continue
                if key == "normalized_features":
                    if isinstance(value, dict) and value.get("message") not in (None, ""):
                        _store_flat_value("background_telemetry_message", value["message"], source_values)
                    continue
            if source_type in HOST_SOURCE_TYPES and key == "summary":
                continue
            if source_type == "host_crontab" and key == "schedule":
                _store_flat_value("host_crontab_schedule", value, source_values)
                continue
            if source_type in HOST_SOURCE_TYPES and key == "features" and isinstance(value, dict):
                for feature, feature_value in sorted(value.items()):
                    token = _column_token(feature)
                    if token in HOST_DROPPED_FEATURE_FIELDS:
                        continue
                    if token in HOST_SHARED_FEATURE_FIELDS:
                        target = f"host_features_{token}"
                    elif source_type == "host_syslog" and token == "message":
                        target = "host_syslog_message"
                    else:
                        target = f"{source_namespace}_features_{token}"
                    _flatten_value(target, feature_value, source_values)
                continue
            if source_type == "terminal_recording" and key == "cast_header" and isinstance(value, dict):
                # The session event timestamp already carries the cast start time.
                value = {field: item for field, item in value.items() if field != "timestamp"}
            if source_type.startswith("zeek_") and _column_token(key) in ZEEK_SHARED_IDENTITY_FIELDS:
                continue
            _flatten_value(f"{source_namespace}_{_column_token(key)}", value, source_values)

    if source_type.startswith("zeek_"):
        for key, target in (("uid", "zeek_uid"), ("community_id", f"{source_type}_community_id")):
            value = event.get(key) or source_fields.get(key)
            if value not in (None, ""):
                _store_flat_value(target, value, source_values)
    elif source_type == "suricata_event":
        for key, target in (
            ("src_ip", "suricata_src_ip"), ("src_port", "suricata_src_port"),
            ("dst_ip", "suricata_dest_ip"), ("dst_port", "suricata_dest_port"),
            ("flow_id", "suricata_flow_id"), ("community_id", "suricata_community_id"),
        ):
            if key in {"src_ip", "src_port", "dst_ip", "dst_port"}:
                continue
            value = event.get(key)
            if value not in (None, ""):
                _store_flat_value(target, value, source_values)
    _promote_source_aliases(event, source_type, source_fields, source_values)

    features = event.get("features")
    if isinstance(features, dict):
        event_values = _base_event_csv_row(event)
        event_values["timestamp_epoch"] = event.get("timestamp_epoch")
        for key, value in sorted(features.items(), key=lambda pair: str(pair[0])):
            if source_type == "host_crontab" and key == "schedule":
                continue
            if source_type == "zeek_analyzer" and key in {
                "cause", "analyzer_kind", "analyzer_name", "failure_reason",
            }:
                _store_flat_value(f"zeek_analyzer_{_column_token(key)}", value, source_values)
                continue
            if source_type in HOST_SOURCE_TYPES and _column_token(key) in HOST_DROPPED_FEATURE_FIELDS:
                continue
            if (
                source_type == "suricata_event"
                and key in SURICATA_EVE_FIELDS
                and isinstance(value, dict)
            ):
                source_payload = source_fields.get(key)
                if source_payload is not None and source_payload != value:
                    raise ValueError(
                        f"Suricata {key} feature mirror conflicts with its source record"
                    )
                if key in SURICATA_DNS_EVENT_TYPES:
                    _flatten_suricata_dns_payload(value, source_values)
                elif key in SURICATA_HTTP_EVENT_TYPES:
                    for field, item in value.items():
                        target = SURICATA_HTTP_FIELD_ALIASES.get(
                            _column_token(field), f"suricata_{key}_{_column_token(field)}"
                        )
                        _flatten_value(target, item, source_values)
                elif source_payload is None:
                    _flatten_value(f"suricata_{key}", value, source_values)
                continue
            feature_prefix = f"feature_{source_type}_{_column_token(key)}"
            if feature_prefix in CSV_REMOVED_REDUNDANT_COLUMNS:
                continue
            feature_values: dict[str, Any] = {}
            _flatten_value(feature_prefix, value, feature_values)
            for feature_name, feature_value in feature_values.items():
                counterpart = _feature_source_counterpart(
                    feature_name, source_values, event_values
                )
                if counterpart is not None:
                    source_value = source_values.get(counterpart, event_values.get(counterpart))
                    if source_value != feature_value:
                        raise ValueError(
                            f"Suricata feature {feature_name!r} conflicts with retained "
                            f"CSV field {counterpart!r}; refusing to discard a differing value"
                        )
                    continue
                if source_type.startswith("zeek_") and feature_name.startswith(
                    f"feature_{source_type}_"
                ):
                    suffix = feature_name.removeprefix(f"feature_{source_type}_")
                    shared_targets = {
                        "ts": "timestamp_epoch", "uid": "zeek_uid",
                        "id_orig_h": "src_ip", "id_orig_p": "src_port",
                        "id_resp_h": "dest_ip", "id_resp_p": "dest_port",
                    }
                    target = shared_targets.get(suffix)
                    if target is not None:
                        retained = source_values.get(target, event_values.get(target))
                        if retained not in (None, "") and retained != feature_value:
                            raise ValueError(
                                f"Zeek feature {feature_name!r} conflicts with retained "
                                f"CSV field {target!r}; refusing to discard a differing value"
                            )
                        if retained in (None, ""):
                            _store_flat_value(target, feature_value, source_values)
                        continue
                _store_flat_value(feature_name, feature_value, derived_values)
    stable_ids = event.get("stable_ids")
    if isinstance(stable_ids, dict):
        for key, value in sorted(stable_ids.items(), key=lambda pair: str(pair[0])):
            if value in (None, ""):
                continue
            if source_type == "suricata_event" and _column_token(key) in {
                "src_ip", "src_port", "dst_ip", "dst_port",
            }:
                continue
            if source_type.startswith("zeek_") and _column_token(key) in {
                "src_ip", "src_port", "dst_ip", "dst_port",
            }:
                continue
            if source_type in HOST_SOURCE_TYPES and _column_token(key) in {"host", "username"}:
                continue
            if source_type == "sensor_packet" and _column_token(key) in {
                "src_ip", "dst_ip", "host", "hostname",
            }:
                continue
            if source_type == "background_telemetry" and _column_token(key) in {"host", "hostname"}:
                continue
            if source_type in {"apt_repo", "hacktools"} and _column_token(key) == "src_ip":
                continue
            target = _stable_id_target(source_type, key)
            existing = source_values.get(target)
            if existing not in (None, "") and existing != value:
                raise ValueError(
                    f"stable identifier {key!r} conflicts with source-prefixed field {target!r}; "
                    "refusing to discard a differing value"
                )
            _store_flat_value(target, value, source_values)

    metadata = {
        "timestamp_epoch": event.get("timestamp_epoch"), "source_id": event.get("source_id"),
        "parser": event.get("parser"), "role": event.get("role"), "event_summary": event.get("summary"),
        "available_fields_json": _json_cell(event.get("available_fields")),
        "missing_fields_json": _json_cell(event.get("missing_fields")), "session_id": event.get("session_id"),
    }
    extra_metadata: dict[str, Any] = {}
    for key, value in sorted(event.items(), key=lambda pair: str(pair[0])):
        if key not in EVENT_TOP_LEVEL_FIELDS and value is not None:
            _flatten_value(f"event_{_column_token(key)}", value, extra_metadata)
    metadata.update(extra_metadata)

    return source_values, derived_values, metadata


def canonicalize_csv_fields(
    base_values: dict[str, Any],
    source_values: dict[str, Any],
    derived_values: dict[str, Any],
    metadata_values: dict[str, Any],
) -> None:
    """Fold verified mirrors into canonical columns and reject conflicting values."""
    destinations = (base_values, source_values, derived_values, metadata_values)
    for alias, target in CSV_FIELD_ALIASES.items():
        alias_values = [fields.pop(alias) for fields in destinations if alias in fields]
        if not alias_values:
            continue
        target_fields = next((fields for fields in destinations if target in fields), None)
        if target_fields is None:
            target_fields = (
                base_values if target in SANN_EVENT_COLUMNS
                else metadata_values if target in EVENT_METADATA_COLUMNS
                else source_values
            )
        current = target_fields.get(target)
        for value in alias_values:
            if not _has_value(value):
                continue
            if _has_value(current) and current != value:
                raise ValueError(
                    f"CSV alias {alias!r} conflicts with canonical field {target!r}; "
                    "refusing to discard a differing value"
                )
            current = value
        if _has_value(current):
            target_fields[target] = current

    for name in CSV_EMPTY_OBJECT_COLUMNS:
        for fields in destinations:
            value = fields.pop(name, None)
            if _has_value(value) and value != "{}":
                raise ValueError(
                    f"{name!r} contains non-empty data and needs an explicit dictionary field"
                )

    for name in CSV_UNPOPULATED_SCHEMA_COLUMNS:
        for fields in destinations:
            value = fields.pop(name, None)
            if _has_value(value):
                raise ValueError(
                    f"{name!r} is not in the P004 export dictionary but contains data; "
                    "review and document it before export"
                )

    for fields in destinations:
        raw_range = fields.pop("suricata_http_content_range_raw", None)
        if not _has_value(raw_range):
            continue
        start = source_values.get("suricata_http_content_range_start", "")
        end = source_values.get("suricata_http_content_range_end", "")
        size = source_values.get("suricata_http_content_range_size", "")
        reconstructed = f"bytes {start}-{end}/{size}"
        if raw_range != reconstructed:
            raise ValueError(
                "Suricata raw Content-Range value is not exactly reconstructable from "
                "its start/end/size columns"
            )


def _static_source_columns() -> set[str]:
    columns: set[str] = set()
    columns.add("terminal_output_chunks_json")
    columns.update(f"host_features_{field}" for field in HOST_SHARED_FEATURE_FIELDS)
    columns.add("host_syslog_message")
    json_fields = {"answers", "ttls", "msg_types", "actions", "conn_uids", "analyzers"}
    for family in SUPPORTED_ZEEK_FAMILIES:
        for field in (*COMMON_ZEEK_FIELDS, *ZEEK_FAMILY_FIELDS.get(family, ())):
            if _column_token(field) in ZEEK_SHARED_IDENTITY_FIELDS:
                continue
            suffix = "_json" if _column_token(field) in json_fields else ""
            columns.add(f"{family}_{_column_token(field)}{suffix}")
    columns.add("zeek_uid")
    for field in SURICATA_COMMON_FIELDS:
        if field not in SURICATA_DUPLICATE_ENDPOINT_FIELDS:
            columns.add(f"suricata_{_column_token(field)}")
    dns_scalar_fields = set(SURICATA_EVE_FIELDS["dns"]) | set(SURICATA_EVE_FIELDS["mdns"]) | {"opcode", "version", "flags", "rd"}
    dns_scalar_fields.discard("query")
    for field in sorted(dns_scalar_fields - set(SURICATA_DNS_REPEATED_FIELDS)):
        columns.add(f"suricata_dns_{_column_token(field)}")
    for section, fields in SURICATA_DNS_REPEATED_FIELDS.items():
        section_name = {"queries": "query", "answers": "answer", "authorities": "authority", "additionals": "additional"}[section]
        columns.update(f"suricata_dns_{section_name}_{field}" for field in fields)
        columns.add(f"suricata_dns_{section_name}_value")
    for event_type, fields in SURICATA_EVE_FIELDS.items():
        if event_type in SURICATA_DNS_EVENT_TYPES:
            continue
        for field in fields:
            if event_type in SURICATA_HTTP_EVENT_TYPES and field in SURICATA_HTTP_FIELD_ALIASES:
                continue
            columns.add(f"suricata_{_column_token(event_type)}_{_column_token(field)}")
    columns.update(f"suricata_stats_detect_engine_{field}" for field in SURICATA_STATS_ENGINE_FIELDS)
    columns.update(SURICATA_HTTP_FIELD_ALIASES.values())
    return columns


def csv_columns_from_data_columns(data_columns: Iterable[str], metadata_columns: Iterable[str] = ()) -> list[str]:
    data_set = set(data_columns)
    base_set = set(BASE_CSV_COLUMNS)
    columns: list[str] = []
    for name in BASE_CSV_COLUMNS:
        columns.append(name)
    for name in sorted(data_set - base_set):
        columns.append(name)
    columns.extend(name for name in sorted(set(metadata_columns) - base_set) if name not in columns)
    if len(columns) != len(set(columns)):
        raise ValueError("flattened CSV schema contains duplicate column names")
    return columns


def build_csv_schema(events: Iterable[dict[str, Any]], *, version: int = CSV_SCHEMA_VERSION) -> dict[str, Any]:
    data_columns = set(BASE_DATA_COLUMNS) | _static_source_columns()
    metadata_columns = set(BASE_CSV_COLUMNS) - data_columns
    for event in events:
        source_values, derived_values, event_metadata = _flatten_event_data(event)
        data_columns.update(source_values)
        data_columns.update(derived_values)
        metadata_columns.update(event_metadata)
    columns = csv_columns_from_data_columns(data_columns, metadata_columns)
    return {
        "schema_version": version,
        "zeek_family_schema_version": "9.0.1",
        "suricata_eve_schema_version": "8.0.3",
        "participant_schema_policy": "shared_ordered_union",
        "family_availability_values": FAMILY_AVAILABILITY_VALUES,
        "data_columns": sorted(data_columns),
        "metadata_columns": sorted(metadata_columns),
        "columns": columns,
    }


def load_csv_schema() -> dict[str, Any]:
    schema = json.loads(CSV_SCHEMA_PATH.read_text(encoding="utf-8"))
    if schema.get("schema_version") != CSV_SCHEMA_VERSION:
        raise ValueError(f"unsupported P050 CSV schema version: {schema.get('schema_version')}")
    if schema.get("family_availability_values") != FAMILY_AVAILABILITY_VALUES:
        raise ValueError("P050 CSV schema has incompatible family-availability values")
    expected = csv_columns_from_data_columns(schema["data_columns"], schema.get("metadata_columns", []))
    if schema.get("columns") != expected:
        raise ValueError("P050 CSV schema columns are inconsistent or out of order")
    return schema


def write_csv_schema(schema: dict[str, Any]) -> None:
    CSV_SCHEMA_PATH.parent.mkdir(parents=True, exist_ok=True)
    CSV_SCHEMA_PATH.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")


def ensure_csv_schema(
    *, refresh: bool = False, event_paths: dict[str, Path] | None = None
) -> dict[str, Any]:
    if CSV_SCHEMA_PATH.exists() and not refresh:
        existing = json.loads(CSV_SCHEMA_PATH.read_text(encoding="utf-8"))
        if existing.get("schema_version") == CSV_SCHEMA_VERSION and not any(
            _is_removed_csv_column(name) for name in existing.get("columns", [])
        ):
            return load_csv_schema()
        if existing.get("schema_version") in {21, 22}:
            existing["schema_version"] = CSV_SCHEMA_VERSION
            existing["family_availability_values"] = FAMILY_AVAILABILITY_VALUES
            write_csv_schema(existing)
            return existing
        raise ValueError(f"unsupported P050 CSV schema version: {existing.get('schema_version')}")
    version = CSV_SCHEMA_VERSION
    if CSV_SCHEMA_PATH.exists():
        current = json.loads(CSV_SCHEMA_PATH.read_text(encoding="utf-8"))
        version = max(CSV_SCHEMA_VERSION, int(current.get("schema_version", 0)) + int(refresh))
    schema = build_csv_schema(_iter_participant_events(event_paths), version=version)
    write_csv_schema(schema)
    return schema


def _stage_csv_exports(
    schema: dict[str, Any],
    event_paths: dict[str, Path] | None = None,
) -> list[tuple[Path, Path, int, Counter[str], dict[str, Any]]]:
    staged: list[tuple[Path, Path, int, Counter[str], dict[str, Any]]] = []
    current_temp: Path | None = None
    try:
        for participant, _, _ in PARTICIPANTS:
            input_path = (event_paths or {}).get(
                participant,
                participant_jsonl_path(participant),
            )
            if not input_path.exists():
                raise FileNotFoundError(
                    f"missing temporary event JSONL: {input_path}. Normal P050 builds do not retain JSONL; "
                    "use the full build command to recreate outputs from raw data."
                )
            output_path = participant_csv_path(participant)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            temp_path = output_path.with_name(output_path.name + ".tmp")
            current_temp = temp_path
            merge_summary = write_event_type_consolidated_csv_from_jsonl(
                input_path, temp_path, schema, _participant_source_availability(participant)
            )
            total = int(merge_summary["input_event_count"])
            counts = Counter(merge_summary["source_event_counts"])
            staged.append((temp_path, output_path, total, counts, merge_summary))
            current_temp = None
        return staged
    except Exception:
        if current_temp is not None:
            current_temp.unlink(missing_ok=True)
        for temp_path, _, _, _, _ in staged:
            temp_path.unlink(missing_ok=True)
        raise


def source_family_availability(coverage: dict[str, Any]) -> str:
    """Legacy text status used by the separate, currently paused P025 exporter."""
    if int(coverage.get("event_count") or 0) > 0:
        return "Yes"
    fallback = str(coverage.get("pcap_fallback") or "")
    if fallback in {"pcap_fallback_unavailable", "pcap_extraction_failed", "no_pcap_fallback"}:
        return "N/A"
    return ""


def source_family_availability_code(coverage: dict[str, Any], generated_count: int = 0) -> int:
    return availability_code(int(coverage.get("event_count") or 0), generated_count)


def _generated_event_counts(participant: str) -> dict[str, int]:
    status_path = DATASET_OUTPUT_ROOT / "p050_experiment3_extraction_status.json"
    if not status_path.exists():
        return {}
    status = json.loads(status_path.read_text(encoding="utf-8"))
    entry = next((item for item in status.get("participants", [])
                  if item.get("participant_id") == participant), {})
    generated: Counter[str] = Counter()
    for pcap in entry.get("pcaps", []):
        for source_type, count in pcap.get("generated_source_counts", {}).items():
            token = str(source_type)
            family = "zeek" if token.startswith("zeek_") else "suricata" if token.startswith("suricata") else token
            generated[family] += int(count or 0)
    return dict(generated)


def _participant_source_availability(participant: str) -> dict[str, int]:
    path = participant_metadata_path(participant)
    if not path.exists():
        return {}
    with path.open("r", newline="", encoding="utf-8-sig") as file:
        row = next(csv.DictReader(file), {})
    try:
        coverage = json.loads(row.get("source_coverage") or "{}")
        source_counts = json.loads(row.get("source_types") or "{}")
    except json.JSONDecodeError:
        coverage = {}
        source_counts = {}
    family_counts = {family: 0 for family in SOURCE_AVAILABILITY_COLUMNS}
    for source_type, count in source_counts.items():
        token = str(source_type)
        if token.startswith("host_"):
            family = "host"
        elif token.startswith("zeek_"):
            family = "zeek"
        elif token.startswith("suricata"):
            family = "suricata"
        else:
            family = token
        if family in family_counts:
            family_counts[family] += int(count or 0)
    generated_counts = _generated_event_counts(participant)
    return {
        family: source_family_availability_code(
            {"event_count": family_counts[family]}, generated_counts.get(family, 0)
        )
        for family in SOURCE_AVAILABILITY_COLUMNS
    }


def _event_source_family(source_type: str) -> str | None:
    if source_type.startswith("host_"):
        return "host"
    if source_type.startswith("zeek_"):
        return "zeek"
    if source_type.startswith("suricata"):
        return "suricata"
    if source_type in SOURCE_AVAILABILITY_COLUMNS:
        return source_type
    return None


def _generated_alias_targets(event: dict[str, Any]) -> set[str]:
    features = event.get("features") if isinstance(event.get("features"), dict) else {}
    source_type = _column_token(event.get("source_type") or "unknown")
    targets = _namespaced_alias_targets(source_type)
    aliases = {
        "protocol": "protocol", "proto": "protocol", "service": "application_protocol",
        "app_proto": "application_protocol", "flow_id": "flow_id", "community_id": "community_id",
        "method": "http_method", "http_method": "http_method", "uri": "url", "url": "url",
        "user_agent": "user_agent", "status_code": "http_status", "http_status": "http_status",
        "alert_type": "alert_type", "signature": "alert_type", "signature_id": "alert_signature_id",
        "alert_signature_id": "alert_signature_id", "category": "alert_category",
        "alert_category": "alert_category", "action": "alert_action", "alert_action": "alert_action",
        "rev": "alert_revision", "revision": "alert_revision", "alert_revision": "alert_revision",
        "severity": "alert_severity", "alert_severity": "alert_severity",
    }
    if source_type.startswith("zeek_"):
        aliases["uid"] = "zeek_uid"
    return {targets[alias] for name, alias in aliases.items() if name in features and alias in targets}


def event_to_sann_csv_row(
    event: dict[str, Any],
    schema: dict[str, Any] | None = None,
    source_availability: dict[str, int] | None = None,
) -> dict[str, Any]:
    row = _base_event_csv_row(event)
    source_availability = source_availability or {}
    event_family = _event_source_family(str(event.get("source_type") or ""))
    for family, column in SOURCE_AVAILABILITY_COLUMNS.items():
        row[column] = source_availability.get(
            family,
            availability_code(
                int(family == event_family),
                int(family == event_family and "pcap" in str(event.get("source_origin") or "").lower()),
            ),
        )
    source_values, derived_values, metadata_values = _flatten_event_data(event)
    canonicalize_csv_fields(row, source_values, derived_values, metadata_values)
    row.update(metadata_values)
    row.update(source_values)
    row.update(derived_values)
    row = enrich_csv_row(row)
    schema = schema or build_csv_schema([event])
    data_columns = set(schema["data_columns"])
    metadata_columns = set(schema.get("metadata_columns", []))
    unknown = (set(source_values) | set(derived_values)) - data_columns
    unknown_metadata = set(metadata_values) - metadata_columns
    if unknown or unknown_metadata:
        names = sorted(unknown | unknown_metadata)
        raise ValueError(f"P050 CSV schema update required; unregistered fields: {names[:25]}")
    return {column: row.get(column, "") for column in schema["columns"]}


def csv_safe_value(value: Any) -> Any:
    """Escape NULs so exported source text remains readable by CSV tools."""
    return value.replace("\x00", r"\u0000") if isinstance(value, str) else value


def write_event_csv(path: Path, events: list[dict[str, Any]], schema: dict[str, Any] | None = None) -> None:
    schema = schema or ensure_csv_schema()
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=schema["columns"], extrasaction="raise")
        writer.writeheader()
        for event in events:
            writer.writerow({
                key: csv_safe_value(value)
                for key, value in event_to_sann_csv_row(event, schema).items()
            })


EVENT_TYPE_PAIRING_WINDOW_SECONDS = 1.0


def _endpoint_value(address: Any, port: Any) -> tuple[str, str]:
    try:
        normalized_port = str(int(port))
    except (TypeError, ValueError):
        normalized_port = str(port or "")
    return str(address or ""), normalized_port


def _event_type_pair_signature(event: dict[str, Any]) -> tuple[str, tuple[Any, ...], float] | None:
    source_type = str(event.get("source_type") or "")
    record = event.get("raw_record")
    if not isinstance(record, dict):
        record = event.get("source_specific_fields")
    if not isinstance(record, dict):
        record = event.get("features")
    if not isinstance(record, dict):
        return None

    if source_type.startswith("zeek_"):
        side = "zeek"
        source_ip, source_port = record.get("id.orig_h"), record.get("id.orig_p")
        destination_ip, destination_port = record.get("id.resp_h"), record.get("id.resp_p")
    elif source_type == "suricata_event":
        side = "suricata"
        source_ip, source_port = record.get("src_ip"), record.get("src_port")
        destination_ip, destination_port = record.get("dest_ip"), record.get("dest_port")
    else:
        return None

    endpoints = (
        _endpoint_value(source_ip or event.get("src_ip"), source_port or event.get("src_port")),
        _endpoint_value(destination_ip or event.get("dst_ip"), destination_port or event.get("dst_port")),
    )
    protocol = str(record.get("proto") or record.get("protocol") or event.get("protocol") or "").lower()
    timestamp = _event_timestamp_seconds(event)
    pcap = event.get("pcap_source_file")
    if (
        timestamp is None
        or not pcap
        or not protocol
        or not all(address and port for address, port in endpoints)
    ):
        return None
    # Match within a whole-second bucket; event labels and source-specific IDs differ by design.
    key = ("network", str(pcap), int(timestamp), endpoints, protocol)
    return side, key, timestamp


def _mutual_nearest_time_pairs(
    left: list[tuple[int, float]],
    right: list[tuple[int, float]],
) -> list[tuple[int, int]]:
    left = sorted(left, key=lambda item: (item[1], item[0]))
    right = sorted(right, key=lambda item: (item[1], item[0]))
    right_times = [timestamp for _, timestamp in right]
    left_times = [timestamp for _, timestamp in left]
    if not left or not right:
        return []

    def nearest_unique(
        events: list[tuple[int, float]],
        candidate_times: list[float],
        candidates: list[tuple[int, float]],
    ) -> dict[int, int]:
        matches: dict[int, int] = {}
        for line_number, timestamp in events:
            position = bisect.bisect_left(candidate_times, timestamp)
            nearby_times = set()
            if position < len(candidate_times):
                nearby_times.add(candidate_times[position])
            if position:
                nearby_times.add(candidate_times[position - 1])
            nearest_distance = min(abs(candidate_time - timestamp) for candidate_time in nearby_times)
            nearest_times = [
                candidate_time for candidate_time in nearby_times
                if abs(abs(candidate_time - timestamp) - nearest_distance) <= 1e-6
            ]
            if len(nearest_times) != 1:
                continue
            nearest_time = nearest_times[0]
            start = bisect.bisect_left(candidate_times, nearest_time)
            end = bisect.bisect_right(candidate_times, nearest_time)
            if end - start == 1:
                matches[line_number] = candidates[start][0]
        return matches

    left_match = nearest_unique(left, right_times, right)
    right_match = nearest_unique(right, left_times, left)
    return sorted(
        (left_line, right_line)
        for left_line, right_line in left_match.items()
        if right_match.get(right_line) == left_line
    )


SURICATA_EVENT_CSV_PREFIXES = (
    "suricata_", "feature_suricata_event_", "event_suricata_event_",
)
MERGED_EVENT_METADATA_COLUMNS = {
    "event_id", "source_type", "event_type", "timestamp_utc", "timestamp_epoch",
    "source_file", "source_row", "source_id", "parser", "role", "event_summary",
    "source_origin", "extraction_method", "stable_record_id", "available_fields_json",
    "missing_fields_json", "transaction_id",
}
MERGED_CLASSIFICATION_COLUMNS = {"attack_phase", "mitre_tactic", "mitre_technique"}


def _merge_event_type_csv_rows(
    zeek_event: dict[str, Any],
    suricata_event: dict[str, Any],
    schema: dict[str, Any],
    source_availability: dict[str, int] | None,
) -> dict[str, Any]:
    zeek_row = event_to_sann_csv_row(zeek_event, schema, source_availability)
    suricata_row = event_to_sann_csv_row(suricata_event, schema, source_availability)
    row = dict(zeek_row)
    # The shared taxonomy columns cannot hold two conflicting per-sensor inferences.
    # Prefer Suricata for a paired row; both sensors' raw event types remain separate.
    for name, value in suricata_row.items():
        if name.startswith(SURICATA_EVENT_CSV_PREFIXES):
            if _has_value(value):
                row[name] = value
            continue
        if name in MERGED_EVENT_METADATA_COLUMNS:
            continue
        if name in MERGED_CLASSIFICATION_COLUMNS:
            if _has_value(value):
                row[name] = value
            continue
        if name in SOURCE_AVAILABILITY_COLUMNS.values():
            row[name] = max(int(row.get(name) or 0), int(value or 0))
            continue
        left = row.get(name)
        if _has_value(left) and _has_value(value) and left != value:
            raise ValueError(
                f"cannot combine Zeek/Suricata event rows; shared field {name!r} conflicts"
            )
        if not _has_value(left) and _has_value(value):
            row[name] = value

    zeek_id = str(zeek_event.get("event_id") or "")
    suricata_id = str(suricata_event.get("event_id") or "")
    zeek_time = str(zeek_event.get("timestamp") or "")
    suricata_time = str(suricata_event.get("timestamp") or "")
    timestamps = [value for value in (zeek_time, suricata_time) if value]
    row.update(
        {
            "event_id": stable_id("zeek_suricata", zeek_id, suricata_id),
            "source_type": "zeek_suricata",
            "event_type": "cross_source_network_activity",
            "timestamp_utc": min(timestamps) if timestamps else "",
            "timestamp_epoch": min(
                value for value in (
                    _event_timestamp_seconds(zeek_event),
                    _event_timestamp_seconds(suricata_event),
                ) if value is not None
            ),
            "source_file": "",
            "source_row": "",
            "source_id": "zeek+suricata",
            "parser": "zeek+suricata",
            "role": "correlated_network_activity",
            "event_summary": " | ".join(
                value for value in (
                    f"Zeek: {zeek_event.get('summary')}" if zeek_event.get("summary") else "",
                    f"Suricata: {suricata_event.get('summary')}" if suricata_event.get("summary") else "",
                ) if value
            ),
            "source_origin": "pcap_zeek+pcap_suricata",
            "extraction_method": "zeek+suricata",
            "stable_record_id": stable_id("zeek_suricata", zeek_id, suricata_id),
            "available_fields_json": "",
            "missing_fields_json": "",
            "transaction_id": "",
        }
    )
    return row


def _event_to_sann_csv_values(
    event: dict[str, Any],
    schema: dict[str, Any],
    source_availability: dict[str, int] | None,
    column_index: dict[str, int],
    data_columns: set[str],
    metadata_columns: set[str],
) -> list[Any]:
    base_values = _base_event_csv_row(event)
    source_values, derived_values, metadata_values = _flatten_event_data(event)
    canonicalize_csv_fields(base_values, source_values, derived_values, metadata_values)
    unknown = (set(source_values) | set(derived_values)) - data_columns
    unknown_metadata = set(metadata_values) - metadata_columns
    if unknown or unknown_metadata:
        names = sorted(unknown | unknown_metadata)
        raise ValueError(f"P050 CSV schema update required; unregistered fields: {names[:25]}")

    values = [""] * len(schema["columns"])
    for fields in (base_values, source_values, derived_values, metadata_values):
        for name, value in fields.items():
            index = column_index.get(name)
            if index is not None and _has_value(value):
                values[index] = value
    classifier_input = {**base_values, **source_values, **derived_values, **metadata_values}
    inferred = enrich_csv_row(classifier_input)
    for name in ("attack_phase", "mitre_tactic", "mitre_technique"):
        if name in column_index:
            values[column_index[name]] = inferred.get(name, "")
    event_family = _event_source_family(str(event.get("source_type") or ""))
    family_availability = source_availability or {}
    for family, column in SOURCE_AVAILABILITY_COLUMNS.items():
        values[column_index[column]] = family_availability.get(
            family,
            availability_code(
                int(family == event_family),
                int(family == event_family and "pcap" in str(event.get("source_origin") or "").lower()),
            ),
        )
    return values


def write_event_type_consolidated_csv_from_jsonl(
    input_path: Path,
    output_path: Path,
    schema: dict[str, Any],
    source_availability: dict[str, int] | None = None,
) -> dict[str, Any]:
    groups: dict[tuple[Any, ...], dict[str, list[tuple[int, float]]]] = {}
    offsets: dict[int, int] = {}
    input_event_count = 0
    with input_path.open("rb") as source:
        line_number = 0
        while True:
            offset = source.tell()
            line = source.readline()
            if not line:
                break
            if not line.strip():
                continue
            event = json.loads(line)
            signature = _event_type_pair_signature(event)
            if signature is not None:
                side, key, timestamp = signature
                groups.setdefault(key, {"zeek": [], "suricata": []})[side].append(
                    (line_number, timestamp)
                )
                offsets[line_number] = offset
            line_number += 1
            input_event_count += 1

    paired_lines: dict[int, int] = {}
    paired_categories: Counter[str] = Counter()
    for key, sides in groups.items():
        pairs = _mutual_nearest_time_pairs(sides["zeek"], sides["suricata"])
        paired_categories[str(key[0])] += len(pairs)
        for zeek_line, suricata_line in pairs:
            paired_lines[zeek_line] = suricata_line
            paired_lines[suricata_line] = zeek_line

    counts: Counter[str] = Counter()
    output_row_count = 0
    terminal_command_arrays: dict[str, list[dict[str, Any]]] = {}
    terminal_command_rows: dict[str, dict[int, str]] = {}
    columns = schema["columns"]
    column_index = {name: index for index, name in enumerate(columns)}
    data_columns = set(schema["data_columns"])
    metadata_columns = set(schema.get("metadata_columns", []))
    with input_path.open("rb") as source, output_path.open("w", newline="", encoding="utf-8-sig") as target:
        writer = csv.writer(target, quoting=csv.QUOTE_MINIMAL, escapechar="\\", doublequote=True)
        writer.writerow(columns)
        line_number = 0
        while True:
            line = source.readline()
            if not line:
                break
            if not line.strip():
                continue
            event = json.loads(line)
            partner_line = paired_lines.get(line_number)
            if partner_line is not None and partner_line < line_number:
                line_number += 1
                continue
            if partner_line is not None:
                sequential_offset = source.tell()
                source.seek(offsets[partner_line])
                partner_event = json.loads(source.readline())
                source.seek(sequential_offset)
                if event.get("source_type", "").startswith("zeek_"):
                    zeek_event, suricata_event = event, partner_event
                else:
                    zeek_event, suricata_event = partner_event, event
                row = _merge_event_type_csv_rows(
                    zeek_event, suricata_event, schema, source_availability
                )
                values = [row.get(column, "") for column in columns]
                counts[str(zeek_event.get("source_type", ""))] += 1
                counts[str(suricata_event.get("source_type", ""))] += 1
            else:
                if event.get("source_type") == "terminal_recording":
                    source_file = str(event.get("source_file") or "")
                    source_fields = event.get("source_specific_fields")
                    source_fields = source_fields if isinstance(source_fields, dict) else {}
                    if event.get("event_type") == "terminal_session" and "commands" in source_fields:
                        commands = source_fields["commands"]
                        if not isinstance(commands, list) or not all(isinstance(item, dict) for item in commands):
                            raise ValueError(f"invalid terminal command array for {source_file!r}")
                        terminal_command_arrays[source_file] = commands
                    elif event.get("event_type") == "terminal_command":
                        source_row = event.get("source_row")
                        command = event.get("command")
                        if isinstance(source_row, int) and isinstance(command, str):
                            terminal_command_rows.setdefault(source_file, {})[source_row] = command
                values = _event_to_sann_csv_values(
                    event,
                    schema,
                    source_availability,
                    column_index,
                    data_columns,
                    metadata_columns,
                )
                counts[str(event.get("source_type", ""))] += 1
            writer.writerow([csv_safe_value(value) for value in values])
            output_row_count += 1
            line_number += 1

        for source_file, command_array in terminal_command_arrays.items():
            expected = [
                item.get("command")
                for item in sorted(command_array, key=lambda item: item.get("line_number", -1))
            ]
            actual = [command for _, command in sorted(terminal_command_rows.get(source_file, {}).items())]
            if expected != actual:
                raise ValueError(
                    f"terminal session command array does not match its event rows for {source_file!r}"
                )
    return {
        "input_event_count": input_event_count,
        "output_row_count": output_row_count,
        "paired_event_count": sum(paired_categories.values()),
        "rows_removed": sum(paired_categories.values()),
        "pairs_by_matching_key": dict(paired_categories),
        "source_event_counts": dict(counts),
    }


def write_event_csv_from_jsonl(
    input_path: Path,
    output_path: Path,
    schema: dict[str, Any],
    source_availability: dict[str, int] | None = None,
) -> tuple[int, Counter[str]]:
    counts: Counter[str] = Counter()
    total = 0
    terminal_command_arrays: dict[str, list[dict[str, Any]]] = {}
    terminal_command_rows: dict[str, dict[int, str]] = {}
    with input_path.open("r", encoding="utf-8") as source, output_path.open("w", newline="", encoding="utf-8-sig") as target:
        writer = csv.writer(
            target,
            quoting=csv.QUOTE_MINIMAL,
            escapechar="\\",
            doublequote=True,
        )
        columns = schema["columns"]
        column_index = {name: index for index, name in enumerate(columns)}
        data_columns = set(schema["data_columns"])
        metadata_columns = set(schema.get("metadata_columns", []))
        template = [""] * len(columns)
        writer.writerow(columns)
        for line in source:
            if not line.strip():
                continue
            event = json.loads(line)
            if event.get("source_type") == "terminal_recording":
                source_file = str(event.get("source_file") or "")
                source_fields = event.get("source_specific_fields")
                source_fields = source_fields if isinstance(source_fields, dict) else {}
                if event.get("event_type") == "terminal_session" and "commands" in source_fields:
                    commands = source_fields["commands"]
                    if not isinstance(commands, list) or not all(isinstance(item, dict) for item in commands):
                        raise ValueError(f"invalid terminal command array for {source_file!r}")
                    terminal_command_arrays[source_file] = commands
                elif event.get("event_type") == "terminal_command":
                    source_row = event.get("source_row")
                    command = event.get("command")
                    if isinstance(source_row, int) and isinstance(command, str):
                        terminal_command_rows.setdefault(source_file, {})[source_row] = command
            base_values = _base_event_csv_row(event)
            source_values, derived_values, metadata_values = _flatten_event_data(event)
            unknown = (set(source_values) | set(derived_values)) - data_columns
            unknown_metadata = set(metadata_values) - metadata_columns
            if unknown or unknown_metadata:
                names = sorted(unknown | unknown_metadata)
                raise ValueError(f"P050 CSV schema update required; unregistered fields: {names[:25]}")

            values = template.copy()
            for fields in (base_values, source_values, derived_values, metadata_values):
                for name, value in fields.items():
                    index = column_index.get(name)
                    if index is None or name in {"raw_data", "extra_data", "source_specific_fields", "raw_record"}:
                        continue
                    if not _has_value(value):
                        continue
                    values[index] = value
            event_family = _event_source_family(str(event.get("source_type") or ""))
            family_availability = source_availability or {}
            for family, column in SOURCE_AVAILABILITY_COLUMNS.items():
                values[column_index[column]] = family_availability.get(
                    family,
                    availability_code(
                        int(family == event_family),
                        int(family == event_family and "pcap" in str(event.get("source_origin") or "").lower()),
                    ),
                )
            writer.writerow(values)
            counts[str(event.get("source_type", ""))] += 1
            total += 1
        for source_file, command_array in terminal_command_arrays.items():
            expected = [
                item.get("command")
                for item in sorted(command_array, key=lambda item: item.get("line_number", -1))
            ]
            actual = [
                command for _, command in sorted(terminal_command_rows.get(source_file, {}).items())
            ]
            if expected != actual:
                raise ValueError(
                    f"terminal session command array does not match its event rows for {source_file!r}"
                )
    return total, counts


def _iter_participant_events(event_paths: dict[str, Path] | None = None) -> Iterable[dict[str, Any]]:
    for participant, _, _ in PARTICIPANTS:
        path = (event_paths or {}).get(participant, participant_jsonl_path(participant))
        if not path.exists():
            raise FileNotFoundError(f"missing JSONL artifact: {path}")
        yield from iter_jsonl_events(path)


def write_participant_metadata(path: Path, metadata: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = [
        "participant_name", "participant_id", "scenario_name", "run", "dataset_root",
        "event_count", "source_types", "host_event_count", "zeek_event_count",
        "suricata_event_count", "source_coverage", "pcap_count", "pcap_tools_status",
    ]
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        for item in metadata:
            writer.writerow({key: item.get(key, "") for key in columns})


def remove_stale_combined_outputs() -> None:
    for root in (OUTPUT_ROOT, DATASET_OUTPUT_ROOT):
        for name in STALE_COMBINED_OUTPUTS:
            (root / name).unlink(missing_ok=True)


def scenario_root(participant: str, scenario: str, run: str) -> Path:
    return DATA_ROOT / participant / scenario / run


def iter_pcaps(root: Path) -> list[Path]:
    return sorted(
        path for path in root.rglob("*")
        if path.is_file() and (path.name.endswith(".pcap") or ".pcap." in path.name)
    )


def raw_record_for_line(path: Path, line_number: int, preserve_large: bool = True) -> Any:
    try:
        if path.stat().st_size > MAX_INLINE_RAW_BYTES and not preserve_large:
            return {
                "raw_file": _source_path_label(path),
                "raw_line_number": line_number,
                "inline_record": False,
            }
        if path not in _RAW_LINE_CACHE:
            if path.suffix.lower() == ".gz":
                with open_source_text(path, encoding="utf-8", errors="replace") as source:
                    _RAW_LINE_CACHE[path] = source.read().splitlines()
            else:
                _RAW_LINE_CACHE[path] = path.read_text(encoding="utf-8", errors="replace").splitlines()
        lines = _RAW_LINE_CACHE[path]
        if 0 < line_number <= len(lines):
            line = lines[line_number - 1]
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                return {"raw_line": line}
    except OSError:
        pass
    return None


def _pcap_fallback_status(extraction: dict[str, Any], tool: str) -> str:
    statuses = [str(item.get(tool, {}).get("status", "")) for item in extraction.get("pcaps", [])]
    if any(status == "completed" for status in statuses):
        return "pcap_extraction_completed"
    if any(status == "failed" for status in statuses):
        return "pcap_extraction_failed"
    if any(status == "not_run_missing_tool" for status in statuses):
        return "pcap_fallback_unavailable"
    return "no_pcap_fallback"


def build_source_coverage(events: list[dict[str, Any]] | dict[str, int], root: Path, extraction: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rules = {
        "host": (lambda source: source.startswith("host_"), ["auth.log", "syslog"]),
        "zeek": (lambda source: source.startswith("zeek_"), [
            "conn.log", "dhcp.log", "files.log", "http.log", "notice.log", "ssh.log",
            "stats.log", "capture_loss.log", "weird.log", "telemetry.log",
        ]),
        "suricata": (lambda source: source.startswith("suricata"), ["eve.json"]),
    }
    streamed_counts = events if isinstance(events, dict) else Counter(str(event.get("source_type", "")) for event in events)
    if isinstance(events, dict):
        family_types = {source_type for source_type, count in events.items() if count}
    else:
        family_types = {str(event.get("source_type", "")) for event in events}
    coverage: dict[str, dict[str, Any]] = {}
    for family, (matches, filenames) in rules.items():
        source_types = sorted(source for source in family_types if matches(source))
        family_count = sum(count for source, count in streamed_counts.items() if matches(source))
        original_files_present = sorted(
            _source_path_label(path)
            for path in root.rglob("*")
            if path.is_file() and path.name in filenames
        )
        original_files = sorted(
            _source_path_label(path)
            for path in root.rglob("*")
            if path.is_file() and path.name in filenames and path.stat().st_size > 0
        )
        fallback = "not_applicable" if family == "host" else _pcap_fallback_status(
            extraction, "suricata" if family == "suricata" else "zeek"
        )
        if family_count:
            status = "present"
        elif original_files:
            status = "empty_original_records"
        elif original_files_present:
            status = f"empty_original_and_{fallback}"
        elif fallback == "pcap_fallback_unavailable":
            status = "missing_original_and_pcap_fallback_unavailable"
        elif fallback == "pcap_extraction_failed":
            status = "missing_original_and_pcap_extraction_failed"
        else:
            status = "missing_or_empty"
        coverage[family] = {
            "status": status,
            "event_count": family_count,
            "source_types": source_types,
            "original_files_present": original_files_present,
            "original_files": original_files,
            "pcap_fallback": fallback,
        }
    return coverage


def event_from_normalized(
    event: Any,
    source_root: Path,
    participant: str,
    scenario: str,
    source_path: Path,
) -> dict[str, Any]:
    record = event.to_dict()
    original_source_file = record.get("source_file")
    source_file = str(original_source_file or source_path.relative_to(source_root)).replace("\\", "/")
    absolute = source_root / source_file
    line_match = re.search(r":(\d+):[0-9a-f]{12}$", record.get("event_id", ""))
    line_number = int(line_match.group(1)) if line_match else None
    preserve_large = record.get("source_type") not in {"sensor_packet", "background_telemetry"}
    raw_record = (
        raw_record_for_line(absolute, line_number, preserve_large=preserve_large)
        if line_number and original_source_file
        else None
    )
    if record.get("source_type") == "host_crontab":
        raw_record = {"schedule": (record.get("features") or {}).get("schedule")}
    elif raw_record is None:
        raw_record = {"features": record.get("features", {}), "summary": record.get("summary", "")}
    if isinstance(raw_record, dict) and raw_record.get("inline_record") is False:
        raw_record["normalized_features"] = record.get("features", {})
    record.update(
        {
            "participant_id": participant,
            "scenario_name": scenario,
            "source_origin": "original_source",
            "extraction_method": "existing_manifest_parser",
            "source_file": source_file,
            "source_row": line_number,
            "pcap_source_file": None,
            "source_specific_fields": raw_record,
            "raw_record": raw_record,
        }
    )
    record["event_id"] = canonical_event_id(record)
    record["stable_record_id"] = stable_id("p050-record", record["event_id"])
    return record


def parse_uat_detail(path: Path, participant: str, scenario: str) -> list[dict[str, Any]]:
    return _parse_uat_detail(
        path, participant, scenario, open_text=open_source_text,
        iso_epoch=iso_epoch, data_root=DATA_ROOT,
    )


def _working_dir(window_title: str) -> str | None:
    return _operator_working_dir(window_title)


def parse_cast_detail(path: Path, participant: str, scenario: str) -> list[dict[str, Any]]:
    return _parse_cast_detail(
        path, participant, scenario, open_text=open_source_text,
        iso_epoch=iso_epoch, data_root=DATA_ROOT,
    )








def replace_operator_details(events: list[dict[str, Any]], root: Path, participant: str, scenario: str) -> list[dict[str, Any]]:
    filtered = [event for event in events if event.get("source_type") not in {"uat", "terminal_recording"}]
    detailed: list[dict[str, Any]] = []
    for path in sorted(root.rglob("UAT-*.tsv*")):
        detailed.extend(parse_uat_detail(path, participant, scenario))
    for path in sorted(root.rglob("experiment-*.cast*")):
        detailed.extend(parse_cast_detail(path, participant, scenario))
    for index, event in enumerate(detailed, start=1):
        source_file = event.get("source_file") or ""
        source_row = event.get("source_row") or index
        raw_record = event.get("source_specific_fields", {})
        event.update(
            {
                "event_id": stable_id(participant, scenario, source_file, source_row, event.get("event_type"), index),
                "source_id": f"{event.get('source_type')}:{Path(source_file).name}",
                "parser": "uat_tsv" if event.get("source_type") == "uat" else "terminal_cast",
                "role": "operator_input" if event.get("source_type") == "uat" else "operator_terminal",
                "source_origin": "original_source",
                "extraction_method": "experiment3_operator_parser",
                "pcap_source_file": None,
                "source_specific_fields": raw_record,
                "raw_record": raw_record,
                "stable_record_id": stable_id(participant, scenario, source_file, source_row, index),
            }
        )
        event["available_fields"] = [key for key, value in event.items() if key in {"timestamp", "application", "window_title", "tool", "command", "typed_text", "working_dir"} and value not in (None, "")]
        event["missing_fields"] = [key for key in {"timestamp", "application", "window_title", "tool", "command", "typed_text", "working_dir"} if event.get(key) in (None, "")]
    filtered.extend(detailed)
    return filtered


def generated_event(record: dict[str, Any], source_type: str, source_origin: str, method: str, pcap: Path, source_file: str, row: int, participant: str, scenario: str) -> dict[str, Any]:
    timestamp, timestamp_epoch = normalized_generated_timestamp(record, method)
    pcap_label = _source_path_label(pcap)
    generated_id = stable_id(participant, source_type, source_file, row, method, pcap_label)
    event = {
        "event_id": generated_id,
        "participant_id": participant,
        "scenario_name": scenario,
        "timestamp": timestamp,
        "timestamp_epoch": timestamp_epoch,
        "source_id": f"{source_type}:{Path(source_file).name}",
        "source_type": source_type,
        "parser": method,
        "role": "pcap_derived",
        "host": record.get("host") or record.get("hostname"),
        "src_ip": record.get("id.orig_h") or record.get("src_ip"),
        "dst_ip": record.get("id.resp_h") or record.get("dest_ip"),
        "src_port": record.get("id.orig_p") or record.get("src_port"),
        "dst_port": record.get("id.resp_p") or record.get("dest_port"),
        "username": record.get("user") or record.get("username"),
        "uid": record.get("uid"),
        "community_id": record.get("community_id"),
        "flow_id": record.get("flow_id"),
        "event_type": record.get("event_type") or ("alert" if "alert" in record else Path(source_file).stem),
        "summary": record.get("message") or record.get("event_type") or source_type,
        "features": record,
        "stable_ids": {key: record[key] for key in ("uid", "community_id", "flow_id") if record.get(key)},
        "available_fields": [key for key, value in record.items() if value not in (None, "")],
        "missing_fields": [key for key in ("src_ip", "dst_ip", "src_port", "dst_port", "uid") if not record.get(key)],
        "source_file": source_file,
        "source_origin": source_origin,
        "extraction_method": method,
        "source_row": row,
        "pcap_source_file": pcap_label,
        "source_specific_fields": record,
        "raw_record": record,
        "stable_record_id": generated_id,
    }
    return event


def normalized_generated_timestamp(record: dict[str, Any], method: str) -> tuple[str | None, float | None]:
    raw_timestamp = record.get("ts")
    if raw_timestamp is None:
        raw_timestamp = record.get("timestamp")
    timestamp = iso_epoch(raw_timestamp)
    timestamp_epoch = float(raw_timestamp) if isinstance(raw_timestamp, (int, float)) else None

    if method == "suricata" and record.get("event_type") == "flow" and timestamp == "1970-01-01T00:00:00Z":
        flow = record.get("flow")
        fallback = iso_epoch(flow.get("start")) if isinstance(flow, dict) else None
        if fallback:
            timestamp = fallback
            timestamp_epoch = datetime.fromisoformat(fallback.replace("Z", "+00:00")).timestamp()
    return timestamp, timestamp_epoch


def repair_saved_suricata_flow_timestamp(event: dict[str, Any]) -> bool:
    if event.get("source_type") != "suricata_event" or event.get("event_type") != "flow":
        return False
    raw_record = event.get("raw_record")
    if not isinstance(raw_record, dict):
        return False
    timestamp, timestamp_epoch = normalized_generated_timestamp(raw_record, "suricata")
    if not timestamp or timestamp == event.get("timestamp"):
        return False
    event["timestamp"] = timestamp
    event["timestamp_epoch"] = timestamp_epoch
    return True


def read_generated_json_logs(
    directory: Path,
    pcap: Path,
    participant: str,
    scenario: str,
    *,
    include_zeek: bool = True,
    include_suricata: bool = True,
) -> Iterable[dict[str, Any]]:
    if include_zeek:
        for path in sorted(directory.glob("*.log")):
            source_type = ZEEK_LOG_TO_FAMILY.get(path.name)
            if source_type is None:
                continue
            with path.open("r", encoding="utf-8", errors="replace") as file:
                for row, line in enumerate(file, start=1):
                    if not line.strip() or line.startswith("#"):
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    yield generated_event(record, source_type, "pcap_zeek", "zeek", pcap, path.name, row, participant, scenario)
    if include_suricata:
        eve = directory / "eve.json"
        if eve.exists():
            with eve.open("r", encoding="utf-8", errors="replace") as file:
                for row, line in enumerate(file, start=1):
                    if not line.strip():
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    yield generated_event(record, "suricata_event", "pcap_suricata", "suricata", pcap, eve.name, row, participant, scenario)


def original_zeek_families(root: Path, events: list[dict[str, Any]]) -> set[str]:
    found = {str(event.get("source_type")) for event in events if str(event.get("source_type", "")).startswith("zeek_") and event.get("source_origin") == "original_source"}
    for path in root.rglob("*.log*"):
        filename = path.name.removesuffix(".gz")
        if not filename.endswith(".log"):
            continue
        family = ZEEK_LOG_TO_FAMILY.get(filename)
        if family and has_zeek_records(path):
            found.add(family)
    return found


def has_valid_suricata_eve(root: Path, events: list[dict[str, Any]]) -> bool:
    if any(event.get("source_type") == "suricata_event" for event in events):
        return True
    for path in root.rglob("eve.json*"):
        if not path.is_file() or path.stat().st_size == 0:
            continue
        with open_source_text(path, encoding="utf-8", errors="replace") as file:
            for line in file:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(record, dict) and record.get("timestamp"):
                    return True
    return False


def has_zeek_records(path: Path) -> bool:
    try:
        with open_source_text(path, encoding="utf-8", errors="replace") as file:
            for line in file:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    return True
                if isinstance(record, dict):
                    return True
    except OSError:
        return False
    return False


def missing_zeek_families(root: Path, events: list[dict[str, Any]]) -> set[str]:
    return GENERATABLE_ZEEK_FAMILIES - original_zeek_families(root, events)


def run_pcap_tools(
    pcap: Path,
    participant: str,
    scenario: str,
    missing_zeek_types: set[str],
    need_suricata: bool,
    suricata_rules: str | None = None,
    on_event: Any = None,
) -> tuple[list[dict[str, Any]] | None, dict[str, Any]]:
    status = {"pcap_file": _source_path_label(pcap), "tool_timeout_seconds": PCAP_TOOL_TIMEOUT_SECONDS, "zeek": None, "suricata": None, "tshark": None, "generated_event_count": 0}
    tools = {name: tool_status(name) for name in ("zeek", "suricata", "tshark")}
    status.update(tools)
    events: list[dict[str, Any]] | None = [] if on_event is None else None
    generated_counts: Counter[str] = Counter()
    accepted_counts: Counter[str] = Counter()

    def consume(generated: Iterable[dict[str, Any]]) -> None:
        for event in generated:
            generated_counts[str(event.get("source_type", ""))] += 1
            if on_event is None:
                assert events is not None
                events.append(event)
            else:
                accepted = on_event(event)
                if accepted is not False:
                    accepted_counts[str(event.get("source_type", ""))] += 1

    with temporary_work_directory("experiment3-") as temp:
        temp_path = Path(temp)
        tool_pcap = pcap
        if pcap.suffix.lower() == ".gz":
            tool_pcap = temp_path / pcap.name[:-3]
            with gzip.open(pcap, "rb") as compressed, tool_pcap.open("wb") as expanded:
                shutil.copyfileobj(compressed, expanded, length=1024 * 1024)
            status["pcap_decompression"] = {
                "status": "completed",
                "compressed_bytes": pcap.stat().st_size,
                "uncompressed_bytes": tool_pcap.stat().st_size,
                "temporary_input_only": True,
            }
        if tools["zeek"]["available"] and missing_zeek_types:
            zeek_path = tools["zeek"]["path"]
            command = [zeek_path, "-r", str(tool_pcap), "LogAscii::use_json=T"]
            completed = subprocess.run(command, cwd=temp_path, capture_output=True, text=True, timeout=PCAP_TOOL_TIMEOUT_SECONDS, check=False)
            status["zeek"].update({"status": "completed" if completed.returncode == 0 else "failed", "command": command, "returncode": completed.returncode, "stderr": completed.stderr[-1000:]})
            consume(read_generated_json_logs(temp_path, pcap, participant, scenario, include_suricata=False))
        elif missing_zeek_types:
            status["zeek"] = {**tools["zeek"], "status": "not_run_missing_tool"}
        if tools["suricata"]["available"] and need_suricata and suricata_rules:
            suricata_path = tools["suricata"]["path"]
            command = [suricata_path, "-r", str(tool_pcap), "-l", str(temp_path)]
            if suricata_rules:
                command.extend(["-S", suricata_rules])
            command.extend(["--runmode", "single"])
            completed = subprocess.run(command, capture_output=True, text=True, timeout=PCAP_TOOL_TIMEOUT_SECONDS, check=False)
            status["suricata"].update({"status": "completed" if completed.returncode == 0 else "failed", "command": command, "returncode": completed.returncode, "stderr": completed.stderr[-1000:]})
            consume(read_generated_json_logs(temp_path, pcap, participant, scenario, include_zeek=False))
        elif need_suricata:
            reason = "not_run_missing_tool" if not tools["suricata"]["available"] else "not_run_missing_et_open_rules"
            status["suricata"] = {**tools["suricata"], "status": reason}
        status["generated_event_count"] = sum(accepted_counts.values()) if on_event is not None else sum(generated_counts.values())
        status["generated_source_counts"] = dict(accepted_counts if on_event is not None else generated_counts)
        status["tool_output_event_count"] = sum(generated_counts.values())
        if tools["tshark"]["available"]:
            tshark_count_path = temp_path / "packet-count.txt"
            try:
                with tshark_count_path.open("w", encoding="utf-8") as count_output:
                    command = [tools["tshark"]["path"], "-r", str(tool_pcap), "-T", "fields", "-e", "frame.number"]
                    completed = subprocess.run(command, stdout=count_output, stderr=subprocess.PIPE, text=True, timeout=PCAP_TOOL_TIMEOUT_SECONDS, check=False)
                status["tshark"].update({"status": "completed" if completed.returncode == 0 else "failed", "command": command, "returncode": completed.returncode, "packet_count": sum(1 for _ in tshark_count_path.open("r", encoding="utf-8")), "stderr": completed.stderr[-1000:]})
            except (OSError, subprocess.SubprocessError) as exc:
                status["tshark"].update({"status": "failed", "error": str(exc)})
        else:
            status["tshark"].update({"status": "not_run_missing_tool"})
    return events, status


def _alert_comparison_key(record: dict[str, Any]) -> tuple[Any, ...] | None:
    alert = record.get("alert") if isinstance(record.get("alert"), dict) else {}
    if not alert:
        return None
    flow = record.get("flow") if isinstance(record.get("flow"), dict) else {}
    return (
        str(alert.get("signature_id") or ""),
        str(alert.get("signature") or ""),
        iso_epoch(record.get("timestamp")),
        str(record.get("proto") or ""),
        str(record.get("src_ip") or ""),
        str(record.get("src_port") or ""),
        str(record.get("dest_ip") or ""),
        str(record.get("dest_port") or ""),
        str(flow.get("src_ip") or ""),
        str(flow.get("src_port") or ""),
        str(flow.get("dest_ip") or ""),
        str(flow.get("dest_port") or ""),
    )


def compare_p025_suricata() -> dict[str, Any]:
    p025_root = WATCHER_DATA_ROOT / "P025_COMPLETE" / "P025" / "user1014" / "ckc1c" / "1" / "suricata"
    pcap_paths = sorted(path for path in p025_root.glob("*.pcap*"))
    eve_path = p025_root / "eve.json"
    if not pcap_paths or not eve_path.is_file():
        raise FileNotFoundError(f"P025 comparison inputs not found under {p025_root}")
    rules = suricata_rules_metadata()
    if not rules.get("available"):
        raise RuntimeError(f"ET Open rules unavailable: {rules.get('message')}")
    generated_records: list[dict[str, Any]] = []
    pcap_statuses = []
    for pcap in pcap_paths:
        generated, status = run_pcap_tools(pcap, "user1014", "ckc1c", set(), True, rules["path"])
        generated_records.extend(event["raw_record"] for event in generated if event.get("source_type") == "suricata_event")
        pcap_statuses.append(status)
    original_records = []
    for line in eve_path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and item.get("event_type") == "alert":
            original_records.append(item)
    original_counts = Counter(_alert_comparison_key(item) for item in original_records if _alert_comparison_key(item))
    generated_counts = Counter(_alert_comparison_key(item) for item in generated_records if _alert_comparison_key(item))
    matched = sum((original_counts & generated_counts).values())
    report = {
        "comparison": "P025 original Suricata EVE versus ET Open replay",
        "interpretation": "Compatibility comparison only. P025's original rules file is absent, so matching or differences cannot prove its exact rule source.",
        "engine_version": rules.get("engine_version"),
        "rules": rules,
        "pcap_files": [_source_path_label(path) for path in pcap_paths],
        "original_eve_file": _source_path_label(eve_path),
        "original_alert_count": len(original_records),
        "generated_alert_count": sum(generated_counts.values()),
        "exact_matches_signature_timestamp_protocol_tuple": matched,
        "original_unmatched_count": sum((original_counts - generated_counts).values()),
        "generated_unmatched_count": sum((generated_counts - original_counts).values()),
        "original_unmatched_examples": [list(key) for key, count in (original_counts - generated_counts).most_common(20)],
        "generated_unmatched_examples": [list(key) for key, count in (generated_counts - original_counts).most_common(20)],
        "pcap_extraction_status": pcap_statuses,
    }
    output = OUTPUT_ROOT / "p025_suricata_et_open_comparison.json"
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report["report_path"] = str(output)
    return report


def build_participant(
    participant: str,
    scenario: str,
    run: str,
    rules_metadata: dict[str, Any] | None = None,
    *,
    manifest_path: Path | None = None,
    output_stem: str | None = None,
    event_output_path: Path | None = None,
) -> dict[str, Any]:
    root = scenario_root(participant, scenario, run)
    from src.mixed_data.parsers import PARSER_REGISTRY
    from src.mixed_data.source_manifest import iter_source_specs, load_manifest

    manifest = load_manifest(manifest_path or ROOT / f"p050_{participant}.yaml")
    existing_zeek = original_zeek_families(root, [])
    has_suricata = has_valid_suricata_eve(root, [])
    missing_zeek = GENERATABLE_ZEEK_FAMILIES - existing_zeek
    pcaps = iter_pcaps(root)
    extraction_status = {"participant_id": participant, "scenario_name": scenario, "pcap_count": len(pcaps), "pcaps": [], "limitations": ["Historical Zeek capture_loss and internal telemetry are sensor-runtime measurements and cannot be reconstructed from PCAP.", "Zeek stats are reported as extraction metrics, not as historical sensor stats."], "original_zeek_families": sorted(existing_zeek), "missing_zeek_families_requested": sorted(missing_zeek), "suricata_original_eve_valid": has_suricata}
    rules_metadata = rules_metadata or suricata_rules_metadata()
    extraction_status["suricata_rules"] = rules_metadata

    event_output = event_output_path or (
        participant_output_dir(participant)
        / f"{output_stem or f'p050_{participant}'}_experiment3_events.jsonl"
    )
    event_output.parent.mkdir(parents=True, exist_ok=True)
    counts: Counter[str] = Counter()
    chunk: list[dict[str, Any]] = []
    run_paths: list[Path] = []
    sequence = 0

    def flush_chunk(temp_path: Path) -> None:
        if not chunk:
            return
        run_path = temp_path / f"run-{len(run_paths):06d}.jsonl"
        write_sorted_run(chunk, run_path)
        run_paths.append(run_path)
        chunk.clear()

    def add_event(event: dict[str, Any], temp_path: Path) -> None:
        chunk.append(event)
        counts[str(event.get("source_type", ""))] += 1
        if len(chunk) >= MAX_EVENTS_PER_SORT_RUN:
            flush_chunk(temp_path)

    with temporary_work_directory(f"experiment3-{participant}-") as temp:
        temp_path = Path(temp)
        for source in manifest.selected_sources:
            if source.source_type in {"uat", "terminal_recording"}:
                continue
            parser = PARSER_REGISTRY.get(source.parser)
            if parser is None:
                raise ValueError(f"unsupported parser for {source.id}: {source.parser}")
            for expanded in iter_source_specs(manifest, source):
                if not expanded.resolved_path.exists():
                    if expanded.required:
                        raise FileNotFoundError(expanded.resolved_path)
                    continue
                for normalized in parser(expanded, manifest):
                    sequence += 1
                    add_event(
                        event_from_normalized(
                            normalized, root, participant, scenario,
                            expanded.resolved_path,
                        ),
                        temp_path,
                    )
                _RAW_LINE_CACHE.pop(expanded.resolved_path, None)

        for event in replace_operator_details([], root, participant, scenario):
            add_event(event, temp_path)

        def add_generated_event(event: dict[str, Any]) -> bool:
            if event["source_type"].startswith("zeek_") and event["source_type"] not in missing_zeek:
                return False
            if event["source_type"] == "suricata_event" and has_suricata:
                return False
            add_event(event, temp_path)
            return True

        for pcap in pcaps:
            _, status = run_pcap_tools(
                pcap, participant, scenario, missing_zeek, not has_suricata,
                rules_metadata.get("path") if rules_metadata.get("available") else None,
                on_event=add_generated_event,
            )
            extraction_status["pcaps"].append(status)
        flush_chunk(temp_path)
        total, merged_counts = merge_sorted_jsonl(run_paths, event_output)

    source_coverage = build_source_coverage(dict(merged_counts), root, extraction_status)
    extraction_status["source_coverage"] = source_coverage
    historical_metrics = {}
    for family in ("zeek_capture_loss", "zeek_telemetry", "zeek_stats"):
        count = merged_counts.get(family, 0)
        historical_metrics[family] = {"status": "original_source_present" if count else "unavailable_not_reconstructable_from_pcap", "event_count": count}
    extraction_status["historical_sensor_metrics"] = historical_metrics
    inventory = {"participant_id": participant, "scenario_name": scenario, "raw_root": str(root), "files": [], "source_coverage": source_coverage}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() in IGNORED_SUFFIXES:
            continue
        inventory["files"].append({"path": str(path.relative_to(DATA_ROOT)).replace("\\", "/"), "size": path.stat().st_size, "selected": path.suffix.lower() != ".pcap" or True})
    inventory["event_count"] = total
    inventory["source_types"] = dict(merged_counts)
    return {"inventory": inventory, "extraction": extraction_status, "event_count": total, "source_types": dict(merged_counts), "event_output": str(event_output)}


def build() -> dict[str, Any]:
    DATASET_OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    remove_stale_combined_outputs()
    inventories: list[dict[str, Any]] = []
    statuses: list[dict[str, Any]] = []
    participant_summaries: dict[str, dict[str, Any]] = {}
    source_counts: Counter[str] = Counter()
    rules_metadata = suricata_rules_metadata()
    with temporary_work_directory("p050-event-build-") as temp:
        event_paths: dict[str, Path] = {}
        for participant, scenario, run in PARTICIPANTS:
            event_path = Path(temp) / f"{participant}_events.jsonl"
            metadata = build_participant(
                participant,
                scenario,
                run,
                rules_metadata,
                event_output_path=event_path,
            )
            participant_summaries[participant] = metadata
            event_paths[participant] = event_path
            source_counts.update(metadata["source_types"])
            inventories.append(metadata["inventory"])
            statuses.append(metadata["extraction"])

        inventory_path = DATASET_OUTPUT_ROOT / "p050_experiment3_source_inventory.json"
        inventory_path.write_text(json.dumps({"participants": inventories}, indent=2), encoding="utf-8")
        status_path = DATASET_OUTPUT_ROOT / "p050_experiment3_extraction_status.json"
        status_path.write_text(json.dumps({"participants": statuses}, indent=2), encoding="utf-8")
        participant_metadata = []
        inventory_by_participant = {item["participant_id"]: item for item in inventories}
        for participant, scenario, run in PARTICIPANTS:
            participant_status = next(item for item in statuses if item["participant_id"] == participant)
            metadata_coverage = inventory_by_participant[participant]["source_coverage"]
            participant_metadata.append(
                {
                    "participant_name": "P050",
                    "participant_id": participant,
                    "scenario_name": scenario,
                    "run": run,
                    "dataset_root": str(DATA_ROOT),
                    "event_count": participant_summaries[participant]["event_count"],
                    "source_types": json.dumps(participant_summaries[participant]["source_types"], separators=(",", ":")),
                    "host_event_count": metadata_coverage["host"]["event_count"],
                    "zeek_event_count": metadata_coverage["zeek"]["event_count"],
                    "suricata_event_count": metadata_coverage["suricata"]["event_count"],
                    "source_coverage": json.dumps(metadata_coverage, separators=(",", ":")),
                    "pcap_count": participant_status["pcap_count"],
                    "pcap_tools_status": json.dumps(participant_status["pcaps"], separators=(",", ":")),
                }
            )
        metadata_outputs: dict[str, str] = {}
        for row in participant_metadata:
            metadata_path = participant_metadata_path(row["participant_id"])
            write_participant_metadata(metadata_path, [row])
            metadata_outputs[row["participant_id"]] = str(metadata_path)
        csv_summary = export_csv_only(event_paths=event_paths)
    return {
        "event_count": sum(item["event_count"] for item in participant_summaries.values()),
        "participant_event_counts": {
            participant: item["event_count"] for participant, item in participant_summaries.items()
        },
        "inventory_output": str(inventory_path),
        "status_output": str(status_path),
        "participant_metadata_outputs": metadata_outputs,
        "csv_outputs": csv_summary["event_outputs"],
        "source_counts": dict(source_counts),
    }


def export_csv_only(
    *, refresh_schema: bool = False, event_paths: dict[str, Path] | None = None
) -> dict[str, Any]:
    DATASET_OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    schema = ensure_csv_schema(refresh=refresh_schema, event_paths=event_paths)
    participant_counts: dict[str, Counter[str]] = {}
    participant_totals: dict[str, int] = {}
    participant_csv_rows: dict[str, int] = {}
    participant_merges: dict[str, dict[str, Any]] = {}
    event_outputs: dict[str, str] = {}
    staged = _stage_csv_exports(schema, event_paths)
    for participant, scenario, run in PARTICIPANTS:
        input_path = (event_paths or {}).get(
            participant,
            participant_jsonl_path(participant),
        )
        csv_path = participant_csv_path(participant)
        _, _, total, counts, merge_summary = next(item for item in staged if item[1] == csv_path)
        participant_counts[participant] = counts
        participant_totals[participant] = total
        participant_csv_rows[participant] = int(merge_summary["output_row_count"])
        participant_merges[participant] = merge_summary
        event_outputs[participant] = str(csv_path)

    for temp_path, output_path, _, _, _ in staged:
        os.replace(temp_path, output_path)
    merge_report = {
        "strategy": "mutual-nearest Zeek/Suricata records sharing a PCAP, directed five-tuple, protocol, and one-second bucket; event type is not a match constraint",
        "timestamp_bucket_seconds": EVENT_TYPE_PAIRING_WINDOW_SECONDS,
        "participants": {
            participant: {
                **summary,
                "rows_reduction_percent": round(
                    (summary["rows_removed"] / summary["input_event_count"] * 100)
                    if summary["input_event_count"] else 0,
                    4,
                ),
            }
            for participant, summary in participant_merges.items()
        },
    }
    merge_report_path = DATASET_OUTPUT_ROOT / "p050_cross_source_merge_summary.json"
    merge_report_path.write_text(json.dumps(merge_report, indent=2) + "\n", encoding="utf-8")
    return {
        "event_count": sum(participant_totals.values()),
        "participant_event_counts": participant_totals,
        "participant_csv_row_counts": participant_csv_rows,
        "participant_cross_source_merge_counts": {
            participant: summary["pairs_by_matching_key"]
            for participant, summary in participant_merges.items()
        },
        "event_outputs": event_outputs,
        "schema_version": schema["schema_version"],
        "column_count": len(schema["columns"]),
        "schema_output": str(CSV_SCHEMA_PATH),
        "cross_source_merge_summary_output": str(merge_report_path),
        "source_counts": dict(sum(participant_counts.values(), Counter())),
    }


def infer_missing_source_file(event: dict[str, Any], root: Path) -> str | None:
    source_type = str(event.get("source_type") or "")
    if source_type in {"host_auth", "host_syslog"}:
        host = str(event.get("host") or "")
        filename = "auth.log" if source_type == "host_auth" else "syslog"
        candidate = root / host / filename if host else None
        if candidate is not None and not candidate.is_file():
            source_host = re.sub(r"^sec-user-workstation-", "sec-workstation-", host)
            alias_candidate = root / source_host / filename
            if alias_candidate.is_file():
                candidate = alias_candidate
    elif source_type.startswith("zeek_"):
        candidate = root / "zeek" / f"{source_type.removeprefix('zeek_')}.log"
    else:
        candidate = None
    if candidate is not None and candidate.is_file():
        return candidate.relative_to(root).as_posix()
    return None


def repair_saved_event_fields(
    event: dict[str, Any], participant: str, scenario: str, root: Path
) -> Counter[str]:
    repaired: Counter[str] = Counter()
    if event.get("participant_id") != participant:
        event["participant_id"] = participant
        repaired["participant_id"] += 1
    if event.get("scenario_name") != scenario:
        event["scenario_name"] = scenario
        repaired["scenario_name"] += 1
    if not event.get("source_file"):
        inferred = infer_missing_source_file(event, root)
        if inferred:
            event["source_file"] = inferred
            repaired["source_file"] += 1
    timestamp_epoch = _event_timestamp_seconds({"timestamp": event.get("timestamp")})
    if timestamp_epoch is not None and event.get("timestamp_epoch") != timestamp_epoch:
        event["timestamp_epoch"] = timestamp_epoch
        repaired["timestamp_epoch"] += 1
    event_id = canonical_event_id(event)
    if event.get("event_id") != event_id:
        event["event_id"] = event_id
        repaired["event_id"] += 1
    stable_record_id = stable_id("p050-record", event_id)
    if event.get("stable_record_id") != stable_record_id:
        event["stable_record_id"] = stable_record_id
        repaired["stable_record_id"] += 1
    return repaired


def validate_saved_event_stream(
    path: Path, participant: str, scenario: str, expected_count: int | None = None
) -> dict[str, Any]:
    seen_ids: set[str] = set()
    total = 0
    duplicate_ids = 0
    invalid_timestamps = 0
    timestamp_epoch_mismatches = 0
    out_of_order = 0
    missing_source_file = 0
    previous: float | None = None
    for event in iter_jsonl_events(path):
        total += 1
        if event.get("participant_id") != participant or event.get("scenario_name") != scenario:
            raise ValueError(f"participant/scenario mismatch at event {total} in {path.name}")
        event_id = str(event.get("event_id") or "")
        if not event_id:
            raise ValueError(f"missing event_id at event {total} in {path.name}")
        if event_id in seen_ids:
            duplicate_ids += 1
        seen_ids.add(event_id)
        timestamp = _event_timestamp_seconds({"timestamp": event.get("timestamp")})
        if timestamp is None:
            invalid_timestamps += 1
        else:
            if previous is not None and timestamp < previous - 1e-6:
                out_of_order += 1
            previous = timestamp
            epoch = event.get("timestamp_epoch")
            if not isinstance(epoch, (int, float)) or abs(float(epoch) - timestamp) > 2e-6:
                timestamp_epoch_mismatches += 1
        if not event.get("source_file"):
            missing_source_file += 1
    if expected_count is not None and total != expected_count:
        raise ValueError(f"event count changed in {path.name}: expected {expected_count}, got {total}")
    result = {
        "event_count": total,
        "duplicate_event_ids": duplicate_ids,
        "invalid_timestamps": invalid_timestamps,
        "timestamp_epoch_mismatches": timestamp_epoch_mismatches,
        "out_of_order_timestamps": out_of_order,
        "missing_source_file": missing_source_file,
    }
    if any(result[key] for key in (
        "duplicate_event_ids", "invalid_timestamps", "timestamp_epoch_mismatches", "out_of_order_timestamps"
    )):
        raise ValueError(f"integrity validation failed for {path.name}: {result}")
    return result


def repair_saved_event_integrity() -> dict[str, Any]:
    repair_totals: Counter[str] = Counter()
    participant_checks: dict[str, Any] = {}
    staged_jsonl: list[tuple[Path, Path]] = []
    with temporary_work_directory("experiment3-integrity-") as temp:
        work_root = Path(temp)
        for participant, scenario, run in PARTICIPANTS:
            input_path = participant_jsonl_path(participant)
            if not input_path.exists():
                raise FileNotFoundError(f"missing JSONL artifact: {input_path}")
            root = scenario_root(participant, scenario, run)
            temp_path = work_root / participant
            temp_path.mkdir()
            chunk: list[dict[str, Any]] = []
            run_paths: list[Path] = []
            total = 0

            def flush_chunk() -> None:
                if not chunk:
                    return
                run_path = temp_path / f"run-{len(run_paths):06d}.jsonl"
                write_sorted_run(chunk, run_path)
                run_paths.append(run_path)
                chunk.clear()

            for event in iter_jsonl_events(input_path):
                repair_totals.update(repair_saved_event_fields(event, participant, scenario, root))
                chunk.append(event)
                total += 1
                if len(chunk) >= MAX_EVENTS_PER_SORT_RUN:
                    flush_chunk()
            flush_chunk()
            repaired_path = temp_path / input_path.name
            merged_count, _ = merge_sorted_jsonl(run_paths, repaired_path)
            if merged_count != total:
                raise ValueError(f"event count changed while repairing {participant}")
            participant_checks[participant] = validate_saved_event_stream(
                repaired_path, participant, scenario, total
            )
            staged_jsonl.append((repaired_path, input_path))
        staged_paths = {
            participant: repaired_path
            for (repaired_path, _), (participant, _, _) in zip(staged_jsonl, PARTICIPANTS)
        }
        summary = export_csv_only(event_paths=staged_paths)
        replacement_status: dict[str, str] = {}
        for (repaired_path, input_path), (participant, _, _) in zip(staged_jsonl, PARTICIPANTS):
            try:
                os.replace(repaired_path, input_path)
                replacement_status[participant] = "replaced"
            except PermissionError:
                sidecar = input_path.with_name(input_path.stem + ".repaired.jsonl")
                shutil.copy2(repaired_path, sidecar)
                replacement_status[participant] = f"target_locked; repaired copy: {sidecar.name}"

    summary["integrity_repairs"] = dict(repair_totals)
    summary["integrity_checks"] = participant_checks
    summary["jsonl_replacement_status"] = replacement_status
    return summary


def repair_saved_outputs() -> dict[str, Any]:
    repaired_count = 0
    for participant, _, _ in PARTICIPANTS:
        input_path = participant_jsonl_path(participant)
        if not input_path.exists():
            raise FileNotFoundError(f"missing JSONL artifact: {input_path}")
        with temporary_work_directory(f"experiment3-repair-{participant}-") as temp:
            temp_path = Path(temp)
            chunk: list[dict[str, Any]] = []
            run_paths: list[Path] = []

            def flush_chunk() -> None:
                if not chunk:
                    return
                run_path = temp_path / f"run-{len(run_paths):06d}.jsonl"
                write_sorted_run(chunk, run_path)
                run_paths.append(run_path)
                chunk.clear()

            for event in iter_jsonl_events(input_path):
                repaired_count += repair_saved_suricata_flow_timestamp(event)
                chunk.append(event)
                if len(chunk) >= MAX_EVENTS_PER_SORT_RUN:
                    flush_chunk()
            flush_chunk()
            merge_sorted_jsonl(run_paths, input_path)

    summary = export_csv_only()
    summary["repaired_suricata_flow_timestamps"] = repaired_count
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the isolated Experiment 3 P050 cleaned and PCAP-enriched event stream.")
    parser.add_argument("--summary", action="store_true", help="Print the build summary as JSON.")
    parser.add_argument("--export-csv-only", action="store_true", help="Export CSVs from manually retained temporary JSONL intermediates; normal builds do not retain them.")
    parser.add_argument("--refresh-csv-schema", action="store_true", help="Re-discover fields from manually retained JSONL intermediates and increment the shared schema version.")
    parser.add_argument("--repair-saved-suricata-timestamps", action="store_true", help="Repair zero-time Suricata flow summaries from preserved flow.start values, then re-sort and rebuild saved CSV artifacts without rerunning PCAP tools.")
    parser.add_argument("--repair-saved-event-integrity", action="store_true", help="Restore participant/source identity, timestamp consistency, event ID uniqueness, and chronological order in saved P050 JSONL, then rebuild CSV without rerunning PCAP tools.")
    parser.add_argument("--update-et-open", action="store_true", help="Explicitly fetch/update ET Open rules with suricata-update; never run implicitly during a build.")
    parser.add_argument("--compare-p025-suricata", action="store_true", help="Replay the P025 Suricata PCAP with ET Open and write an isolated compatibility comparison report.")
    args = parser.parse_args()
    if args.update_et_open:
        print(json.dumps(prepare_et_open_rules(), indent=2))
        return
    if args.compare_p025_suricata:
        summary = compare_p025_suricata()
        print(json.dumps(summary, indent=2))
        return
    if args.repair_saved_suricata_timestamps:
        summary = repair_saved_outputs()
    elif args.repair_saved_event_integrity:
        summary = repair_saved_event_integrity()
    else:
        summary = export_csv_only(refresh_schema=args.refresh_csv_schema) if args.export_csv_only else build()
    if args.summary:
        print(json.dumps(summary, indent=2))
    else:
        output_paths = summary.get("csv_outputs", summary.get("event_outputs", {}))
        print("\n".join(output_paths.values()))


if __name__ == "__main__":
    main()
