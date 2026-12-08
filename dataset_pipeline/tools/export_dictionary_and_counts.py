from __future__ import annotations

import argparse
import csv
import json
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "p050_event_csv_schema.json"
OUTPUT_ROOT = ROOT / "outputs"
DATASET_OUTPUT_ROOT = OUTPUT_ROOT / "P050"
MASTER_DICTIONARY_PATH = ROOT / "notes" / "data_dictionary.csv"
PARTICIPANTS = ("user1025", "user3025")


def participant_output_dir(participant: str) -> Path:
    return DATASET_OUTPUT_ROOT / participant

# Longer prefixes come first so every CSV column is counted exactly once.
GROUPS = (
    ("Suricata", ("suricata_",)),
    ("Zeek", ("feature_zeek_", "zeek_")),
    ("Host logs", ("host_",)),
    ("Terminal recordings", ("terminal_",)),
    ("UAT", ("uat_",)),
    ("Background telemetry", ("background_telemetry_",)),
    ("Sensor packet", ("feature_sensor_packet_", "sensor_packet_")),
    ("APT repository", ("apt_repo_",)),
    ("Hacktools", ("hacktools_",)),
    ("Shared / normalized", ()),
)

BASE_MEANINGS = {
    "action_category": "Broad category of an operator action, when the source provides one.",
    "action_name": "Normalized name of the operator action.",
    "application": "Application associated with the operator activity.",
    "arguments": "Arguments associated with a command or operator action.",
    "attack_phase": "Attack-phase heuristic associated with the event; a source-supplied value is preserved, otherwise SANN rules infer it from action/event evidence.",
    "command": "Reconstructed or recorded command text.",
    "connection_history": "Zeek connection history string describing observed connection behavior.",
    "dest_ip": "Destination IP address in the event's common endpoint representation.",
    "dest_port": "Destination transport port in the common endpoint representation.",
    "detection_source": "Sensor or mechanism that produced the detection/event.",
    "duration_seconds": "Event or connection duration in seconds, when available.",
    "event_type": "Normalized event type; source-specific Zeek and Suricata event types have separate columns on merged rows.",
    "missed_bytes": "Number of bytes the source reports as missed or not observed.",
    "mitre_tactic": "MITRE ATT&CK tactic ID supplied by the source or inferred by SANN's heuristic rules; not ground truth.",
    "mitre_technique": "MITRE ATT&CK technique ID supplied by the source or inferred by SANN's heuristic rules; not ground truth.",
    "process_id": "Operating-system process identifier associated with the event, when available.",
    "result": "Outcome or result reported for an action or event.",
    "service": "Application/service protocol identified for a connection or event.",
    "source_host": "Host associated with the event's source side or generating system.",
    "src_ip": "Source IP address in the event's common endpoint representation.",
    "src_port": "Source transport port in the common endpoint representation.",
    "timestamp_utc": "Event timestamp normalized to UTC ISO-8601 format.",
    "tool": "Tool or executable associated with an operator action.",
    "transaction_id": "Application-protocol transaction identifier, when supplied by the source.",
    "typed_text": "Text reconstructed from UAT key events or recorded as typed input.",
    "user": "Username or participant identity associated with the event.",
    "window_title": "Application window title associated with operator activity.",
    "working_dir": "Working directory associated with a terminal command, when recoverable.",
}

PHASE_MEANINGS = {
    "reconnaissance": "Collect information about targets and exposed services.",
    "resource_development": "Establish or acquire resources used to support operations.",
    "initial_access": "Attempt to gain an initial foothold in a target environment.",
    "execution": "Run commands or code in the target environment.",
    "persistence": "Maintain access across interruptions or restarts.",
    "privilege_escalation": "Gain higher-level permissions.",
    "defense_evasion": "Avoid or impair defensive monitoring and controls.",
    "credential_access": "Obtain, steal, or use credentials.",
    "discovery": "Learn about systems, accounts, processes, or resources.",
    "lateral_movement": "Move between systems or accounts in an environment.",
    "collection": "Gather data of interest before further use or transfer.",
    "command_and_control": "Communicate with a remote operator-controlled system.",
    "exfiltration": "Transfer collected data out of the environment.",
    "impact": "Disrupt, damage, or otherwise affect systems or data.",
    "recon": "Legacy SANN shorthand for reconnaissance, used by a notice-specific override.",
    "unknown": "SANN's heuristic rules did not produce a phase; this is not a benign verdict.",
}

TACTIC_MEANINGS = {
    "TA0043": "Reconnaissance", "TA0042": "Resource Development", "TA0001": "Initial Access",
    "TA0002": "Execution", "TA0003": "Persistence", "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion", "TA0006": "Credential Access", "TA0007": "Discovery",
    "TA0008": "Lateral Movement", "TA0009": "Collection", "TA0011": "Command and Control",
    "TA0010": "Exfiltration", "TA0040": "Impact",
}

TECHNIQUE_MEANINGS = {
    "T1046": "Network Service Discovery", "T1018": "Remote System Discovery",
    "T1595": "Active Scanning", "T1190": "Exploit Public-Facing Application",
    "T1110": "Brute Force", "T1203": "Exploitation for Client Execution",
    "T1021": "Remote Services", "T1021.004": "SSH", "T1078": "Valid Accounts",
    "T1098": "Account Manipulation", "T1570": "Lateral Tool Transfer",
    "T1059": "Command and Scripting Interpreter", "T1033": "System Owner/User Discovery",
    "T1057": "Process Discovery", "T1083": "File and Directory Discovery",
    "T1548": "Abuse Elevation Control Mechanism", "T1548.003": "Sudo and Sudo Caching",
    "T1053": "Scheduled Task/Job", "T1547": "Boot or Logon Autostart Execution",
    "T1136": "Create Account", "T1560": "Archive Collected Data",
    "T1048": "Exfiltration Over Alternative Protocol", "T1070": "Indicator Removal",
    "T1562": "Impair Defenses", "T1610": "Deploy Container", "T1204": "User Execution",
    "T1005": "Data from Local System", "T1040": "Network Sniffing", "T1071": "Application Layer Protocol",
}

ACTION_CATEGORY_MEANINGS = {
    "behavior": "Behavioral or participant action record.", "network": "Network communication or flow activity.",
    "web_access": "Web request or web-resource access activity.",
    "authentication": "Authentication, login, or session activity.",
    "file_transfer": "Observed file transfer or file-related activity.",
    "detection": "Sensor-generated alert or notice.", "execution": "Command or code execution activity.",
    "tool_download": "Tool or package download/access activity.", "media": "Media artifact or recording activity.",
    "system": "System, sensor, or runtime event.", "persistence": "Account, service, or persistence-related action.",
    "ui_activity": "User-interface interaction.", "initial_access": "Initial-access activity label from a source parser.",
}

ACTION_NAME_MEANINGS = {
    "terminal_command": "A submitted command reconstructed from a terminal recording.",
    "ui_activity": "An operator interaction reconstructed from UAT data.",
    "ids_alert": "An IDS alert event; SANN maps this heuristically to discovery or lateral movement.",
    "http_traffic": "HTTP activity; SANN applies its HTTP-specific heuristic.",
    "http_request": "HTTP request observed by Zeek.",
    "ssh_session": "SSH session observed by Zeek.",
    "suricata_ssh": "SSH event observed by Suricata.",
    "dns_query": "DNS or mDNS query event.",
    "flow": "Network connection/flow record.",
    "file_detected": "File-related sensor record or observation.",
    "ids_notice": "Zeek notice event.",
    "capture_loss": "Zeek capture-loss telemetry; SANN maps the action label to defense evasion.",
    "suricata_anomaly": "Suricata anomaly record; SANN maps the action label to defense evasion.",
    "ids_stats": "Sensor statistics record.",
    "system_telemetry": "Zeek telemetry record.",
    "network_anomaly": "Zeek unusual-network-activity record.",
    "session": "Host login/session event; SANN may use raw text to infer a phase.",
    "sudo_execution": "Host authentication record indicating sudo command execution.",
    "sudo_session": "Host authentication record indicating a sudo session.",
    "login": "Host authentication record indicating a successful login.",
    "failed_login": "Host authentication record indicating a failed login.",
    "user_created": "Host record indicating user creation.",
    "password_changed": "Host record indicating a password change.",
    "python_execution": "Python execution activity.",
    "tool_accessed": "Tool access activity.",
    "cron_job": "Cron/scheduled-job activity.",
    "syslog_event": "Host syslog event selected by the SANN-specific raw-text rule.",
    "sensor_packet": "Sensor packet/log event selected for SANN-specific analysis.",
}

SOURCE_TYPE_MEANINGS = {
    "host_auth": "Host authentication and login/session records.",
    "host_syslog": "Host system log records.",
    "zeek_conn": "Zeek connection/flow records.",
    "zeek_dns": "Zeek DNS records.",
    "zeek_http": "Zeek HTTP records.",
    "zeek_ssh": "Zeek SSH records.",
    "zeek_notice": "Zeek notice records.",
    "suricata_event": "Suricata EVE event records.",
    "uat": "User action tracking records, including typed/UI actions.",
    "terminal_recording": "Terminal cast/session and reconstructed command records.",
    "background_telemetry": "Background system/network telemetry records.",
    "apt_repo": "APT repository activity records.",
    "hacktools": "Hacktools web/request activity records.",
    "sensor_packet": "Sensor packet/log records retained by the P050 pipeline.",
}

P003_EXTENSION_MEANINGS = {
    "background_telemetry_action": "Descriptive action text reported with a background telemetry record; it is not an action outcome.",
    "background_telemetry_features_component": "Component label extracted from a background telemetry feature record.",
    "background_telemetry_features_subcomponent": "Subcomponent label extracted from a background telemetry feature record.",
    "feature_sensor_packet_payload_message": "Message text extracted from sensor packet payload evidence.",
    "feature_sensor_packet_payload_nobanner": "Boolean-like feature emitted under the source name `nobanner`; its exact rule is source-defined and not documented in the export.",
    "suricata_runtime_features_component": "Component or subsystem label parsed from a Suricata runtime log entry.",
    "suricata_runtime_features_level": "Level/category text parsed from a Suricata runtime log entry; source values may be labels such as `Config`.",
    "suricata_runtime_features_message": "Message text parsed from a Suricata runtime log entry.",
    "suricata_runtime_features_thread": "Suricata runtime thread name associated with a log entry.",
    "zeek_http_origin": "HTTP Origin request-header value from a Zeek HTTP record; distinct from the Referer header.",
}

P003_SURICATA_STAT_FIELDS = (
    "suricata_stats_app_layer_error_bittorrent_dht_gap",
    "suricata_stats_app_layer_error_dhcp_gap",
    "suricata_stats_app_layer_error_ike_gap",
    "suricata_stats_app_layer_error_imap_alloc",
    "suricata_stats_app_layer_error_imap_gap",
    "suricata_stats_app_layer_error_imap_internal",
    "suricata_stats_app_layer_error_imap_parser",
    "suricata_stats_app_layer_error_ntp_gap",
    "suricata_stats_app_layer_error_quic_gap",
    "suricata_stats_app_layer_error_sip_alloc",
    "suricata_stats_app_layer_error_sip_gap",
    "suricata_stats_app_layer_error_sip_internal",
    "suricata_stats_app_layer_error_sip_parser",
    "suricata_stats_app_layer_error_snmp_gap",
    "suricata_stats_app_layer_error_tftp_gap",
    "suricata_stats_app_layer_flow_sip",
    "suricata_stats_app_layer_tx_imap",
    "suricata_stats_app_layer_tx_sip",
    "suricata_stats_capture_afpacket_busy_loop_avg",
    "suricata_stats_capture_afpacket_poll_data",
    "suricata_stats_capture_afpacket_poll_errors",
    "suricata_stats_capture_afpacket_poll_signal",
    "suricata_stats_capture_afpacket_poll_timeout",
    "suricata_stats_capture_afpacket_polls",
    "suricata_stats_capture_afpacket_send_errors",
    "suricata_stats_capture_errors",
    "suricata_stats_capture_kernel_drops",
    "suricata_stats_capture_kernel_packets",
    "suricata_stats_defrag_max_frag_hits",
    "suricata_stats_tcp_pseudo_failed",
)
P003_EXTENSION_MEANINGS.update({
    column: "Suricata runtime statistics metric for "
    + column.removeprefix("suricata_stats_").replace("_", " ")
    + "; numeric meaning, units, and reset scope are source-defined."
    for column in P003_SURICATA_STAT_FIELDS
})
P003_EXTENSION_ROLE = "Observation / data (P003 extension; not in P050 CSV)"


def ordered_dictionary_columns(
    columns: list[str], data_columns: set[str], metadata_columns: set[str]
) -> list[str]:
    extension_names = set(P003_EXTENSION_MEANINGS)
    collisions = extension_names & set(columns)
    if collisions:
        raise ValueError(f"P003 extension fields already exist in P050 schema: {sorted(collisions)}")
    if not data_columns:
        raise ValueError("schema has no data columns")
    if set(columns) != data_columns | metadata_columns:
        raise ValueError("schema columns do not match data/metadata columns")
    return sorted(set(columns) | extension_names)


def extension_meaning(column: str) -> str:
    return P003_EXTENSION_MEANINGS[column]


def value_meanings(column: str) -> str:
    if column == "feature_sensor_packet_payload_nobanner":
        return "Source-emitted boolean-like feature value; preserve the source value because its exact rule is not documented."
    if column.startswith("suricata_stats_"):
        return "Source-reported runtime statistic; units and reset scope depend on the Suricata version and capture mode."
    if column.endswith("_availability"):
        return (
            "0 = absent/unavailable; 1 = original/raw records present; 2 = generated records present. "
            "For a family containing both raw and generated records, 2 takes precedence; use per-event "
            "source_origin/extraction_method to distinguish individual records."
        )
    if column == "attack_phase":
        return "; ".join(f"{value} = {meaning}" for value, meaning in PHASE_MEANINGS.items())
    if column == "mitre_tactic":
        return "; ".join(f"{value} = {meaning}" for value, meaning in TACTIC_MEANINGS.items())
    if column == "mitre_technique":
        return "; ".join(f"{value} = {meaning}" for value, meaning in TECHNIQUE_MEANINGS.items())
    if column == "action_category":
        return "; ".join(f"{value} = {meaning}" for value, meaning in ACTION_CATEGORY_MEANINGS.items())
    if column == "action_name":
        return "; ".join(f"{value} = {meaning}" for value, meaning in ACTION_NAME_MEANINGS.items()) + "; other values are source-derived labels and are not verdicts."
    if column == "source_type":
        return "; ".join(f"{value} = {meaning}" for value, meaning in SOURCE_TYPE_MEANINGS.items()) + "; other values identify additional source families."
    if column == "source_origin":
        return (
            "original_source = retained from an input file; pcap_zeek = generated by Zeek from PCAP; "
            "pcap_suricata = generated by Suricata from PCAP; pcap_zeek+pcap_suricata = paired records "
            "from both tools. Other values are pipeline/source-specific provenance labels."
        )
    if column == "extraction_method":
        return (
            "existing_manifest_parser = parsed original selected source; experiment3_operator_parser = "
            "reconstructed UAT/terminal actions; zeek/suricata = corresponding PCAP tool output; "
            "zeek+suricata = paired records. Other values identify the parser that produced the event."
        )
    if column in {"result", "tool"}:
        return "Source-defined categorical/text value; exact values depend on the event and are not a fixed closed vocabulary."
    if column.endswith("_event_type") or column == "event_type":
        return "Event subtype from the named source. For example, Zeek conn/http/ssh identify connection, HTTP, and SSH logs; Suricata alert/http/dns/flow identify EVE record types. These are event kinds, not verdicts."
    if column.endswith(("_present", "_success", "_failed", "_enabled", "_established", "_resumed")) or column.startswith("is_"):
        return "Boolean indicator: 0 = false/not observed; 1 = true/observed. Blank means no value was recorded, not false."
    if column in {"attack_phase", "mitre_tactic", "mitre_technique", "action_category", "action_name", "source_type"}:
        return "See the value mapping for this field."
    return "Not a closed category; values are source-provided text, identifiers, timestamps, or numeric measurements as described."

METADATA_MEANINGS = {
    "available_fields_json": "JSON list of fields available on the original event record.",
    "event_id": "Deterministic identifier for this exported event record.",
    "event_session_id": "Session identifier associated with the source event, if present.",
    "event_summary": "Short normalized textual summary of the event.",
    "extraction_method": "Method used to obtain or reconstruct this event.",
    "missing_fields_json": "JSON list of expected or relevant fields absent from this event.",
    "parser": "Parser that interpreted the source record.",
    "participant_id": "P050 participant identifier for this row.",
    "pcap_source_file": "PCAP file used to generate or associate this network event, when applicable.",
    "project_id": "Project or dataset identifier carried by the event.",
    "role": "Normalized functional role assigned to the event or entity.",
    "scenario_name": "P050 scenario/run name for this participant data.",
    "session_id": "Terminal/operator or application session identifier.",
    "source_file": "Source file for a single-source row; blank on paired rows where source-specific file columns are used.",
    "source_id": "Identifier for the source stream or source-file family.",
    "source_origin": "Whether the record came from an original source or was generated/derived.",
    "source_row": "Line, row, or event index within the source file when available.",
    "source_type": "Normalized source family that produced the event.",
    "stable_record_id": "Stable identifier used to order or track the record across exports.",
    "timestamp_epoch": "Event timestamp as Unix seconds; aligned with timestamp_utc.",
}

FIELD_WORDS = {
    "src": "source", "dst": "destination", "orig": "originator", "resp": "responder",
    "h": "host address", "p": "port", "uid": "UID", "id": "identifier",
    "ts": "timestamp", "ip": "IP", "http": "HTTP", "dns": "DNS", "tls": "TLS",
    "ssh": "SSH", "tcp": "TCP", "udp": "UDP", "json": "JSON", "rr": "resource record",
    "rdata": "record data", "rtt": "round-trip time", "pkts": "packets",
    "bytes": "bytes", "proto": "protocol", "qtype": "query type", "qclass": "query class",
    "rcode": "response code", "uri": "URI", "ua": "user agent", "md5": "MD5",
    "sha1": "SHA-1", "sha256": "SHA-256", "mitre": "MITRE", "fuid": "file UID",
}

ZEEK_FAMILIES = (
    "capture_loss", "conn", "dhcp", "dns", "files", "ftp", "http", "irc", "kerberos",
    "modbus", "mysql", "notice", "ntlm", "radius", "rdp", "sip", "smb", "smtp",
    "snmp", "ssh", "ssl", "stats", "telemetry", "weird", "x509",
)

SURICATA_TYPES = (
    "app_layer_events", "fileinfo", "netflow", "bittorrent", "dcerpc", "suricata", "anomaly",
    "metadata", "response", "transaction", "websocket", "timestamp", "availability", "community",
    "direction", "extraction", "event", "source", "stats", "alert", "drop", "flow", "dns",
    "http", "tls", "ssh", "ftp", "smtp", "smb", "dhcp", "ntp", "tcp", "udp", "icmp",
    "arp", "ip", "frame", "vlan", "modbus", "dnp3", "enip", "ike", "krb5", "ldap", "mqtt",
    "nfs", "pgsql", "pop3", "quic", "rdp", "rfb", "sip", "snmp", "tftp", "tx", "doh2",
)


def words(value: str) -> str:
    value = re.sub(r"_json$", " JSON", value)
    tokens = value.split("_")
    return " ".join(FIELD_WORDS.get(token, token) for token in tokens)


def group_for(column: str) -> str:
    for group, prefixes in GROUPS:
        if any(column.startswith(prefix) for prefix in prefixes):
            return group
    return "Shared / normalized"


def column_meaning(column: str, group: str, role: str) -> str:
    if column in METADATA_MEANINGS:
        return METADATA_MEANINGS[column]
    if column in BASE_MEANINGS:
        return BASE_MEANINGS[column]
    if column.endswith("_availability"):
        return "Source-family availability code: 0 absent, 1 raw/original records present, 2 generated records present."
    if column.endswith("_available_fields_json"):
        return "JSON list of fields available in this source-specific record."
    if column.endswith("_missing_fields_json"):
        return "JSON list of fields missing from this source-specific record."
    if column.endswith("_source_file"):
        return "Source-specific file path/name for this sensor's record; retained separately when Zeek and Suricata are paired."
    if column.endswith("_source_row"):
        return "Source-specific line or record index within this sensor's source file."
    if column.endswith("_event_id"):
        return "Source-specific event identifier for this sensor record."
    if column.endswith("_source_id"):
        return "Identifier for this sensor's source stream or source-file family."
    if column.endswith("_source_origin"):
        return "Whether this sensor record came from an original or generated/derived source."
    if column.endswith("_extraction_method"):
        return "Method used to extract or generate this sensor record."
    if column.endswith("_event_type"):
        return "Source-specific event type, kept separate to avoid Zeek/Suricata event-type collisions."
    if column.endswith("_timestamp_utc"):
        return "Timestamp of this source's record in UTC; separate from the other sensor's timestamp on paired rows."
    if column.endswith("_transaction_id"):
        return "Source-specific application transaction identifier."
    if column.startswith("feature_zeek_"):
        return f"Derived feature from Zeek evidence: {words(column.removeprefix('feature_zeek_'))}."
    if column.startswith("feature_sensor_packet_"):
        return f"Derived feature from sensor packet evidence: {words(column.removeprefix('feature_sensor_packet_'))}."
    if column.startswith("host_features_"):
        return f"Derived host-log indicator/value: {words(column.removeprefix('host_features_'))}."
    if column.startswith("suricata_"):
        remainder = column.removeprefix("suricata_")
        record_type = next((name for name in SURICATA_TYPES if remainder == name or remainder.startswith(name + "_")), None)
        if record_type:
            field = remainder[len(record_type):].lstrip("_")
            if field:
                return f"{words(field).capitalize()} value from the Suricata EVE {record_type} record."
            return f"Record/type value for the Suricata EVE {record_type} event."
        return f"Suricata EVE field `{words(remainder)}` preserved from the source record."
    if column.startswith("zeek_"):
        remainder = column.removeprefix("zeek_")
        family = next((name for name in ZEEK_FAMILIES if remainder == name or remainder.startswith(name + "_")), None)
        if family:
            field = remainder[len(family):].lstrip("_")
            if field:
                return f"{words(field).capitalize()} value from the Zeek {family}.log record."
            return f"Record/type value from the Zeek {family}.log stream."
        return f"Zeek source-specific field `{words(remainder)}` preserved from its log record."
    if group == "Shared / normalized":
        return f"Shared or normalized event field: {words(column)}."
    source = {
        "Host logs": "host log", "Terminal recordings": "terminal recording",
        "UAT": "UAT activity record", "Background telemetry": "background telemetry record",
        "Sensor packet": "sensor packet record", "APT repository": "APT repository activity record",
        "Hacktools": "Hacktools record",
    }.get(group, group)
    if role == "Metadata / provenance":
        return f"{source.capitalize()} provenance or source-specific record metadata: {words(column)}."
    return f"{words(column).capitalize()} value recorded in the {source}."


def source_event_counts() -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = {}
    for participant in PARTICIPANTS:
        path = participant_output_dir(participant) / f"p050_{participant}_participant_metadata.csv"
        with path.open("r", encoding="utf-8-sig", newline="") as file:
            rows = list(csv.DictReader(file))
        if len(rows) != 1:
            raise ValueError(f"Expected one participant metadata row in {path}, found {len(rows)}")
        row = rows[0]
        source_types = json.loads(row.get("source_types") or "{}")
        grouped: Counter[str] = Counter()
        for source_type, count in source_types.items():
            if source_type.startswith("suricata"):
                group = "Suricata"
            elif source_type.startswith("zeek_"):
                group = "Zeek"
            elif source_type.startswith("host_"):
                group = "Host logs"
            elif source_type == "terminal_recording":
                group = "Terminal recordings"
            elif source_type == "uat":
                group = "UAT"
            elif source_type == "background_telemetry":
                group = "Background telemetry"
            elif source_type == "sensor_packet":
                group = "Sensor packet"
            elif source_type == "apt_repo":
                group = "APT repository"
            elif source_type == "hacktools":
                group = "Hacktools"
            else:
                raise ValueError(
                    f"Unmapped source type {source_type!r} in {path}; add it to the source grouping rules"
                )
            grouped[group] += int(count)
        event_count = int(row["event_count"])
        if sum(grouped.values()) != event_count:
            raise ValueError(
                f"{participant} metadata event_count is {event_count}, but source_types sum to "
                f"{sum(grouped.values())}"
            )
        counts[participant] = dict(grouped)
    return counts


def validate_event_csv_headers(columns: list[str]) -> None:
    for participant in PARTICIPANTS:
        path = participant_output_dir(participant) / f"p050_{participant}_experiment3_events.csv"
        with path.open("r", encoding="utf-8-sig", newline="") as file:
            actual = next(csv.reader(file), None)
        if actual != columns:
            raise ValueError(
                f"{path.name} header does not match the versioned schema "
                f"(expected {len(columns)} columns, found {len(actual or [])})"
            )


def build_outputs() -> tuple[Path, Path]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    with MASTER_DICTIONARY_PATH.open("r", encoding="utf-8-sig", newline="") as file:
        dictionary_rows = list(csv.DictReader(file))
    columns = [row["column_name"] for row in dictionary_rows]
    if not columns or len(columns) != len(set(columns)):
        raise ValueError("canonical data dictionary is empty or contains duplicate columns")
    data_columns = {
        row["column_name"] for row in dictionary_rows
        if row.get("column_role", "").startswith("Observation / data")
    }
    metadata_columns = set(columns) - data_columns
    validate_event_csv_headers(columns)
    DATASET_OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    dictionary_path = MASTER_DICTIONARY_PATH
    counts_path = DATASET_OUTPUT_ROOT / f"p050_column_and_event_counts_v{schema['schema_version']}.csv"
    event_counts = source_event_counts()

    group_columns: dict[str, list[str]] = {name: [] for name, _ in GROUPS}
    for column in columns:
        group_columns[group_for(column)].append(column)
    total_events = {
        participant: sum(values.values())
        for participant, values in event_counts.items()
    }
    with counts_path.open("w", encoding="utf-8-sig", newline="") as file:
        fields = (
            "source_group", "column_prefixes", "csv_column_count", "data_column_count",
            "metadata_provenance_column_count", "user1025_event_count", "user3025_event_count",
            "count_note",
        )
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        for group, prefixes in GROUPS:
            selected = group_columns[group]
            if not selected:
                continue
            note = "Counts are columns in the shared CSV schema; event counts are source records before Zeek/Suricata row pairing."
            if group == "Shared / normalized":
                note = "Shared fields can be populated by multiple source families; event counts show all source records and are not additive with source-group rows."
            writer.writerow({
                "source_group": group,
                "column_prefixes": "; ".join(prefixes) if prefixes else "(no dedicated prefix; common fields)",
                "csv_column_count": len(selected),
                "data_column_count": sum(name in data_columns for name in selected),
                "metadata_provenance_column_count": sum(name in metadata_columns for name in selected),
                "user1025_event_count": total_events["user1025"] if group == "Shared / normalized" else event_counts["user1025"].get(group, 0),
                "user3025_event_count": total_events["user3025"] if group == "Shared / normalized" else event_counts["user3025"].get(group, 0),
                "count_note": note,
            })
    shutil.copyfile(counts_path, DATASET_OUTPUT_ROOT / "p050_column_and_event_counts.csv")
    return dictionary_path, counts_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate the shared data dictionary and export P050 source counts.")
    parser.parse_args()
    dictionary, counts = build_outputs()
    print(json.dumps({"data_dictionary": str(dictionary), "column_and_event_counts": str(counts)}, indent=2))


if __name__ == "__main__":
    main()
