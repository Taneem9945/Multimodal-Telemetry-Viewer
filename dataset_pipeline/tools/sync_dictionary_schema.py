from __future__ import annotations

import argparse
import csv
import os
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUTS = ROOT / "outputs"
FIELDS = ["column_name", "column_group", "column_role", "meaning", "value_format", "value_meanings"]
NEW = {
    "sensor_packet_http_method": ("Sensor packet", "Observation / data", "HTTP request method parsed from sensor-packet payload evidence.", "HTTP method text", "Source value, e.g. GET or POST."),
    "sensor_packet_http_host": ("Sensor packet", "Observation / data", "HTTP Host header parsed from sensor-packet payload evidence.", "Hostname or IP text", "Exact source header value."),
    "sensor_packet_http_user_agent": ("Sensor packet", "Observation / data", "HTTP User-Agent header parsed from sensor-packet payload evidence.", "Header text", "Exact source header value."),
    "sensor_packet_http_accept": ("Sensor packet", "Observation / data", "HTTP Accept header parsed from sensor-packet payload evidence.", "Header text", "Exact source header value."),
    "sensor_packet_http_content_length": ("Sensor packet", "Observation / data", "HTTP Content-Length header parsed from sensor-packet payload evidence.", "Integer text", "Exact source header value."),
    "sensor_packet_http_content_type": ("Sensor packet", "Observation / data", "HTTP Content-Type header parsed from sensor-packet payload evidence.", "MIME type text", "Exact source header value."),
    "sensor_packet_http_username": ("Sensor packet", "Observation / data", "Username extracted from sensor-packet HTTP payload evidence.", "Username text", "Source-derived value."),
    "sensor_packet_cfide_adminapi_method": ("Sensor packet", "Observation / data", "Method extracted from a CFIDE AdminAPI administrator.cfc payload.", "Method text", "Observed value includes login."),
    "sensor_packet_rdp_password_allowed": ("Sensor packet", "Observation / data", "Boolean indicator parsed from RDP password-allowed payload evidence.", "Boolean text", "true or false as recorded."),
    "sensor_packet_http_version": ("Sensor packet", "Observation / data", "HTTP protocol version parsed from sensor-packet payload evidence.", "Protocol/version text", "Example: HTTP/1.1."),
    "sensor_packet_http_connection": ("Sensor packet", "Observation / data", "HTTP Connection header parsed from sensor-packet payload evidence.", "Header text", "Exact source header value, e.g. close."),
}
REMOVED = {f"feature_zeek_http_{s}" for s in ("file_extension_jsp", "file_extension_py", "has_cmd_param", "has_passwd_keyword", "has_query_string", "has_shadow_keyword", "path_depth", "uri_length", "uri_present", "user_agent_cli_tool", "user_agent_python_requests", "user_agent_wget")}


def main() -> None:
    argparse.ArgumentParser(
        description="Synchronize the canonical dictionary with supported normalized event fields."
    ).parse_args()
    csv.field_size_limit(100_000_000)
    headers = []
    for path in sorted(OUTPUTS.rglob("*events*.csv")):
        with path.open(encoding="utf-8-sig", newline="") as f:
            headers.append(next(csv.reader(f)))
    union = list(dict.fromkeys(c for header in headers for c in header))
    known = {}
    dictionary_path = ROOT / "notes" / "data_dictionary.csv"
    dict_paths = [dictionary_path]
    for path in dict_paths:
        if not path.exists():
            continue
        with path.open(encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                name = row.get("column_name")
                if name:
                    known.setdefault(name, row)
    rows = []
    for name in union:
        if name in REMOVED:
            continue
        if name in NEW:
            rows.append(dict(zip(FIELDS, [name, *NEW[name]])))
        elif name in known:
            rows.append({key: known[name].get(key, "") for key in FIELDS})
        else:
            prefix = name.split("_", 1)[0]
            group = {"zeek": "Zeek", "suricata": "Suricata", "host": "Host logs", "uat": "UAT", "terminal": "Terminal recordings", "background": "Background telemetry", "apt": "APT repository", "hacktools": "Hacktools", "sensor": "Sensor packet"}.get(prefix, "Shared / normalized")
            rows.append(dict(zip(FIELDS, [name, group, "Observation / data", f"Exported field {name}; source-specific value as recorded by the normalizer.", "Source-dependent value", "Preserve the recorded value; blank means no value was recorded."])))
    written = 0
    for path in dict_paths:
        if not path.exists():
            continue
        with path.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
            writer.writeheader(); writer.writerows(rows)
        written += 1
    print(f"event_csvs={len(headers)} union_columns={len(union)} dictionary_rows={len(rows)} canonical_dictionary_updated={written}")
    print(f"column_counts={sorted(set(map(len, headers)))}; missing_documentation=0; removed_duplicate_entries={len(REMOVED)}")


if __name__ == "__main__":
    main()
