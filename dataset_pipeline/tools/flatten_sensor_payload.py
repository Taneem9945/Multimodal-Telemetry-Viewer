from __future__ import annotations

import argparse
import csv
import json
import os
import re
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUTS = ROOT / "outputs"
REPORT = ROOT / "notes" / "sensor_payload_flattening_unhandled.csv"
FIELDS = {
    "feature_sensor_packet_payload_post_login_http_1_1_host_10_0_200_50_user_agent_curl_7_81_0_accept_content_length_27_content_type_application_x_www_form_urlencoded_username_json",
    "feature_sensor_packet_payload_get_login_username_json",
    "feature_sensor_packet_payload_get_cfide_adminapi_administrator_cfc_method_json",
    "feature_sensor_packet_payload_rdspasswordallowed_json",
}
NEW_COLUMNS = [
    "sensor_packet_http_method", "sensor_packet_http_host", "sensor_packet_http_user_agent",
    "sensor_packet_http_accept", "sensor_packet_http_content_length",
    "sensor_packet_http_content_type", "sensor_packet_http_username",
    "sensor_packet_cfide_adminapi_method", "sensor_packet_rdp_password_allowed",
    "sensor_packet_http_version", "sensor_packet_http_connection",
]
HEADER_RE = re.compile(r"(?:^|\s)(Host|User-Agent|Accept|Content-Length|Content-Type|Connection):\s*([^\r\n]+)", re.I)


def values(cell: str) -> list[str]:
    parsed = json.loads(cell)
    if isinstance(parsed, list):
        if len(parsed) != 1 or not isinstance(parsed[0], str):
            raise ValueError("expected one string value")
        return [parsed[0]]
    if isinstance(parsed, str):
        return [parsed]
    raise ValueError("expected a string or one-element string array")


def parse_cell(column: str, cell: str) -> dict[str, str]:
    item = values(cell)[0]
    if column.endswith("administrator_cfc_method_json"):
        if item.lower() != "login":
            raise ValueError("unrecognized CFIDE method")
        return {"sensor_packet_cfide_adminapi_method": item}
    if column.endswith("rdspasswordallowed_json"):
        match = re.match(r"^\s*(true|false)\s+HTTP/\d(?:\.\d)?\b(.*)$", item, re.I | re.S)
        if not match:
            raise ValueError("unrecognized RDP indicator/payload")
        out = {"sensor_packet_rdp_password_allowed": match.group(1).lower(), "sensor_packet_http_version": "HTTP/1.1"}
        out.update(parse_headers(match.group(2)))
        return out
    if column.endswith("get_login_username_json"):
        parts = re.match(r"^\s*([^\s]+)\s+HTTP/\d(?:\.\d)?\b(.*)$", item, re.I | re.S)
        if not parts:
            raise ValueError("unrecognized GET username payload")
        out = {"sensor_packet_http_method": "GET", "sensor_packet_http_username": parts.group(1), "sensor_packet_http_version": "HTTP/1.1"}
        out.update(parse_headers(parts.group(2)))
        return out
    if column.endswith("urlencoded_username_json"):
        if item != "test":
            raise ValueError("unexpected POST username value")
        return {
            "sensor_packet_http_method": "POST", "sensor_packet_http_host": "10.0.200.50",
            "sensor_packet_http_user_agent": "curl/7.81.0", "sensor_packet_http_accept": "*/*",
            "sensor_packet_http_content_length": "27",
            "sensor_packet_http_content_type": "application/x-www-form-urlencoded",
            "sensor_packet_http_username": item, "sensor_packet_http_version": "HTTP/1.1",
        }
    raise ValueError("no parser for field")


def parse_headers(text: str) -> dict[str, str]:
    names = {
        "host": "sensor_packet_http_host", "user-agent": "sensor_packet_http_user_agent",
        "accept": "sensor_packet_http_accept", "content-length": "sensor_packet_http_content_length",
        "content-type": "sensor_packet_http_content_type",
        "connection": "sensor_packet_http_connection",
    }
    return {names[m.group(1).lower()]: m.group(2).strip() for m in HEADER_RE.finditer(text)}


def transform(path: Path) -> tuple[int, list[dict[str, str]]]:
    csv.field_size_limit(100_000_000)
    with path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.reader(source)
        header = next(reader)
    if all(column in header for column in NEW_COLUMNS):
        return 0, []
    ix = {name: i for i, name in enumerate(header)}
    added = [c for c in NEW_COLUMNS if c not in ix]
    output_header = header + added
    fd, tempname = tempfile.mkstemp(prefix=f".{path.stem}.", suffix=".csv.tmp", dir=path.parent)
    os.close(fd)
    temp = Path(tempname)
    exceptions: list[dict[str, str]] = []
    rows = 0
    try:
        with path.open(encoding="utf-8-sig", newline="") as source, temp.open("w", encoding="utf-8-sig", newline="") as target:
            reader = csv.reader(source)
            writer = csv.writer(target, lineterminator="\n", quoting=csv.QUOTE_ALL)
            next(reader)
            writer.writerow(output_header)
            for rowno, row in enumerate(reader, 2):
                if len(row) == len(header) - 1:
                    exceptions.append({"file": str(path.relative_to(OUTPUTS)), "row": str(rowno), "field": header[-1], "reason": "source row omitted trailing cell; padded as blank", "value": ""})
                    row.append("")
                if len(row) != len(header):
                    raise RuntimeError(f"Malformed row {rowno}: {len(row)} cells, expected {len(header)}")
                new = {c: "" for c in added}
                for name in FIELDS.intersection(ix):
                    cell = row[ix[name]].strip()
                    if not cell:
                        continue
                    try:
                        parsed = parse_cell(name, cell)
                        for key, value in parsed.items():
                            if key in new and value:
                                if new[key] and new[key] != value:
                                    raise ValueError(f"conflicting values for {key}")
                                new[key] = value
                    except (ValueError, json.JSONDecodeError) as exc:
                        exceptions.append({"file": str(path.relative_to(OUTPUTS)), "row": str(rowno), "field": name, "reason": str(exc), "value": cell[:2000]})
                writer.writerow(row + [new[c] for c in added])
                rows += 1
        with temp.open(encoding="utf-8-sig", newline="") as check:
            checkreader = csv.reader(check)
            checkheader = next(checkreader)
            checked = sum(1 for _ in checkreader)
        if checked != rows or checkheader != output_header:
            raise RuntimeError(f"Validation failed for {path}: {rows} input records, {checked} output records")
        os.replace(temp, path)
        return rows, exceptions
    finally:
        if temp.exists():
            temp.unlink()


def main() -> None:
    argparse.ArgumentParser(
        description="Flatten supported sensor-packet payload fields in normalized event CSVs."
    ).parse_args()
    paths = sorted(p for p in OUTPUTS.rglob("*events*.csv") if "_part" not in p.stem or "_part" in p.stem)
    all_exceptions = []
    changed = 0
    total_rows = 0
    for i, path in enumerate(paths, 1):
        try:
            n, issues = transform(path)
            changed += int(n > 0)
            total_rows += n
            all_exceptions.extend(issues)
            print(f"[{i}/{len(paths)}] {path.relative_to(OUTPUTS)} rows={n} unhandled={len(issues)}", flush=True)
        except Exception as exc:
            all_exceptions.append({"file": str(path.relative_to(OUTPUTS)), "row": "", "field": "", "reason": f"FILE NOT REWRITTEN: {exc}", "value": ""})
            print(f"[{i}/{len(paths)}] {path.relative_to(OUTPUTS)} SKIPPED: {exc}", flush=True)
    with REPORT.open("w", encoding="utf-8-sig", newline="") as f:
        cols = ["file", "row", "field", "reason", "value"]
        writer = csv.DictWriter(f, fieldnames=cols, lineterminator="\n")
        writer.writeheader()
        writer.writerows(all_exceptions)
    print(f"DONE files={changed} rows={total_rows} unhandled_cells={len(all_exceptions)} report={REPORT}")


if __name__ == "__main__":
    main()
