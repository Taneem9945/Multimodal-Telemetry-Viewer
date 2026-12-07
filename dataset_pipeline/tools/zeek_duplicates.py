from __future__ import annotations

import argparse
import csv
import json
import os
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUTS = ROOT / "outputs"
SCHEMA_PATH = ROOT / "schemas" / "p050_event_csv_schema.json"
REMOVE = {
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


def migrate(path: Path) -> int:
    csv.field_size_limit(100_000_000)
    with path.open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.reader(source, escapechar="\\")
        header = next(reader)
    present = REMOVE.intersection(header)
    if not present:
        return 0
    keep_indices = [i for i, name in enumerate(header) if name not in present]
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.stem}.", suffix=".csv.tmp", dir=path.parent)
    os.close(fd)
    temp = Path(temp_name)
    try:
        before = 0
        with path.open("r", encoding="utf-8-sig", newline="") as source, temp.open(
            "w", encoding="utf-8-sig", newline=""
        ) as target:
            reader = csv.reader(source, escapechar="\\")
            # Normalize output to RFC-style doubled-quote escaping; the source may use backslash escapes.
            writer = csv.writer(target, lineterminator="\n", quoting=csv.QUOTE_ALL)
            next(reader)
            writer.writerow([header[i] for i in keep_indices])
            for row in reader:
                if len(row) != len(header):
                    raise RuntimeError(f"Malformed row in {path}: expected {len(header)} cells, got {len(row)}")
                writer.writerow([row[i] for i in keep_indices])
                before += 1
        with temp.open("r", encoding="utf-8-sig", newline="") as result:
            reader = csv.reader(result)
            new_header = next(reader)
            after = sum(1 for _ in reader)
        if before != after or len(header) - len(new_header) != len(present):
            raise RuntimeError(f"Validation failed for {path}: rows {before}->{after}; columns {len(header)}->{len(new_header)}")
        os.replace(temp, path)
        return before
    finally:
        if temp.exists():
            temp.unlink()


def main() -> None:
    argparse.ArgumentParser(
        description="Remove verified duplicate Zeek feature columns from normalized CSVs."
    ).parse_args()
    paths = sorted(p for p in OUTPUTS.rglob("*events.csv") if "_part" not in p.stem)
    changed = 0
    rows = 0
    for index, path in enumerate(paths, 1):
        count = migrate(path)
        if count:
            changed += 1
            rows += count
        print(f"[{index}/{len(paths)}] {path.relative_to(OUTPUTS)} rows={count}", flush=True)

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    schema["data_columns"] = [c for c in schema["data_columns"] if c not in REMOVE]
    schema["schema_version"] = int(schema["schema_version"]) + 1
    SCHEMA_PATH.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")

    for dictionary in (ROOT / "notes" / "data_dictionary.csv",):
        if not dictionary.exists():
            continue
        with dictionary.open("r", encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            fields = reader.fieldnames
            entries = [row for row in reader if row.get("column_name") not in REMOVE]
        with dictionary.open("w", encoding="utf-8-sig", newline="") as target:
            writer = csv.DictWriter(target, fieldnames=fields, lineterminator="\n")
            writer.writeheader()
            writer.writerows(entries)
    print(f"DONE files={changed}/{len(paths)} rows_preserved={rows} columns_removed={len(REMOVE)}")


if __name__ == "__main__":
    main()
