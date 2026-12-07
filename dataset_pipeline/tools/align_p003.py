from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_P003_DIR = ROOT / "outputs" / "P003"
DEFAULT_DICTIONARY = ROOT / "notes" / "data_dictionary.csv"
DEFAULT_OUTPUT = DEFAULT_P003_DIR / "dictionary_aligned"

# These feature names were checked against the P003 records and match the
# canonical dictionary fields exactly for every populated row.
ALIASES = {
    "feature_suricata_event_severity": "suricata_alert_severity",
    "feature_suricata_event_signature": "suricata_alert_signature",
    "feature_suricata_event_signature_id": "suricata_alert_signature_id",
    "feature_zeek_dns_dns_query": "zeek_dns_query",
    "feature_zeek_dns_query_type": "zeek_dns_qtype_name",
}

# The left fields are exact row-level mirrors of the right fields in the
# generated P003 CSVs. Keep the right-hand source field in the supplement.
DUPLICATE_MIRRORS = {
    "feature_background_telemetry_component": "background_telemetry_features_component",
    "feature_background_telemetry_level": "background_telemetry_features_level",
    "feature_background_telemetry_subcomponent": "background_telemetry_features_subcomponent",
    "feature_suricata_runtime_component": "suricata_runtime_features_component",
    "feature_suricata_runtime_level": "suricata_runtime_features_level",
    "feature_suricata_runtime_message": "suricata_runtime_features_message",
    "feature_suricata_runtime_process_id": "suricata_runtime_features_process_id",
    "feature_suricata_runtime_thread": "suricata_runtime_features_thread",
    "background_telemetry_alert_action": "background_telemetry_action",
}


def align_record(
    source: dict[str, str],
    dictionary_columns: list[str],
    supplemental_columns: list[str],
) -> tuple[dict[str, str], list[str]]:
    """Map one record to dictionary columns and return its supplemental values."""
    aligned = {name: source.get(name, "") for name in dictionary_columns}
    for source_name, target_name in ALIASES.items():
        value = source.get(source_name, "")
        existing = aligned.get(target_name, "")
        if value and existing and value != existing:
            raise ValueError(
                f"conflicting values for {target_name}: {existing!r} vs {value!r}"
            )
        if value:
            aligned[target_name] = value

    for duplicate_name, retained_name in DUPLICATE_MIRRORS.items():
        if source.get(duplicate_name, "") != source.get(retained_name, ""):
            raise ValueError(
                f"duplicate mirror mismatch: {duplicate_name} != {retained_name}"
            )
    return aligned, [source.get(name, "") for name in supplemental_columns]


def load_dictionary(path: Path) -> list[str]:
    with path.open(newline="", encoding="utf-8-sig") as handle:
        columns = [row["column_name"] for row in csv.DictReader(handle)]
    if not columns or len(columns) != len(set(columns)):
        raise ValueError(f"Dictionary has no columns or contains duplicate names: {path}")
    return columns


def normalize_source_header(header: list[str]) -> list[str]:
    if header:
        header[0] = header[0].lstrip("\ufeff")
    return header


def convert_run(source_path: Path, output_dir: Path, dictionary_columns: list[str]) -> dict[str, Any]:
    csv.field_size_limit(min(sys.maxsize, 2**31 - 1))
    with source_path.open(newline="", encoding="utf-8-sig", errors="replace") as source_file:
        reader = csv.reader(source_file)
        source_header = normalize_source_header(next(reader))
        if len(source_header) != len(set(source_header)):
            raise ValueError(f"Source CSV has duplicate header names: {source_path}")

        alias_sources = set(ALIASES)
        duplicate_sources = set(DUPLICATE_MIRRORS)
        supplemental_columns = [
            field for field in source_header
            if field not in dictionary_columns
            and field not in alias_sources
            and field not in duplicate_sources
        ]
        accounted = set(dictionary_columns) | alias_sources | duplicate_sources | set(supplemental_columns)
        unaccounted = set(source_header) - accounted
        if unaccounted:
            raise ValueError(f"Unaccounted P003 source fields: {sorted(unaccounted)}")

        output_stem = source_path.name.replace("_experiment3_events.csv", "")
        main_path = output_dir / f"{output_stem}_dictionary_events.csv"
        supplement_path = output_dir / f"{output_stem}_supplemental.csv"
        main_tmp = main_path.with_suffix(main_path.suffix + ".tmp")
        supplement_tmp = supplement_path.with_suffix(supplement_path.suffix + ".tmp")
        supplement_keys = ["p003_row_index", "event_id", "timestamp_utc", "source_type"]
        supplement_header = supplement_keys + supplemental_columns
        supplemental_counts: Counter[str] = Counter()
        alias_counts: Counter[str] = Counter()
        mirror_rows = Counter()
        row_count = supplement_row_count = 0
        try:
            with main_tmp.open("w", newline="", encoding="utf-8") as main_file, supplement_tmp.open(
                "w", newline="", encoding="utf-8"
            ) as supplement_file:
                main_writer = csv.writer(main_file, lineterminator="\n")
                supplement_writer = csv.writer(supplement_file, lineterminator="\n")
                main_writer.writerow(dictionary_columns)
                supplement_writer.writerow(supplement_header)
                for row_count, values in enumerate(reader, start=1):
                    if len(values) != len(source_header):
                        raise ValueError(
                            f"Malformed row {row_count} in {source_path}: "
                            f"{len(values)} fields, expected {len(source_header)}"
                        )
                    source = dict(zip(source_header, values))
                    aligned, supplemental_values = align_record(
                        source, dictionary_columns, supplemental_columns
                    )
                    for alias, target in ALIASES.items():
                        if source.get(alias, ""):
                            alias_counts[alias] += 1
                    for duplicate, retained in DUPLICATE_MIRRORS.items():
                        if source.get(duplicate, ""):
                            mirror_rows[duplicate] += 1
                    main_writer.writerow([aligned[name] for name in dictionary_columns])
                    if any(supplemental_values):
                        supplement_writer.writerow([
                            row_count,
                            source.get("event_id", ""),
                            source.get("timestamp_utc", ""),
                            source.get("source_type", ""),
                            *supplemental_values,
                        ])
                        supplement_row_count += 1
                        for name, value in zip(supplemental_columns, supplemental_values):
                            if value:
                                supplemental_counts[name] += 1
            os.replace(main_tmp, main_path)
            os.replace(supplement_tmp, supplement_path)
        except Exception:
            main_tmp.unlink(missing_ok=True)
            supplement_tmp.unlink(missing_ok=True)
            raise

    return {
        "input_csv": str(source_path),
        "dictionary_csv": str(main_path),
        "supplemental_csv": str(supplement_path),
        "source_columns": len(source_header),
        "dictionary_columns": len(dictionary_columns),
        "supplemental_columns": supplemental_columns,
        "supplemental_column_nonempty_cells": dict(sorted(supplemental_counts.items())),
        "alias_source_nonempty_cells": dict(sorted(alias_counts.items())),
        "verified_duplicate_mirror_nonempty_cells": dict(sorted(mirror_rows.items())),
        "rows": row_count,
        "rows_with_supplemental_data": supplement_row_count,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Align P003 CSVs to the P050 data dictionary without discarding P003-only evidence."
    )
    parser.add_argument("--p003-dir", type=Path, default=DEFAULT_P003_DIR)
    parser.add_argument("--dictionary", type=Path, default=DEFAULT_DICTIONARY)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    dictionary_columns = load_dictionary(args.dictionary)
    sources = sorted(args.p003_dir.glob("*_experiment3_events.csv"))
    if not sources:
        raise FileNotFoundError(f"No P003 event CSVs found in {args.p003_dir}")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    runs = [convert_run(path, args.output_dir, dictionary_columns) for path in sources]
    report = {
        "dataset": "P003",
        "dictionary": str(args.dictionary),
        "dictionary_column_count": len(dictionary_columns),
        "alignment_policy": "P050 dictionary columns in the main CSV; non-mappable P003 fields in keyed supplemental CSVs.",
        "aliases": ALIASES,
        "verified_duplicate_mirrors": DUPLICATE_MIRRORS,
        "runs": runs,
    }
    report_path = args.output_dir / "p003_dictionary_alignment_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
