from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
OUTPUT_ROOT = ROOT / "outputs" / "P050"
PARTICIPANTS = ("user1025", "user3025")
DEFAULT_PART_ROWS = 100_000
INFERENCE_COLUMNS = (
    "source_type", "event_type", "action_name", "tool", "command", "typed_text",
    "event_summary", "host_auth_message", "host_syslog_message", "terminal_text",
    "suricata_alert_signature", "suricata_alert_category", "zeek_notice_note",
    "zeek_notice_msg", "sensor_packet_payload", "attack_phase", "mitre_tactic",
    "mitre_technique",
)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dataset_pipeline import p050_event_pipeline as builder
from dataset_pipeline.sann_inference import enrich_csv_row


def _part_path(directory: Path, participant: str, part_number: int) -> Path:
    return directory / f"p050_{participant}_experiment3_events_part{part_number}.csv"


def _write_enriched_exports(
    output_root: Path,
    participants: tuple[str, ...],
    availability: dict[str, dict[str, int]],
    part_rows: int,
) -> dict[str, Any]:
    # Some preserved JSON payload cells exceed csv's small 128 KiB default.
    csv.field_size_limit(2**31 - 1)
    output_root = output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".p050-category-stage-", dir=output_root))
    if staging.parent != output_root or not staging.name.startswith(".p050-category-stage-"):
        raise RuntimeError(f"unsafe staging directory: {staging}")
    completed: dict[str, dict[str, Any]] = {}
    staged_files: list[tuple[Path, Path]] = []
    try:
        for participant in participants:
            participant_dir = output_root / participant
            participant_dir.mkdir(parents=True, exist_ok=True)
            source = participant_dir / f"p050_{participant}_experiment3_events.csv"
            if not source.is_file():
                raise FileNotFoundError(f"missing participant CSV: {source}")
            participant_staging = staging / participant
            participant_staging.mkdir()
            full_target = participant_staging / source.name
            previous_parts = sorted(participant_dir.glob(f"p050_{participant}_experiment3_events_part*.csv"))
            counts: Counter[str] = Counter()
            rows_written = 0
            part_index = 0
            part_writer = None
            part_file = None
            part_rows_written = 0
            generated_parts: list[Path] = []

            with source.open("r", encoding="utf-8-sig", newline="") as input_file, full_target.open(
                "w", encoding="utf-8-sig", newline=""
            ) as full_file:
                reader = csv.reader(input_file)
                fields = next(reader, None)
                if not fields:
                    raise ValueError(f"empty CSV header: {source}")
                required = {"attack_phase", "mitre_tactic", "mitre_technique", *builder.SOURCE_AVAILABILITY_COLUMNS.values()}
                missing = required - set(fields)
                if missing:
                    raise ValueError(f"{source.name} is missing required columns: {sorted(missing)}")
                column_index = {name: index for index, name in enumerate(fields)}
                inference_indices = {
                    name: column_index[name] for name in INFERENCE_COLUMNS if name in column_index
                }
                full_writer = csv.writer(full_file, quoting=csv.QUOTE_MINIMAL, escapechar="\\", doublequote=True)
                full_writer.writerow(fields)

                for row_number, row in enumerate(reader, start=2):
                    if len(row) != len(fields):
                        raise ValueError(
                            f"{source.name} row {row_number} has {len(row)} fields; expected {len(fields)}"
                        )
                    inference = {name: row[index] for name, index in inference_indices.items()}
                    enrich_csv_row(inference)
                    for name in ("attack_phase", "mitre_tactic", "mitre_technique"):
                        row[column_index[name]] = inference.get(name, "")
                    for family, column in builder.SOURCE_AVAILABILITY_COLUMNS.items():
                        row[column_index[column]] = str(availability.get(participant, {}).get(family, 0))
                    full_writer.writerow(row)
                    counts[str(inference.get("attack_phase") or "unknown")] += 1
                    rows_written += 1

                    if participant == "user3025":
                        if part_writer is None or part_rows_written >= part_rows:
                            if part_file:
                                part_file.close()
                            part_index += 1
                            part_path = _part_path(participant_staging, participant, part_index)
                            part_file = part_path.open("w", encoding="utf-8-sig", newline="")
                            part_writer = csv.writer(part_file, quoting=csv.QUOTE_MINIMAL, escapechar="\\", doublequote=True)
                            part_writer.writerow(fields)
                            generated_parts.append(part_path)
                            part_rows_written = 0
                        part_writer.writerow(row)
                        part_rows_written += 1
                if part_file:
                    part_file.close()

            if participant == "user3025" and len(generated_parts) != len(previous_parts):
                raise ValueError(
                    f"user3025 split count would change ({len(previous_parts)} to {len(generated_parts)}); "
                    "refusing to leave stale or missing part files"
                )
            staged_files.append((full_target, participant_dir / source.name))
            for part_path in generated_parts:
                staged_files.append((part_path, participant_dir / part_path.name))
            completed[participant] = {
                "rows": rows_written,
                "attack_phase_counts": dict(sorted(counts.items())),
                "part_count": len(generated_parts),
            }

        # Publish only after every participant and split has been completely written.
        for staged, destination in staged_files:
            os.replace(staged, destination)
        return completed
    finally:
        if staging.exists() and staging.parent == output_root and staging.name.startswith(".p050-category-stage-"):
            shutil.rmtree(staging)


def apply_p050_enrichment(
    output_root: Path = OUTPUT_ROOT,
    *,
    participants: tuple[str, ...] = PARTICIPANTS,
    part_rows: int = DEFAULT_PART_ROWS,
    availability: dict[str, dict[str, int]] | None = None,
) -> dict[str, Any]:
    if part_rows < 1:
        raise ValueError("part_rows must be positive")
    previous_root = builder.OUTPUT_ROOT
    previous_dataset_root = builder.DATASET_OUTPUT_ROOT
    builder.OUTPUT_ROOT = output_root
    builder.DATASET_OUTPUT_ROOT = output_root
    try:
        status = availability or {
            participant: builder._participant_source_availability(participant)
            for participant in participants
        }
    finally:
        builder.OUTPUT_ROOT = previous_root
        builder.DATASET_OUTPUT_ROOT = previous_dataset_root

    full_sizes = {
        participant: (output_root / participant / f"p050_{participant}_experiment3_events.csv").stat().st_size
        for participant in participants
    }
    part_sizes = [
        path.stat().st_size
        for path in (output_root / "user3025").glob("p050_user3025_experiment3_events_part*.csv")
    ]
    required_stage_bytes = sum(full_sizes.values()) + sum(part_sizes)
    free_bytes = shutil.disk_usage(output_root).free
    if required_stage_bytes > free_bytes:
        raise OSError(
            f"insufficient free space for safe staged rewrite: need approximately {required_stage_bytes} bytes, "
            f"have {free_bytes} bytes"
        )
    result = _write_enriched_exports(output_root, participants, status, part_rows)
    summary_path = output_root / "p050_sann_category_enrichment_summary.json"
    summary_path.write_text(json.dumps({"participants": result, "availability_codes": status}, indent=2) + "\n", encoding="utf-8")
    return {"participants": result, "availability_codes": status, "summary_path": str(summary_path)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply SANN categories and numeric availability to P050 CSV exports.")
    parser.add_argument("--part-rows", type=int, default=DEFAULT_PART_ROWS)
    args = parser.parse_args()
    print(json.dumps(apply_p050_enrichment(part_rows=args.part_rows), indent=2))


if __name__ == "__main__":
    main()
