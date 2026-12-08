"""Split canonical Experiment 3 event CSVs into fixed-size row parts."""

from __future__ import annotations

import argparse
import csv
import shutil
import sys
import tempfile
from pathlib import Path


DEFAULT_ROWS_PER_PART = 25_000
EVENT_SUFFIX = "_experiment3_events.csv"
def discover_sources(output_root: Path) -> list[Path]:
    return sorted(
        path
        for path in output_root.rglob(f"*{EVENT_SUFFIX}")
        if path.is_file()
    )


def read_header(path: Path) -> tuple[str, ...]:
    with path.open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.reader(source)
        try:
            header = next(reader)
        except StopIteration as exc:
            raise ValueError(f"CSV is empty: {path}") from exc
    if not header or len(header) != len(set(header)):
        raise ValueError(f"CSV header is empty or contains duplicate columns: {path}")
    return tuple(header)


def _split_one(source_path: Path, staging_dir: Path, rows_per_part: int) -> list[tuple[Path, int]]:
    staged_parts: list[tuple[Path, int]] = []
    stem = source_path.name[: -len(".csv")]
    part_number = 0
    rows_in_part = 0
    expected_width: int | None = None
    output = None
    writer = None

    def open_part(header: list[str]):
        nonlocal part_number, rows_in_part, output, writer
        if output is not None:
            output.close()
            print(f"  wrote part {part_number}: {rows_in_part:,} rows", flush=True)
        part_number += 1
        rows_in_part = 0
        path = staging_dir / f"{stem}_part{part_number}.csv"
        output = path.open("w", encoding="utf-8", newline="", buffering=1024 * 1024)
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(header)
        staged_parts.append((path, 0))

    try:
        with source_path.open("r", encoding="utf-8-sig", newline="", buffering=1024 * 1024) as source:
            reader = csv.reader(source)
            try:
                header = next(reader)
            except StopIteration as exc:
                raise ValueError(f"CSV is empty: {source_path}") from exc
            expected_width = len(header)
            open_part(header)
            for row_number, row in enumerate(reader, start=2):
                if len(row) != expected_width:
                    raise ValueError(
                        f"{source_path}: row {row_number} has {len(row)} fields; expected {expected_width}"
                    )
                if rows_in_part == rows_per_part:
                    open_part(header)
                writer.writerow(row)
                rows_in_part += 1
                staged_parts[-1] = (staged_parts[-1][0], rows_in_part)
    finally:
        if output is not None:
            output.close()
            print(f"  wrote part {part_number}: {rows_in_part:,} rows", flush=True)
    return staged_parts


def split_all(output_root: Path, rows_per_part: int, *, dry_run: bool = False) -> list[dict[str, object]]:
    if rows_per_part <= 0:
        raise ValueError("rows_per_part must be greater than zero")
    sources = discover_sources(output_root)
    if not sources:
        raise FileNotFoundError(f"No canonical *{EVENT_SUFFIX} files found under {output_root}")

    reference_header = read_header(sources[0])
    for source in sources[1:]:
        if read_header(source) != reference_header:
            raise ValueError(f"CSV schema differs from {sources[0]}: {source}")

    free_bytes = shutil.disk_usage(output_root).free
    source_bytes = sum(path.stat().st_size for path in sources)
    required_bytes = (source_bytes * 11) // 10
    if not dry_run and free_bytes < required_bytes:
        raise OSError(
            f"Insufficient free space: need about {required_bytes:,} bytes for staged parts; "
            f"have {free_bytes:,} bytes"
        )

    summary: list[dict[str, object]] = []
    for source in sources:
        summary.append({"source": source, "bytes": source.stat().st_size})
    if dry_run:
        return summary

    staged_by_source: list[tuple[Path, list[tuple[Path, int]]]] = []
    stage_root = Path(tempfile.mkdtemp(prefix=".event-parts-staging-", dir=output_root))
    try:
        for index, source in enumerate(sources, start=1):
            print(f"[{index}/{len(sources)}] Splitting {source}", flush=True)
            relative_parent = source.parent.relative_to(output_root)
            stage_dir = stage_root / relative_parent
            stage_dir.mkdir(parents=True, exist_ok=True)
            parts = _split_one(source, stage_dir, rows_per_part)
            staged_by_source.append((source, parts))
            total_rows = sum(count for _, count in parts)
            print(f"Staged {source}: {total_rows:,} data rows, {len(parts)} parts", flush=True)

        # Promote validated staged sets only after every source has split successfully.
        for source, parts in staged_by_source:
            destination_dir = source.parent
            stem = source.name[: -len(".csv")]
            old_parts = sorted(destination_dir.glob(f"{stem}_part[0-9]*.csv"))
            old_backups: list[tuple[Path, Path]] = []
            promoted: list[Path] = []
            try:
                for old in old_parts:
                    backup = stage_root / f"backup-{len(old_backups) + 1}-{old.name}"
                    old.replace(backup)
                    old_backups.append((backup, old))
                for staged, _ in parts:
                    final = destination_dir / staged.name
                    staged.replace(final)
                    promoted.append(final)
            except Exception:
                for final in promoted:
                    final.unlink(missing_ok=True)
                for backup, original in old_backups:
                    backup.replace(original)
                raise
            for backup, _ in old_backups:
                backup.unlink(missing_ok=True)

        # The user requested replacing P050 user3025's exploratory slices too.
        p050_user3025 = output_root / "P050" / "user3025"
        if p050_user3025.is_dir():
            for old_slice in p050_user3025.glob("p050_user3025_experiment3_events_part*_rows_*.csv"):
                old_slice.unlink()
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)

    return [
        {
            "source": source,
            "bytes": source.stat().st_size,
            "parts": len(parts),
            "rows": sum(count for _, count in parts),
        }
        for source, parts in staged_by_source
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-root",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "outputs",
        help="Experiment 3 outputs directory",
    )
    parser.add_argument("--rows-per-part", type=int, default=DEFAULT_ROWS_PER_PART)
    parser.add_argument("--dry-run", action="store_true", help="List source files without creating parts")
    args = parser.parse_args()

    csv.field_size_limit(min(sys.maxsize, 2_147_483_647))
    summary = split_all(args.output_root.resolve(), args.rows_per_part, dry_run=args.dry_run)
    total_bytes = sum(int(item["bytes"]) for item in summary)
    if args.dry_run:
        print(f"Would split {len(summary)} canonical CSVs ({total_bytes:,} source bytes).")
    else:
        total_parts = sum(int(item["parts"]) for item in summary)
        total_rows = sum(int(item["rows"]) for item in summary)
        print(f"Split {total_rows:,} rows across {total_parts:,} parts from {len(summary)} CSVs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
