"""Unified command-line interface for normalized dataset builds and exports."""

from __future__ import annotations

import argparse
import importlib
import sys


COMMANDS = {
    "build-p050": ("dataset_pipeline.p050_event_pipeline", "Build or inspect the P050 event dataset."),
    "build-dataset": ("dataset_pipeline.dataset_normalizer", "Normalize a dataset using the shared schema."),
    "split-csv": ("dataset_pipeline.tools.split_event_csvs", "Split canonical event CSVs into row-limited parts."),
    "export-dictionary": ("dataset_pipeline.tools.export_dictionary_and_counts", "Validate the dictionary and export column counts."),
    "align-p003": ("dataset_pipeline.tools.align_dataset_dictionary", "Align P003 exports to the master dictionary."),
    "apply-p050-categories": ("dataset_pipeline.tools.sann_category_enrichment", "Apply SANN categories and availability to P050 exports."),
    "drop-zeek-duplicates": ("dataset_pipeline.tools.remove_zeek_duplicate_fields", "Remove verified Zeek duplicate columns."),
    "flatten-sensor-payload": ("dataset_pipeline.tools.flatten_sensor_payload", "Flatten supported sensor-packet payload values."),
    "sync-dictionary": ("dataset_pipeline.tools.sync_dictionary_schema", "Synchronize dictionary entries with supported exports."),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m dataset_pipeline",
        description="Build normalized datasets and manage their CSV exports.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, (_, description) in COMMANDS.items():
        subparsers.add_parser(name, help=description, add_help=False, usage=f"%(prog)s [command options]")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help"}:
        build_parser().print_help()
        return 0

    command, *command_args = args
    if command not in COMMANDS:
        build_parser().error(f"unknown command: {command}")

    module_name, _ = COMMANDS[command]
    module = importlib.import_module(module_name)
    old_argv = sys.argv
    sys.argv = [f"python -m dataset_pipeline {command}", *command_args]
    try:
        result = module.main()
    finally:
        sys.argv = old_argv
    return result if isinstance(result, int) else 0


if __name__ == "__main__":
    raise SystemExit(main())
