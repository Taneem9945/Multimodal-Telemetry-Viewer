"""Unified command-line interface for normalized dataset builds and exports."""

from __future__ import annotations

import argparse
import importlib
import sys
from pathlib import Path


COMMANDS = {
    "build": (None, "Build a normalized dataset; --dataset-name selects its processing profile."),
    "convert-video": ("dataset_pipeline.tools.convert_video_playback", "Convert OGV recordings into browser-playable MP4 cache files."),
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

    if command == "build":
        dataset_name = "P050"
        for index, argument in enumerate(command_args):
            if argument == "--dataset-name" and index + 1 < len(command_args):
                dataset_name = command_args[index + 1]
                break
            if argument.startswith("--dataset-name="):
                dataset_name = argument.split("=", 1)[1]
                break
        dataset_name = dataset_name.upper()
        p050_only = {
            "--export-csv-only", "--refresh-csv-schema", "--repair-saved-suricata-timestamps",
            "--repair-saved-event-integrity", "--update-et-open", "--compare-p025-suricata",
        }
        if dataset_name != "P050" and p050_only.intersection(command_args):
            build_parser().error("P050 extraction and repair options require --dataset-name P050")
        def option_path(option: str) -> Path | None:
            for index, argument in enumerate(command_args):
                if argument == option and index + 1 < len(command_args):
                    return Path(command_args[index + 1])
                if argument.startswith(option + "="):
                    return Path(argument.split("=", 1)[1])
            return None

        from dataset_pipeline.build import run_build
        from dataset_pipeline.profiles import profile_for

        profile = profile_for(
            dataset_name,
            data_root=option_path("--data-root"),
            output_root=option_path("--output-root"),
        )
        return run_build(profile, command_args)
    else:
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
