"""Single build orchestration and profile-aware command options."""

from __future__ import annotations

import argparse
import json
import shutil
from collections.abc import Sequence
from pathlib import Path
import sys
from typing import Any

from dataset_pipeline.profiles import DatasetProfile


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m dataset_pipeline build",
        description="Build normalized event outputs using the selected dataset profile.",
    )
    parser.add_argument("--dataset-name", default="P050", help="Dataset profile (defaults to P050).")
    parser.add_argument("--data-root", type=Path)
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--data-dictionary", type=Path)
    parser.add_argument("--summary", action="store_true")
    parser.add_argument("--retain-event-jsonl", action="store_true")
    parser.add_argument("--participant-subdirs", action="store_true")
    parser.add_argument("--export-saved-jsonl", action="store_true")
    parser.add_argument("--summary-existing", action="store_true")
    parser.add_argument("--export-csv-only", action="store_true")
    parser.add_argument("--refresh-csv-schema", action="store_true")
    parser.add_argument("--repair-saved-suricata-timestamps", action="store_true")
    parser.add_argument("--repair-saved-event-integrity", action="store_true")
    parser.add_argument("--update-et-open", action="store_true")
    parser.add_argument("--compare-p025-suricata", action="store_true")
    parser.add_argument("--ffmpeg", help="FFmpeg executable for automatic video playback conversion.")
    return parser


def _emit(summary: dict[str, Any], compact: bool) -> None:
    if compact:
        print(json.dumps(summary, indent=2))
        return
    if "csv_outputs" in summary:
        print("\n".join(summary["csv_outputs"].values()))
    elif "event_outputs" in summary:
        print("\n".join(summary["event_outputs"].values()))
    elif "runs" in summary:
        print("\n".join(item["csv"] for item in summary["runs"]))
    else:
        print(json.dumps(summary, indent=2))


def run_build(profile: DatasetProfile, arguments: Sequence[str]) -> int:
    """Run every dataset through the shared CLI and profile-aware build API."""
    argv = list(arguments)
    if not any(arg == "--dataset-name" or arg.startswith("--dataset-name=") for arg in argv):
        argv.extend(["--dataset-name", profile.name])
    args = _parser().parse_args(argv)
    if args.dataset_name.upper() != profile.name:
        _parser().error("dataset profile changed during build argument resolution")

    data_root = (args.data_root or profile.data_root).resolve()
    output_root = (args.output_root or profile.output_root).resolve()
    dictionary_path = args.data_dictionary or profile.dictionary_path

    p050_options = (
        args.export_csv_only,
        args.refresh_csv_schema,
        args.repair_saved_suricata_timestamps,
        args.repair_saved_event_integrity,
        args.update_et_open,
        args.compare_p025_suricata,
    )
    if not profile.pcap_fallback and any(p050_options):
        _parser().error("P050 extraction and repair options require the P050 profile")
    if profile.pcap_fallback and any((args.export_saved_jsonl, args.summary_existing, args.retain_event_jsonl, args.participant_subdirs)):
        _parser().error("saved-JSONL and participant-layout options are not applicable to P050")

    if profile.pcap_fallback:
        if args.data_root or args.output_root or args.data_dictionary:
            _parser().error("P050 uses its established source, output, and schema paths")
        summary = _run_pcap_profile(args)
        should_convert_videos = not any((
            args.update_et_open,
            args.compare_p025_suricata,
            args.repair_saved_suricata_timestamps,
            args.repair_saved_event_integrity,
            args.export_csv_only,
        ))
    else:
        summary = _run_standard_profile(profile, args, data_root, output_root, dictionary_path)
        should_convert_videos = not args.summary_existing and not args.export_saved_jsonl
    if should_convert_videos:
        video_status = _convert_build_videos(
            summary,
            data_root=data_root,
            ffmpeg=args.ffmpeg or shutil.which("ffmpeg"),
        )
        summary["video_conversion"] = video_status
        if video_status["status"] not in {"complete", "no_recordings"}:
            print(f"Video conversion: {video_status['status']}", file=sys.stderr)
    _emit(summary, args.summary)
    return 0


def _convert_build_videos(
    summary: dict[str, Any], *, data_root: Path, ffmpeg: str | None
) -> dict[str, Any]:
    """Convert run videos beside the normalized CSVs produced by this build."""
    from dataset_pipeline.tools.convert_video_playback import convert_all, discover_ogv_files

    recordings = discover_ogv_files(data_root)
    if not recordings:
        return {"status": "no_recordings", "recordings": 0, "converted": 0, "skipped": 0, "failures": []}

    output_dirs: dict[str, Path] = {}
    for participant, csv_path in summary.get("csv_outputs", {}).items():
        output_dirs[str(participant)] = Path(csv_path).parent
    for run in summary.get("runs", []):
        if run.get("participant_id") and run.get("csv"):
            output_dirs[str(run["participant_id"])] = Path(run["csv"]).parent
    if not output_dirs:
        return {
            "status": "normalized_output_paths_unavailable",
            "recordings": len(recordings), "converted": 0, "skipped": 0, "failures": [],
        }
    if not ffmpeg:
        return {
            "status": "ffmpeg_not_found",
            "recordings": len(recordings), "converted": 0, "skipped": 0, "failures": [],
            "hint": "Install FFmpeg or pass --ffmpeg to the build command.",
        }

    converted, skipped, failures = convert_all(
        ffmpeg,
        data_root=data_root,
        output_dir=next(iter(output_dirs.values())),
        output_dir_by_participant=output_dirs,
    )
    return {
        "status": "complete_with_failures" if failures else "complete",
        "recordings": len(recordings),
        "converted": converted,
        "skipped": skipped,
        "failures": failures,
        "output_directories": sorted({str(path) for path in output_dirs.values()}),
    }


def _run_pcap_profile(args: argparse.Namespace) -> dict[str, Any]:
    """P050 extraction capabilities behind the common build command."""
    from dataset_pipeline import event_builder

    operations = (
        (args.update_et_open, event_builder.prepare_et_open_rules),
        (args.compare_p025_suricata, event_builder.compare_p025_suricata),
        (args.repair_saved_suricata_timestamps, event_builder.repair_saved_outputs),
        (args.repair_saved_event_integrity, event_builder.repair_saved_event_integrity),
    )
    for selected, operation in operations:
        if selected:
            return operation()
    if args.export_csv_only:
        return event_builder.export_csv_only(refresh_schema=args.refresh_csv_schema)
    return event_builder.build()


def _run_standard_profile(
    profile: DatasetProfile,
    args: argparse.Namespace,
    data_root: Path,
    output_root: Path,
    dictionary_path: Path,
) -> dict[str, Any]:
    """Standard all-run normalization using the same profile contract."""
    from dataset_pipeline import dataset_normalizer

    common = {
        "dataset_name": profile.name,
        "dataset_root": data_root,
        "output_root": output_root,
    }
    if args.summary_existing:
        return dataset_normalizer.summarize_existing_outputs(**common)
    if args.export_saved_jsonl:
        return dataset_normalizer.export_saved_jsonl(
            **common,
            dictionary_path=dictionary_path,
            participant_subdirs=args.participant_subdirs,
            retain_event_jsonl=args.retain_event_jsonl,
        )
    return dataset_normalizer.build_all(
        **common,
        retain_event_jsonl=args.retain_event_jsonl,
        dictionary_path=dictionary_path,
        participant_subdirs=args.participant_subdirs,
    )
