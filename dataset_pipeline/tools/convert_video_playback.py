"""Create browser-compatible MP4 cache copies for OGV recordings."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
from pathlib import Path

from dataset_pipeline.workspace_paths import EXPERIMENT3_ROOT, WATCHER_DATA_ROOT


DEFAULT_OUTPUT_DIR = EXPERIMENT3_ROOT / "multimodal_telemetry_viewer" / "cache" / "converted-media"


def media_id_for_path(path: Path) -> str:
    """Return the path-derived identifier shared with the review app."""
    return hashlib.sha1(str(Path(path).resolve()).encode()).hexdigest()[:16]


def discover_ogv_files(data_root: Path = WATCHER_DATA_ROOT) -> list[tuple[str, str, str, Path]]:
    """Find source OGVs, including recordings not yet paired with normalized runs."""
    root = Path(data_root).resolve()
    files = []
    for candidate in root.rglob("*"):
        if not candidate.is_file() or candidate.suffix.casefold() != ".ogv":
            continue
        source = candidate.resolve()
        relative = source.relative_to(root)
        parts = relative.parts
        if parts and parts[0].casefold().startswith(("user", "puser")):
            dataset, participant = root.name, parts[0]
        else:
            dataset_index = 1 if len(parts) > 1 and parts[0].casefold().endswith("_complete") else 0
            dataset = parts[dataset_index] if len(parts) > dataset_index else "unknown"
            participant = next(
                (part for part in parts[dataset_index + 1:] if part.casefold().startswith(("user", "puser"))),
                "unknown",
            )
        files.append((media_id_for_path(source), dataset, participant, source))
    return sorted(files, key=lambda item: (item[1], item[2], str(item[3])))


def convert_all(
    ffmpeg: str,
    *,
    data_root: Path = WATCHER_DATA_ROOT,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    output_dir_by_participant: dict[str, Path] | None = None,
) -> tuple[int, int, list[str]]:
    """Convert OGVs to cached H.264/AAC MP4s without changing source recordings."""
    output_dir = Path(output_dir)
    items = discover_ogv_files(data_root)
    converted = skipped = 0
    failures: list[str] = []
    used_output_dirs: set[Path] = set()

    for index, (media_id, dataset, participant, source) in enumerate(items, start=1):
        if output_dir_by_participant is not None and participant not in output_dir_by_participant:
            failures.append(f"{media_id} {dataset}/{participant} {source}: no normalized output directory")
            continue
        target_dir = Path((output_dir_by_participant or {}).get(participant, output_dir))
        target_dir.mkdir(parents=True, exist_ok=True)
        used_output_dirs.add(target_dir)
        target = target_dir / f"{media_id}.mp4"
        if target.is_file() and target.stat().st_size:
            skipped += 1
            continue

        partial = target_dir / f"{media_id}.partial.mp4"
        print(f"START {index}/{len(items)} {dataset}/{participant}: {source.name}", flush=True)
        command = [
            ffmpeg, "-hide_banner", "-loglevel", "error", "-nostats", "-y",
            "-i", str(source), "-map", "0:v:0", "-map", "0:a?",
            "-c:v", "libx264", "-preset", "veryfast", "-crf", "24",
            "-pix_fmt", "yuv420p", "-threads:v", "2",
            "-c:a", "aac", "-b:a", "96k", "-movflags", "+faststart",
            str(partial),
        ]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode == 0 and partial.is_file() and partial.stat().st_size:
            partial.replace(target)
            converted += 1
            print(f"DONE  {index}/{len(items)} {media_id} ({target.stat().st_size / 1_048_576:.1f} MB)", flush=True)
        else:
            detail = result.stderr.strip() or f"ffmpeg exit code {result.returncode}"
            failures.append(f"{media_id} {dataset}/{participant} {source}: {detail}")
            print(f"FAIL  {index}/{len(items)} {media_id}: {detail}", flush=True)
            partial.unlink(missing_ok=True)

    cache_bytes = sum(
        path.stat().st_size
        for directory in used_output_dirs
        for path in directory.glob("*.mp4")
    )
    print(
        f"SUMMARY recordings={len(items)} converted={converted} "
        f"skipped_existing={skipped} failed={len(failures)} "
        f"cache_gb={cache_bytes / 1_073_741_824:.2f}",
        flush=True,
    )
    return converted, skipped, failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ffmpeg", default=shutil.which("ffmpeg"), help="Path to ffmpeg.exe")
    parser.add_argument("--data-root", type=Path, default=WATCHER_DATA_ROOT)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()
    if not args.ffmpeg:
        parser.error("ffmpeg was not found; pass --ffmpeg with its executable path")
    _, _, failures = convert_all(args.ffmpeg, data_root=args.data_root, output_dir=args.output_dir)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
