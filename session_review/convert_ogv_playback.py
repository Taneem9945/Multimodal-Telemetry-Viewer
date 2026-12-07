"""Create cached MP4 playback copies for catalogued OGV recordings."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import server  # noqa: E402


def all_ogv_files() -> list[tuple[str, str, str, Path]]:
    """Find every OGV under data, including recordings not yet paired to a normalized run."""
    root = server.DATA_ROOT.resolve()
    files = []
    for source in root.rglob("*"):
        if not source.is_file() or source.suffix.casefold() != ".ogv":
            continue
        source = source.resolve()
        relative = source.relative_to(root)
        dataset = relative.parts[0] if relative.parts else "unknown"
        participant = relative.parts[1] if len(relative.parts) > 1 else "unknown"
        media_id = hashlib.sha1(str(source).encode()).hexdigest()[:16]
        files.append((media_id, dataset, participant, source))
    return sorted(files, key=lambda item: (item[1], item[2], str(item[3])))


def convert_all(ffmpeg: str) -> tuple[int, int, list[str]]:
    output_dir = server.CACHE_ROOT / "converted-media"
    output_dir.mkdir(parents=True, exist_ok=True)
    items = all_ogv_files()
    converted = 0
    skipped = 0
    failures: list[str] = []

    for index, (media_id, dataset, participant, source) in enumerate(items, start=1):
        target = output_dir / f"{media_id}.mp4"
        if target.is_file() and target.stat().st_size:
            skipped += 1
            continue

        partial = output_dir / f"{media_id}.partial.mp4"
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

    cache_bytes = sum(path.stat().st_size for path in output_dir.glob("*.mp4"))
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
    args = parser.parse_args()
    if not args.ffmpeg:
        parser.error("ffmpeg was not found; pass --ffmpeg with its executable path")
    _, _, failures = convert_all(args.ffmpeg)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
