from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from dataset_pipeline.tools import convert_video_playback as conversion


def test_video_discovery_selects_only_ogv_and_uses_viewer_media_ids(tmp_path: Path):
    source = tmp_path / "P052_COMPLETE" / "P052" / "user0052" / "run" / "recording.ogv"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"source")
    (source.parent / "other.ogg").write_bytes(b"not selected")

    recordings = conversion.discover_ogv_files(tmp_path)

    assert len(recordings) == 1
    media_id, dataset, participant, resolved_path = recordings[0]
    assert media_id == conversion.media_id_for_path(source)
    assert dataset == "P052"
    assert participant == "user0052"
    assert resolved_path == source.resolve()


def test_video_discovery_handles_a_single_dataset_root(tmp_path: Path):
    dataset_root = tmp_path / "P050_COMPLETE" / "P050"
    source = dataset_root / "user1025" / "ckc1c" / "1" / "recording.ogv"
    source.parent.mkdir(parents=True)
    source.touch()

    [(media_id, dataset, participant, _)] = conversion.discover_ogv_files(dataset_root)

    assert media_id == conversion.media_id_for_path(source)
    assert dataset == "P050"
    assert participant == "user1025"


def test_conversion_skips_existing_cache_and_converts_missing_media(monkeypatch, tmp_path: Path):
    source = tmp_path / "raw" / "P052" / "user0052" / "recording.ogv"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"original")
    output = tmp_path / "cache"
    existing_id = conversion.media_id_for_path(source)
    output.mkdir()
    (output / f"{existing_id}.mp4").write_bytes(b"existing cache")

    monkeypatch.setattr(conversion, "discover_ogv_files", lambda _root: [
        (existing_id, "P052", "user0052", source),
        ("0123456789abcdef", "P052", "user0052", source),
    ])
    commands = []

    def fake_run(command, **_kwargs):
        commands.append(command)
        Path(command[-1]).write_bytes(b"converted")
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(conversion.subprocess, "run", fake_run)

    converted, skipped, failures = conversion.convert_all(
        "ffmpeg.exe", data_root=tmp_path / "raw", output_dir=output
    )

    assert (converted, skipped, failures) == (1, 1, [])
    assert len(commands) == 1
    assert commands[0][0] == "ffmpeg.exe"
    assert (output / "0123456789abcdef.mp4").read_bytes() == b"converted"
    assert source.read_bytes() == b"original"
