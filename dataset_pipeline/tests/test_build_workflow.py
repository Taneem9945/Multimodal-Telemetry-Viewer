from __future__ import annotations

import sys
import types
from pathlib import Path

from dataset_pipeline import cli
from dataset_pipeline.profiles import profile_for


def test_cli_help_lists_dataset_workflows(capsys):
    assert cli.main(["--help"]) == 0
    output = capsys.readouterr().out
    assert "build" in output
    assert "convert-video" in output
    assert "split-csv" in output
    assert "export-dictionary" in output


def test_cli_dispatches_subcommand_arguments_and_restores_argv(monkeypatch):
    observed_argv = []

    def module_main():
        observed_argv.extend(sys.argv)
        return 0

    module = types.SimpleNamespace(main=module_main)
    monkeypatch.setattr(cli.importlib, "import_module", lambda _: module)
    original_argv = list(sys.argv)

    assert cli.main(["split-csv", "--dry-run"]) == 0
    assert observed_argv == ["python -m dataset_pipeline split-csv", "--dry-run"]
    assert sys.argv == original_argv


def test_build_routes_dataset_name_to_single_profile_dispatch(monkeypatch):
    from dataset_pipeline import build

    observed = []
    monkeypatch.setattr(build, "run_build", lambda profile, args: (observed.append((profile, args)), 0)[1])

    assert cli.main(["build", "--dataset-name", "P003", "--summary"]) == 0
    profile, args = observed[0]
    assert profile.name == "P003"
    assert profile.pcap_fallback is False
    assert args == ["--dataset-name", "P003", "--summary"]


def test_cli_rejects_unknown_subcommand():
    try:
        cli.main(["not-a-command"])
    except SystemExit as error:
        assert error.code == 2
    else:
        raise AssertionError("unknown command should be rejected")


def test_maintenance_help_does_not_start_mutating_work(capsys):
    try:
        cli.main(["flatten-sensor-payload", "--help"])
    except SystemExit as error:
        assert error.code == 0
    else:
        raise AssertionError("argparse help should exit before running the command")
    assert "Flatten supported sensor-packet" in capsys.readouterr().out


def test_profile_with_pcap_fallback_uses_its_versioned_schema():
    profile = profile_for("p050")
    assert profile.name == "P050"
    assert profile.pcap_fallback is True
    assert profile.data_root.name == "P050"
    assert profile.output_root.name == "P050"
    assert profile.schema_path.name == "p050_event_csv_schema.json"


def test_generic_profile_uses_master_dictionary_and_dataset_scoped_paths(tmp_path: Path):
    raw = tmp_path / "raw"
    output = tmp_path / "normalized"
    profile = profile_for("P003", data_root=raw, output_root=output)
    assert profile.name == "P003"
    assert profile.pcap_fallback is False
    assert profile.data_root == raw.resolve()
    assert profile.output_root == output.resolve()
    assert profile.dictionary_path.name == "data_dictionary.csv"


def test_build_rejects_pcap_operations_for_profiles_without_pcap_fallback():
    try:
        cli.main(["build", "--dataset-name", "P003", "--update-et-open"])
    except SystemExit as error:
        assert error.code == 2
    else:
        raise AssertionError("P050-only extraction flags should be rejected for generic profiles")


def test_shared_build_entry_injects_profile_paths_and_dictionary(monkeypatch, tmp_path: Path, capsys):
    from dataset_pipeline import dataset_normalizer
    from dataset_pipeline.build import run_build

    captured = []
    monkeypatch.setattr(
        dataset_normalizer,
        "build_all",
        lambda **kwargs: (captured.append(kwargs), {"runs": [{"csv": "participant.csv"}]})[1],
    )
    profile = profile_for("P003", data_root=tmp_path / "raw", output_root=tmp_path / "out")

    assert run_build(profile, []) == 0
    assert capsys.readouterr().out == "participant.csv\n"
    assert captured == [{
        "dataset_name": "P003",
        "dataset_root": profile.data_root,
        "output_root": profile.output_root,
        "retain_event_jsonl": False,
        "dictionary_path": profile.dictionary_path,
        "participant_subdirs": False,
    }]


def test_shared_build_entry_uses_profile_build_operation_without_legacy_cli(monkeypatch):
    from dataset_pipeline import event_builder
    from dataset_pipeline import build as build_module
    from dataset_pipeline.build import run_build

    calls = []
    monkeypatch.setattr(event_builder, "build", lambda: calls.append("build") or {"csv_outputs": {}})
    monkeypatch.setattr(event_builder, "main", lambda: (_ for _ in ()).throw(AssertionError("legacy CLI used")))
    monkeypatch.setattr(build_module, "_convert_build_videos", lambda *_args, **_kwargs: {"status": "no_recordings"})

    assert run_build(profile_for("P050"), ["--summary"]) == 0
    assert calls == ["build"]


def test_build_video_conversion_targets_each_participant_csv_directory(monkeypatch, tmp_path: Path):
    from dataset_pipeline import build as build_module
    from dataset_pipeline.tools import convert_video_playback

    raw_root = tmp_path / "raw"
    first_output = tmp_path / "out" / "P052" / "user0052"
    second_output = tmp_path / "out" / "P052" / "user2052"
    monkeypatch.setattr(
        convert_video_playback,
        "discover_ogv_files",
        lambda _root: [("id1", "P052", "user0052", raw_root / "user0052" / "recording.ogv")],
    )
    observed = {}

    def fake_convert(_ffmpeg, **kwargs):
        observed.update(kwargs)
        return 1, 0, []

    monkeypatch.setattr(convert_video_playback, "convert_all", fake_convert)
    status = build_module._convert_build_videos(
        {"runs": [
            {"participant_id": "user0052", "csv": str(first_output / "events.csv")},
            {"participant_id": "user2052", "csv": str(second_output / "events.csv")},
        ]},
        data_root=raw_root,
        ffmpeg="ffmpeg.exe",
    )

    assert observed["output_dir_by_participant"] == {
        "user0052": first_output,
        "user2052": second_output,
    }
    assert status["status"] == "complete"


def test_legacy_module_entry_points_forward_to_shared_cli(monkeypatch):
    forwarded = []
    monkeypatch.setattr(sys, "argv", ["builder", "--summary"])
    monkeypatch.setattr("dataset_pipeline.cli.main", lambda args: forwarded.append(args) or 0)

    from dataset_pipeline import dataset_normalizer, event_builder

    assert event_builder.main() == 0
    assert dataset_normalizer.main() == 0
    assert forwarded == [
        ["build", "--dataset-name", "P050", "--summary"],
        ["build", "--summary", "--dataset-name", "P025"],
    ]
