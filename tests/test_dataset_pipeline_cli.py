from __future__ import annotations

import sys
import types

from dataset_pipeline import cli


def test_cli_help_lists_dataset_workflows(capsys):
    assert cli.main(["--help"]) == 0
    output = capsys.readouterr().out
    assert "build" in output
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
    observed = []

    def module_main():
        observed.extend(sys.argv)

    module = types.SimpleNamespace(main=module_main)
    monkeypatch.setattr(cli.importlib, "import_module", lambda name: (observed.append(name), module)[1])

    assert cli.main(["build", "--dataset-name", "P003", "--summary"]) == 0
    assert observed == [
        "dataset_pipeline.dataset_normalizer",
        "python -m dataset_pipeline build",
        "--dataset-name",
        "P003",
        "--summary",
    ]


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
