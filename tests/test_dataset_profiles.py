from pathlib import Path

from dataset_pipeline.profiles import profile_for


def test_p050_profile_declares_pcap_fallback_and_versioned_schema():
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


def test_build_profile_rejects_p050_only_flags_for_other_datasets(monkeypatch):
    from dataset_pipeline import cli

    try:
        cli.main(["build", "--dataset-name", "P003", "--update-et-open"])
    except SystemExit as error:
        assert error.code == 2
    else:
        raise AssertionError("P050-only extraction flags should be rejected for generic profiles")


def test_shared_build_entry_injects_profile_paths_and_dictionary(monkeypatch, tmp_path: Path):
    import sys
    from dataset_pipeline import dataset_normalizer
    from dataset_pipeline.build import run_build

    captured = []
    monkeypatch.setattr(dataset_normalizer, "main", lambda: captured.extend(sys.argv[1:]))
    profile = profile_for("P003", data_root=tmp_path / "raw", output_root=tmp_path / "out")

    assert run_build(profile, ["--summary"]) == 0
    assert captured[0:3] == ["--dataset-name", "P003", "--summary"]
    assert "--dataset-name" in captured and "P003" in captured
    assert str(profile.data_root) in captured
    assert str(profile.output_root) in captured
    assert str(profile.dictionary_path) in captured
