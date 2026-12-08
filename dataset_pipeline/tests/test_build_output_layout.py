import importlib.util
from pathlib import Path


SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "dataset_pipeline"
    / "event_builder.py"
)
SPEC = importlib.util.spec_from_file_location("dataset_output_layout_builder", SCRIPT)
BUILDER = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(BUILDER)


def test_build_places_participant_outputs_in_subfolders_and_cleans_intermediates(tmp_path, monkeypatch):
    output = tmp_path / "outputs"
    dataset_output = output / "P050"
    monkeypatch.setattr(BUILDER, "OUTPUT_ROOT", output)
    monkeypatch.setattr(BUILDER, "DATASET_OUTPUT_ROOT", dataset_output)
    monkeypatch.setattr(BUILDER, "DATA_ROOT", tmp_path / "raw" / "P050")
    monkeypatch.setattr(
        BUILDER,
        "PARTICIPANTS",
        (("user1025", "ckc1c", "1"), ("user3025", "ckc2c", "1")),
    )
    monkeypatch.setattr(BUILDER, "suricata_rules_metadata", lambda: {})

    def fake_build_participant(participant, scenario, run, _rules, *, event_output_path):
        event_output_path.write_text('{"temporary":true}\n', encoding="utf-8")
        coverage = {
            family: {"event_count": 1}
            for family in ("host", "zeek", "suricata")
        }
        return {
            "inventory": {"participant_id": participant, "source_coverage": coverage},
            "extraction": {"participant_id": participant, "pcap_count": 0, "pcaps": []},
            "event_count": 1,
            "source_types": {"host_auth": 1},
            "event_output": str(event_output_path),
        }

    def fake_export_csv_only(*, event_paths):
        assert set(event_paths) == {"user1025", "user3025"}
        assert all(path.is_file() for path in event_paths.values())
        destinations = {}
        for participant in event_paths:
            path = BUILDER.participant_csv_path(participant)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("event_id\n1\n", encoding="utf-8")
            destinations[participant] = str(path)
        return {"event_outputs": destinations}

    monkeypatch.setattr(BUILDER, "build_participant", fake_build_participant)
    monkeypatch.setattr(BUILDER, "export_csv_only", fake_export_csv_only)
    result = BUILDER.build()

    for participant in ("user1025", "user3025"):
        folder = dataset_output / participant
        assert (folder / f"p050_{participant}_experiment3_events.csv").is_file()
        assert (folder / f"p050_{participant}_participant_metadata.csv").is_file()
        assert not list(folder.glob("*events.jsonl"))
    assert (dataset_output / "p050_experiment3_source_inventory.json").is_file()
    assert (dataset_output / "p050_experiment3_extraction_status.json").is_file()
    assert not list(dataset_output.glob("p050_*_events.jsonl"))
    assert set(result["csv_outputs"]) == {"user1025", "user3025"}
