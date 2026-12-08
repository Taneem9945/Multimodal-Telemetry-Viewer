from __future__ import annotations

import gzip
import importlib.util
import json
import sys
from pathlib import Path

from src.mixed_data.source_manifest import P025PrototypeManifest, SourceSpec, iter_source_specs, open_source_text


ROOT = Path(__file__).resolve().parents[1]
BUILDER_PATH = ROOT / "dataset_pipeline" / "p050_event_pipeline.py"
SPEC = importlib.util.spec_from_file_location("gzip_experiment3_builder", BUILDER_PATH)
BUILDER = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = BUILDER
SPEC.loader.exec_module(BUILDER)


def _manifest(root: Path, source: SourceSpec) -> P025PrototypeManifest:
    return P025PrototypeManifest(
        name="gzip-test",
        description="compressed source fixture",
        dataset_root=root.parent,
        scenario_path=Path(root.name),
        scenario_root=root,
        window_seconds=30,
        log_year=2025,
        log_timezone="UTC",
        selected_sources=(source,),
        future_sources=(),
    )


def test_exact_source_path_falls_back_to_gzip_file(tmp_path: Path):
    scenario = tmp_path / "run"
    path = scenario / "suricata" / "eve.json.gz"
    path.parent.mkdir(parents=True)
    with gzip.open(path, "wt", encoding="utf-8") as file:
        file.write('{"timestamp":"2025-07-12T00:00:00Z"}\n')
    source = SourceSpec(
        id="eve",
        source_type="suricata_event",
        parser="suricata_json",
        role="intrusion_detection",
        path=Path("suricata/eve.json"),
        resolved_path=scenario / "suricata" / "eve.json",
        required=False,
    )

    expanded = iter_source_specs(_manifest(scenario, source), source)

    assert len(expanded) == 1
    assert expanded[0].resolved_path == path
    assert expanded[0].id.endswith("eve.json.gz")


def test_glob_source_matches_gzip_terminal_recordings(tmp_path: Path):
    scenario = tmp_path / "run"
    path = scenario / "operator" / "experiment-20250712.cast.gz"
    path.parent.mkdir(parents=True)
    with gzip.open(path, "wt", encoding="utf-8") as file:
        file.write('{"version":2}\n')
    source = SourceSpec(
        id="cast",
        source_type="terminal_recording",
        parser="terminal_cast",
        role="operator_terminal",
        path=Path("*/experiment-*.cast"),
        resolved_path=scenario / "*/experiment-*.cast",
        required=False,
    )

    expanded = iter_source_specs(_manifest(scenario, source), source)

    assert [item.resolved_path for item in expanded] == [path]


def test_open_source_text_reads_gzip_content(tmp_path: Path):
    path = tmp_path / "record.log.gz"
    with gzip.open(path, "wt", encoding="utf-8") as file:
        file.write("compressed line\n")

    with open_source_text(path, encoding="utf-8", errors="replace") as file:
        assert file.readline() == "compressed line\n"


def test_original_zeek_and_suricata_detection_reads_gzip_logs(tmp_path: Path):
    zeek_path = tmp_path / "zeek" / "conn.log.gz"
    eve_path = tmp_path / "suricata" / "eve.json.gz"
    zeek_path.parent.mkdir(parents=True)
    eve_path.parent.mkdir(parents=True)
    with gzip.open(zeek_path, "wt", encoding="utf-8") as file:
        file.write(json.dumps({"ts": 1, "uid": "C1"}) + "\n")
    with gzip.open(eve_path, "wt", encoding="utf-8") as file:
        file.write(json.dumps({"timestamp": "2025-07-12T00:00:00Z", "event_type": "alert"}) + "\n")

    assert "zeek_conn" in BUILDER.original_zeek_families(tmp_path, [])
    assert BUILDER.has_valid_suricata_eve(tmp_path, [])


def test_raw_record_attachment_decodes_gzip_json_line(tmp_path: Path):
    path = tmp_path / "conn.log.gz"
    record = {"ts": 1752242473.84, "uid": "C1", "id.orig_h": "192.0.2.1"}
    with gzip.open(path, "wt", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")

    assert BUILDER.raw_record_for_line(path, 1) == record


def test_operator_detail_parsers_read_gzip_uat_and_cast(tmp_path: Path, monkeypatch):
    uat_path = tmp_path / "operator" / "UAT-2025-07-12.tsv.gz"
    cast_path = tmp_path / "operator" / "experiment-20250712.cast.gz"
    uat_path.parent.mkdir(parents=True)
    with gzip.open(uat_path, "wt", encoding="utf-8") as file:
        file.write("# Version: 1.12.6\n")
        file.write("Timestamp\tWindow Id\tWindow Class\tWindow Name\tEvent\tAdditional\tProcess Name\n")
        file.write("1752280369362\t1\tQterminal\tattacker@host: ~\tKU\t57,n,Letter\tqterminal\n")
        file.write("1752280369573\t1\tQterminal\tattacker@host: ~\tKU\t36,Return,Special\tqterminal\n")
    with gzip.open(cast_path, "wt", encoding="utf-8") as file:
        file.write(json.dumps({"version": 2, "timestamp": 1752280266}) + "\n")
        file.write(json.dumps([0.1, "o", "attacker@host:~$ id\r\n"]) + "\n")
    monkeypatch.setattr(BUILDER, "DATA_ROOT", tmp_path)

    uat_events = BUILDER.parse_uat_detail(uat_path, "puser0002", "training")
    cast_events = BUILDER.parse_cast_detail(cast_path, "puser0002", "training")

    assert any(event["source_type"] == "uat" and event["typed_text"] == "n" for event in uat_events)
    assert any(event["event_type"] == "terminal_session" for event in cast_events)
    assert any(event["event_type"] == "terminal_cast_event" for event in cast_events)
