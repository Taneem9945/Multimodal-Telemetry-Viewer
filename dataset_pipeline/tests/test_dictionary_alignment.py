from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "dataset_pipeline" / "tools" / "align_dataset_dictionary.py"
SPEC = importlib.util.spec_from_file_location("experiment3_dictionary_alignment", SCRIPT)
ALIGN = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = ALIGN
SPEC.loader.exec_module(ALIGN)


def test_alignment_maps_verified_alias_and_preserves_unmapped_source_value():
    source = {
        "event_id": "evt-1",
        "suricata_alert_signature_id": "2260002",
        "feature_suricata_event_signature_id": "2260002",
        "suricata_stats_capture_errors": "0",
    }

    aligned, supplemental = ALIGN.align_record(
        source,
        ["event_id", "suricata_alert_signature_id", "timestamp_utc"],
        ["suricata_stats_capture_errors"],
    )

    assert list(aligned) == ["event_id", "suricata_alert_signature_id", "timestamp_utc"]
    assert aligned["suricata_alert_signature_id"] == "2260002"
    assert aligned["timestamp_utc"] == ""
    assert supplemental == ["0"]


def test_align_record_rejects_alias_conflict_instead_of_overwriting():
    source = {
        "suricata_alert_signature_id": "different",
        "feature_suricata_event_signature_id": "2260002",
    }

    with pytest.raises(ValueError, match="conflicting values"):
        ALIGN.align_record(source, ["suricata_alert_signature_id"], [])


def test_align_record_rejects_mirror_conflict():
    source = {
        "background_telemetry_features_component": "DockerAgent",
        "feature_background_telemetry_component": "OtherAgent",
    }

    with pytest.raises(ValueError, match="duplicate mirror mismatch"):
        ALIGN.align_record(source, [], ["background_telemetry_features_component"])


def test_normalize_source_header_removes_bom_from_event_id():
    assert ALIGN.normalize_source_header(["\ufeffevent_id", "timestamp_utc"]) == [
        "event_id",
        "timestamp_utc",
    ]

