from __future__ import annotations

import csv
import importlib.util
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
BUILDER_PATH = ROOT / "dataset_pipeline" / "p050_event_pipeline.py"
SPEC = importlib.util.spec_from_file_location("p029_dictionary_schema_builder", BUILDER_PATH)
BUILDER = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = BUILDER
SPEC.loader.exec_module(BUILDER)


@pytest.mark.parametrize(
    "misspelled_column",
    [
        "feature_sensor_packet_payload_passowrd_json",
        "feature_sensor_packet_payload_passwprd_json",
    ],
)
def test_sensor_packet_password_spelling_variants_map_to_canonical_column(misspelled_column):
    source = {misspelled_column: '["password"]'}

    BUILDER.canonicalize_csv_fields({}, source, {}, {})

    assert source == {"feature_sensor_packet_payload_password_json": '["password"]'}


def test_p029_zeek_ssl_ja3_is_documented_in_master_dictionary():
    dictionary = ROOT / "notes" / "data_dictionary.csv"
    with dictionary.open("r", newline="", encoding="utf-8-sig") as file:
        columns = [row["column_name"] for row in csv.DictReader(file)]

    assert columns.count("zeek_ssl_ja3") == 1
