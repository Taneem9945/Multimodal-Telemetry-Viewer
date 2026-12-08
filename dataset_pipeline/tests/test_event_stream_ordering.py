from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from _event_pipeline_support import MODULE


def test_event_sort_key_sorts_mixed_iso_precision_chronologically():
    fractional = {"timestamp": "2025-07-29T13:30:05.900000Z", "stable_record_id": "a"}
    whole_second = {"timestamp": "2025-07-29T13:30:05Z", "stable_record_id": "b"}

    assert MODULE.event_sort_key(whole_second) < MODULE.event_sort_key(fractional)


def test_external_jsonl_merge_preserves_timestamp_order_and_distinct_ties(tmp_path: Path):
    first = tmp_path / "first.jsonl"
    second = tmp_path / "second.jsonl"
    output = tmp_path / "merged.jsonl"
    first.write_text(
        '{"timestamp":"2025-01-01T00:00:00Z","stable_record_id":"a"}\n'
        '{"timestamp":"2025-01-01T00:00:02Z","stable_record_id":"c"}\n',
        encoding="utf-8",
    )
    second.write_text(
        '{"timestamp":"2025-01-01T00:00:00Z","stable_record_id":"b"}\n'
        '{"timestamp":"2025-01-01T00:00:01Z","stable_record_id":"d"}\n',
        encoding="utf-8",
    )

    total, counts = MODULE.merge_sorted_jsonl([first, second], output)

    events = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert total == 4
    assert counts == {"": 4}
    assert [event["stable_record_id"] for event in events] == ["a", "b", "d", "c"]
