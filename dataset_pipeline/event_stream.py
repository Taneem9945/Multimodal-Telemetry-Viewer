"""Timestamp normalization and sorted JSONL event-stream helpers."""

from __future__ import annotations

import heapq
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def event_timestamp_seconds(event: dict[str, Any]) -> float | None:
    value = event.get("timestamp")
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            normalized = value.replace("Z", "+00:00")
            normalized = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", normalized)
            parsed = datetime.fromisoformat(normalized)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
        except ValueError:
            pass
    epoch = event.get("timestamp_epoch")
    return float(epoch) if isinstance(epoch, (int, float)) else None


def has_value(value: Any) -> bool:
    return value is not None and value != "" and value != [] and value != {}


def event_sort_key(event: dict[str, Any]) -> tuple[bool, float, str]:
    timestamp = event_timestamp_seconds(event)
    return (
        timestamp is None,
        timestamp if timestamp is not None else 0.0,
        str(event.get("stable_record_id") or ""),
    )


def iter_jsonl_events(path: Path) -> Iterable[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as file:
        for line in file:
            if line.strip():
                yield json.loads(line)


def merge_sorted_jsonl(
    inputs: list[Path], output_path: Path
) -> tuple[int, Counter[str]]:
    total = 0
    counts: Counter[str] = Counter()
    streams = [iter_jsonl_events(path) for path in inputs]
    with output_path.open("w", encoding="utf-8") as output:
        for event in heapq.merge(*streams, key=event_sort_key):
            output.write(json.dumps(event, ensure_ascii=True) + "\n")
            counts[str(event.get("source_type", ""))] += 1
            total += 1
    return total, counts


def write_sorted_run(events: list[dict[str, Any]], run_path: Path) -> None:
    events.sort(key=event_sort_key)
    with run_path.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event, ensure_ascii=True) + "\n")
