"""Reconstruct operator actions from UAT and asciinema cast files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, TextIO


ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")
PROMPT_RE = re.compile(r"(?:^|\n)(?:[^\n]*[#$>]\s+)([^\n]*)")
UAT_SPECIAL_KEYS = {
    "Return": "\n",
    "Enter": "\n",
    "BackSpace": "\b",
    "Backspace": "\b",
    "Tab": "\t",
}


def working_dir(window_title: str) -> str | None:
    match = re.search(r"@[^:]+:(.+?)(?:\s+[$#]|$)", window_title)
    return match.group(1).strip() if match else None


def parse_uat_detail(
    path: Path,
    participant: str,
    scenario: str,
    *,
    open_text: Callable[..., TextIO],
    iso_epoch: Callable[[float | int | str | None], str | None],
    data_root: Path,
) -> list[dict[str, Any]]:
    sessions: list[dict[str, Any]] = []
    chars: list[str] = []
    key_events: list[dict[str, Any]] = []
    current_window = ""
    current_application = ""
    started: float | None = None
    session_id = 0

    def flush(timestamp: float | None) -> None:
        nonlocal chars, key_events, started, session_id
        text = "".join(chars).strip()
        if text and started is not None:
            session_id += 1
            is_terminal = "terminal" in current_application.lower() or "terminal" in current_window.lower()
            sessions.append(
                {
                    "timestamp": iso_epoch(started),
                    "timestamp_epoch": started,
                    "participant_id": participant,
                    "scenario_name": scenario,
                    "source_type": "uat",
                    "event_type": "terminal_input" if is_terminal else "ui_activity",
                    "application": current_application or None,
                    "window_title": current_window or None,
                    "tool": "terminal" if is_terminal else "ui",
                    "typed_text": text,
                    "command": text if is_terminal else None,
                    "working_dir": working_dir(current_window),
                    "session_id": f"{participant}:{scenario}:{path.name}:{session_id}",
                    "source_file": str(path.relative_to(data_root)).replace("\\", "/"),
                    "source_row": key_events[0]["source_row"] if key_events else None,
                    "source_specific_fields": {"key_events": list(key_events)},
                }
            )
        chars = []
        key_events = []
        started = timestamp

    with open_text(path, encoding="utf-8", errors="replace") as file:
        for row_number, line in enumerate(file, start=1):
            if line.startswith("#"):
                continue
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            try:
                timestamp = int(parts[0].strip()) / 1000.0
            except ValueError:
                continue
            application = parts[2].strip() if len(parts) > 2 else ""
            window = parts[3].strip() if len(parts) > 3 else ""
            if current_window and window != current_window:
                flush(timestamp)
            current_window = window
            current_application = application
            if started is None:
                started = timestamp
            key = parts[5].strip() if len(parts) > 5 else ""
            key_parts = key.split(",")
            key_name = key_parts[1] if len(key_parts) > 1 else ""
            key_type = key_parts[2] if len(key_parts) > 2 else ""
            key_events.append(
                {
                    "source_row": row_number,
                    "timestamp": iso_epoch(timestamp),
                    "timestamp_epoch": timestamp,
                    "process_id": parts[1].strip() if len(parts) > 1 else None,
                    "application": application or None,
                    "window_title": window or None,
                    "event_type": parts[4].strip(),
                    "key_code": key_parts[0] if key_parts else None,
                    "key_name": key_name or None,
                    "key_type": key_type or None,
                    "key_state": parts[4].strip(),
                }
            )
            if "KU" not in parts[4]:
                continue
            if key_type in {"Letter", "Number", "Symbol"}:
                chars.append(key_name)
            elif key_name in UAT_SPECIAL_KEYS:
                mapped = UAT_SPECIAL_KEYS[key_name]
                if mapped == "\n":
                    flush(timestamp)
                elif mapped == "\b" and chars:
                    chars.pop()
                elif mapped != "\t":
                    chars.append(mapped)
    flush(None)
    return sessions


def parse_cast_detail(
    path: Path,
    participant: str,
    scenario: str,
    *,
    open_text: Callable[..., TextIO],
    iso_epoch: Callable[[float | int | str | None], str | None],
    data_root: Path,
) -> list[dict[str, Any]]:
    with open_text(path, encoding="utf-8", errors="replace") as file:
        lines = file.read().splitlines()
    if not lines:
        return []
    try:
        header = json.loads(lines[0])
    except json.JSONDecodeError:
        return []
    base = float(header.get("timestamp", 0) or 0)
    chunks: list[dict[str, Any]] = []
    display = ""
    for index, line in enumerate(lines[1:], start=2):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, list) or len(entry) < 3:
            continue
        timestamp = base + float(entry[0])
        text = ANSI_RE.sub("", str(entry[2]))
        chunks.append(
            {
                "event_index": index,
                "relative_seconds": float(entry[0]),
                "timestamp": iso_epoch(timestamp),
                "timestamp_epoch": timestamp,
                "event_type": entry[1],
                "text": text,
            }
        )
        display += text
    commands: list[dict[str, Any]] = []
    for index, line in enumerate(display.splitlines(), start=1):
        match = PROMPT_RE.search(line)
        if not match:
            continue
        command = match.group(1).strip()
        if len(command) > 1:
            commands.append({"command": command, "line_number": index})
    relative = str(path.relative_to(data_root)).replace("\\", "/")
    session_id = f"{participant}:{scenario}:{relative}"
    result: list[dict[str, Any]] = []
    for command in commands:
        command_chunk = next((chunk for chunk in chunks if command["command"] in chunk["text"]), None)
        result.append(
            {
                "timestamp": command_chunk["timestamp"] if command_chunk else iso_epoch(base),
                "timestamp_epoch": command_chunk["timestamp_epoch"] if command_chunk else base,
                "participant_id": participant,
                "scenario_name": scenario,
                "source_type": "terminal_recording",
                "event_type": "terminal_command",
                "application": "terminal",
                "window_title": None,
                "tool": "terminal",
                "action_category": "execution",
                "action_name": "terminal_command",
                "command": command["command"],
                "typed_text": command["command"],
                "session_id": session_id,
                "working_dir": None,
                "source_file": relative,
                "source_row": command["line_number"],
                "source_specific_fields": {},
            }
        )
    for chunk in chunks:
        result.append(
            {
                "timestamp": chunk["timestamp"],
                "timestamp_epoch": base + chunk["relative_seconds"],
                "participant_id": participant,
                "scenario_name": scenario,
                "source_type": "terminal_recording",
                "event_type": "terminal_cast_event",
                "application": "terminal",
                "tool": "terminal",
                "role": "operator_terminal",
                "source_file": relative,
                "source_row": chunk["event_index"],
                "session_id": session_id,
                "source_specific_fields": {
                    "relative_seconds": chunk["relative_seconds"],
                    "cast_event_type": chunk["event_type"],
                    "text": chunk["text"],
                },
            }
        )
    result.append(
        {
            "timestamp": iso_epoch(base),
            "timestamp_epoch": base,
            "participant_id": participant,
            "scenario_name": scenario,
            "source_type": "terminal_recording",
            "event_type": "terminal_session",
            "application": "terminal",
            "tool": "terminal",
            "role": "operator_terminal",
            "source_file": relative,
            "source_row": 1,
            "session_id": session_id,
            "source_specific_fields": {"cast_header": header},
        }
    )
    return result
