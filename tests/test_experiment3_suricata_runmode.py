from __future__ import annotations

import importlib.util
import sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace


BUILDER_PATH = (
    Path(__file__).resolve().parents[1]
    / "dataset_pipeline"
    / "p050_event_pipeline.py"
)


def load_builder():
    spec = importlib.util.spec_from_file_location("experiment3_builder_test", BUILDER_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_suricata_pcap_replay_uses_single_thread_runmode(monkeypatch, tmp_path):
    builder = load_builder()
    commands = []

    monkeypatch.setattr(
        builder,
        "tool_status",
        lambda name: {
            "tool": name,
            "available": name == "suricata",
            "path": "/usr/bin/suricata" if name == "suricata" else None,
            "version": "test-version",
        },
    )
    monkeypatch.setattr(builder, "temporary_work_directory", lambda _prefix: nullcontext(str(tmp_path)))
    monkeypatch.setattr(builder, "read_generated_json_logs", lambda *_args, **_kwargs: [])

    def fake_run(command, **_kwargs):
        commands.append(command)
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(builder.subprocess, "run", fake_run)

    _, status = builder.run_pcap_tools(
        tmp_path / "capture.pcap",
        "user4029",
        "ckc2",
        set(),
        True,
        "/rules/suricata.rules",
    )

    assert status["suricata"]["status"] == "completed"
    assert commands[0][-2:] == ["--runmode", "single"]
