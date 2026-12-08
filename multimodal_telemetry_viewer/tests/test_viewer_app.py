import csv
import hashlib
import importlib.util
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.request import Request, urlopen
from http.server import ThreadingHTTPServer


MODULE_PATH = Path(__file__).resolve().parents[1] / "server.py"
SPEC = importlib.util.spec_from_file_location("multimodal_telemetry_viewer_server", MODULE_PATH)
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)


class MultimodalTelemetryViewerTests(unittest.TestCase):
    def test_full_csv_takes_precedence_over_parts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            full = root / "events_experiment3_events.csv"
            full.touch()
            (root / "events_experiment3_events_part1.csv").touch()
            (root / "events_experiment3_events_part2.csv").touch()
            (root / "events_experiment3_events_part1.xlsx").touch()

            self.assertEqual(server.select_csv_inputs(full), [full])

    def test_parts_are_used_in_numeric_order_when_full_csv_is_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = root / "events_experiment3_events.csv"
            part10 = root / "events_experiment3_events_part10.csv"
            part2 = root / "events_experiment3_events_part2.csv"
            (root / "events_experiment3_events_part1.xlsx").touch()
            part10.touch()
            part2.touch()

            self.assertEqual(server.select_csv_inputs(base), [part2, part10])

    def test_event_groups_use_normalized_source_fields(self):
        self.assertEqual(server.event_group({"source_type": "terminal_recording"}), "operator")
        self.assertEqual(server.event_group({"source_type": "host_auth"}), "host")
        self.assertEqual(server.event_group({"source_type": "zeek_dns"}), "network")
        self.assertEqual(server.event_group({"source_type": "suricata_event"}), "network")
        self.assertEqual(server.event_group({"source_type": "background_telemetry"}), "sensor")
        self.assertEqual(server.event_group({"source_type": "apt_repo"}), "tools")
        self.assertEqual(server.event_group({"source_type": "host_auth", "zeek_availability": "0"}), "host")

    def test_catalog_pairs_normalized_run_with_participant_video_and_ignores_parts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outputs = root / "outputs"
            raw = root / "data"
            participant_output = outputs / "P050" / "user1025"
            participant_output.mkdir(parents=True)
            full = participant_output / "p050_user1025_experiment3_events.csv"
            full.write_text("timestamp_utc,event_id\n", encoding="utf-8")
            (participant_output / "p050_user1025_experiment3_events_part1.csv").write_text("not loaded", encoding="utf-8")
            video = raw / "P050_COMPLETE" / "P050" / "user1025" / "ckc1c" / "1" / "recording.ogv"
            video.parent.mkdir(parents=True)
            video.write_bytes(b"video fixture")
            cast = video.parent / "session.cast"
            cast.write_text('{"version": 2, "timestamp": 1753459692}\n', encoding="utf-8")
            original_cache = server.CACHE_ROOT
            server.CACHE_ROOT = root / "cache"
            media_id = hashlib.sha1(str(video.resolve()).encode()).hexdigest()[:16]
            converted = server.CACHE_ROOT / "converted-media" / f"{media_id}.mp4"
            converted.parent.mkdir(parents=True)
            converted.write_bytes(b"mp4 fixture")

            runs = server._build_catalog(outputs, raw)
            server.CACHE_ROOT = original_cache
            self.assertEqual(len(runs), 1)
            run = next(iter(runs.values()))
            self.assertEqual(run["csv_files"], ["P050/user1025/p050_user1025_experiment3_events.csv"])
            self.assertEqual(len(run["media"]), 1)
            self.assertEqual(run["media"][0]["name"], "recording.ogv")
            self.assertTrue(run["media"][0]["browser_copy_available"])
            self.assertEqual(run["media"][0]["anchor_timestamp"], "2025-07-25T16:08:12Z")
            self.assertEqual(run["media"][0]["anchor_source_file"], "ckc1c/1/session.cast")

    def test_browser_playback_copy_is_preferred_without_replacing_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original_cache = server.CACHE_ROOT
            server.CACHE_ROOT = root / "cache"
            source = root / "recording.ogv"
            source.write_bytes(b"original-theora")
            media_id = hashlib.sha1(str(source.resolve()).encode()).hexdigest()[:16]
            converted = server.CACHE_ROOT / "converted-media" / f"{media_id}.mp4"
            converted.parent.mkdir(parents=True)
            converted.write_bytes(b"browser-mp4")

            self.assertEqual(server.browser_playback_path(source, media_id), converted)
            self.assertEqual(source.read_bytes(), b"original-theora")
            server.CACHE_ROOT = original_cache

    def test_participant_output_copy_is_used_when_shared_cache_is_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original_data = server.DATA_ROOT
            original_output = server.OUTPUT_ROOT
            original_cache = server.CACHE_ROOT
            server.DATA_ROOT = root / "raw"
            server.OUTPUT_ROOT = root / "outputs"
            server.CACHE_ROOT = root / "cache"
            source = server.DATA_ROOT / "P052_COMPLETE" / "P052" / "user0052" / "ckc1" / "1" / "recording.ogv"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"original-theora")
            media_id = server.media_id_for_path(source)
            converted = server.OUTPUT_ROOT / "P052" / "user0052" / f"{media_id}.mp4"
            converted.parent.mkdir(parents=True)
            converted.write_bytes(b"browser-mp4")

            self.assertEqual(server.browser_playback_path(source, media_id), converted)
            self.assertEqual(source.read_bytes(), b"original-theora")
            server.DATA_ROOT = original_data
            server.OUTPUT_ROOT = original_output
            server.CACHE_ROOT = original_cache

    def test_index_keeps_timed_and_untimed_rows_and_large_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "events.csv"
            index = root / "index.sqlite3"
            fields = ["timestamp_utc", "event_id", "source_type", "event_type", "terminal_text"]
            with source.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=fields)
                writer.writeheader()
                writer.writerow({
                    "timestamp_utc": "2025-07-22T14:16:27Z",
                    "event_id": "evt-1",
                    "source_type": "terminal_recording",
                    "event_type": "terminal_command",
                    "terminal_text": ("x" * 90_000) + "\r\n" + ("y" * 90_000),
                })
                writer.writerow({
                    "event_id": "evt-2",
                    "source_type": "host_syslog",
                    "event_type": "syslog_message",
                })

            server.build_index([source], index)
            status = server.read_index_status(index)
            self.assertEqual(status["event_count"], 2)
            self.assertEqual(status["schema_version"], server.INDEX_SCHEMA_VERSION)
            self.assertEqual(status["untimed_count"], 1)

            timed = server.query_events(index, 1753193786, 1753193788, "all", 10)
            self.assertEqual([item["event_id"] for item in timed], ["evt-1"])
            detail = server.query_event_detail(index, timed[0]["row_id"], [source])
            self.assertEqual(len(detail["terminal_text"]), 180_002)
            self.assertLess(index.stat().st_size, source.stat().st_size)

            untimed = server.query_untimed(index, 0, 10)
            self.assertEqual([item["event_id"] for item in untimed], ["evt-2"])

    def test_terminal_command_query_excludes_output_and_nonterminal_typed_text(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "events.csv"
            index = root / "index.sqlite3"
            fields = ["timestamp_utc", "event_id", "source_type", "event_type", "command", "terminal_text", "typed_text", "source_file", "source_row", "working_dir"]
            rows = [
                {"timestamp_utc": "2025-07-22T14:16:27Z", "event_id": "terminal-1", "source_type": "terminal_recording", "event_type": "terminal_command", "command": "nmap -sn 10.0.0.0/24", "source_file": "experiment-001.cast", "source_row": "18", "working_dir": "/home/kali"},
                {"timestamp_utc": "2025-07-22T14:16:28Z", "event_id": "output-1", "source_type": "terminal_recording", "event_type": "terminal_cast_event", "terminal_text": "scan complete"},
                {"timestamp_utc": "2025-07-22T14:16:29Z", "event_id": "uat-1", "source_type": "uat", "event_type": "terminal_input", "command": "whoami", "typed_text": "whoami"},
                {"timestamp_utc": "2025-07-22T14:16:30Z", "event_id": "ui-1", "source_type": "uat", "event_type": "ui_activity", "typed_text": "search query"},
            ]
            with source.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=fields)
                writer.writeheader()
                writer.writerows(rows)

            server.build_index([source], index)
            center = server._parse_epoch("2025-07-22T14:16:28Z")
            commands = server.query_events(index, center - 5, center + 5, kind="terminal_commands")
            total = server.count_events(index, center - 5, center + 5, kind="terminal_commands")

            self.assertEqual([item["event_id"] for item in commands], ["terminal-1", "uat-1"])
            self.assertEqual([item["command"] for item in commands], ["nmap -sn 10.0.0.0/24", "whoami"])
            self.assertEqual(commands[0]["source_file"], "experiment-001.cast")
            self.assertEqual(commands[0]["source_row"], "18")
            self.assertEqual(commands[0]["working_dir"], "/home/kali")
            self.assertEqual(total, 2)

    def test_command_summary_preserves_long_commands_for_research_review(self):
        command = "echo " + ("x" * 1000)
        summary = server._compact_summary({"command": command, "source_file": "run.cast", "source_row": "12"}, "operator")
        self.assertEqual(summary["command"], command)
        self.assertEqual(summary["source_file"], "run.cast")
        self.assertEqual(summary["source_row"], "12")

        oversized = server._compact_summary({"command": "x" * 9000}, "operator")
        self.assertEqual(len(oversized["command"]), 8192)
        self.assertTrue(oversized["command_truncated"])

    def test_stale_index_explains_schema_rebuild_separately_from_csv_changes(self):
        reason = server._index_stale_reason({"state": "ready", "schema_version": "2"}, [])
        self.assertIn("schema changed", reason)
        self.assertIn("normalized CSV", reason)

    def test_local_api_indexes_normalized_rows_and_streams_video_ranges(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outputs = root / "outputs"
            data = root / "data"
            cache = root / "cache"
            participant_output = outputs / "P050" / "user1025"
            participant_output.mkdir(parents=True)
            event_csv = participant_output / "p050_user1025_experiment3_events.csv"
            with event_csv.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=["timestamp_utc", "event_id", "source_type", "event_type", "event_summary", "command", "zeek_availability", "suricata_availability"])
                writer.writeheader()
                writer.writerow({"timestamp_utc": "2025-07-22T14:16:27Z", "event_id": "evt-api", "source_type": "zeek_dns", "event_type": "dns_query", "event_summary": "example.test", "zeek_availability": "2", "suricata_availability": "0"})
                writer.writerow({"timestamp_utc": "2025-07-22T14:16:27Z", "event_id": "evt-command", "source_type": "terminal_recording", "event_type": "terminal_command", "command": "whoami"})
            video = data / "P050_COMPLETE" / "P050" / "user1025" / "ckc1c" / "1" / "recording.ogv"
            video.parent.mkdir(parents=True)
            video.write_bytes(b"0123456789")
            (video.parent / "session.cast").write_text('{"version": 2, "timestamp": 1753459692}\n', encoding="utf-8")

            original = (server.OUTPUT_ROOT, server.DATA_ROOT, server.CACHE_ROOT, server._catalog_cache)
            server.OUTPUT_ROOT, server.DATA_ROOT, server.CACHE_ROOT, server._catalog_cache = outputs, data, cache, None
            http = ThreadingHTTPServer(("127.0.0.1", 0), server.ReviewHandler)
            thread = threading.Thread(target=http.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{http.server_port}"
            with urlopen(f"{base}/api/catalog") as response:
                run = json.loads(response.read())[0]
            self.assertEqual(run["participant"], "user1025")
            self.assertEqual(run["media"][0]["anchor_timestamp"], "2025-07-25T16:08:12Z")
            request = Request(f"{base}/api/index?run_id={run['id']}", data=b"", method="POST")
            with urlopen(request) as response:
                self.assertEqual(json.loads(response.read())["state"], "indexing")
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                with urlopen(f"{base}/api/index/status?run_id={run['id']}") as response:
                    status = json.loads(response.read())
                if status.get("state") != "indexing":
                    break
                time.sleep(0.03)
            self.assertEqual(status["state"], "ready")
            self.assertEqual(status["event_count"], 2)
            self.assertEqual(status["zeek_availability"], 2)
            query = f"run_id={run['id']}&start=1753193786&end=1753193788&group=network"
            with urlopen(f"{base}/api/events?{query}") as response:
                events = json.loads(response.read())["events"]
            self.assertEqual(events[0]["event_id"], "evt-api")
            command_query = f"run_id={run['id']}&start=1753193786&end=1753193788&kind=terminal_commands"
            with urlopen(f"{base}/api/events?{command_query}") as response:
                commands = json.loads(response.read())
            self.assertEqual(commands["total_in_window"], 1)
            self.assertEqual(commands["events"][0]["command"], "whoami")
            with urlopen(f"{base}/api/event?run_id={run['id']}&row_id={events[0]['row_id']}") as response:
                detail = json.loads(response.read())
            self.assertEqual(detail["event_summary"], "example.test")
            media_id = run["media"][0]["id"]
            request = Request(f"{base}/api/video?media_id={media_id}", headers={"Range": "bytes=2-5"})
            with urlopen(request) as response:
                self.assertEqual(response.status, 206)
                self.assertEqual(response.read(), b"2345")
                self.assertEqual(response.headers["Content-Range"], "bytes 2-5/10")
            converted = cache / "converted-media" / f"{media_id}.mp4"
            converted.parent.mkdir(parents=True)
            converted.write_bytes(b"browser-compatible-copy")
            request = Request(f"{base}/api/video?media_id={media_id}", headers={"Range": "bytes=0-5"})
            with urlopen(request) as response:
                self.assertEqual(response.status, 206)
                self.assertEqual(response.read(), b"browse")
                self.assertTrue(response.headers["Content-Type"].startswith("video/mp4"))
            with event_csv.open("a", encoding="utf-8") as handle:
                handle.write("\n")
            with urlopen(f"{base}/api/index/status?run_id={run['id']}") as response:
                self.assertEqual(json.loads(response.read())["state"], "stale")
            http.shutdown()
            http.server_close()
            thread.join(timeout=2)
            server.OUTPUT_ROOT, server.DATA_ROOT, server.CACHE_ROOT, server._catalog_cache = original


if __name__ == "__main__":
    unittest.main()
