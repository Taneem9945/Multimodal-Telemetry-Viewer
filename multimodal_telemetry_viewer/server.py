"""Local video and normalized-event review prototype (Python standard library only)."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import mimetypes
import os
import re
import sqlite3
import sys
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


HERE = Path(__file__).resolve().parent
EXPERIMENT3_ROOT = HERE.parent
if str(EXPERIMENT3_ROOT) not in sys.path:
    sys.path.insert(0, str(EXPERIMENT3_ROOT))
from dataset_pipeline.workspace_paths import WATCHER_DATA_ROOT
from dataset_pipeline.tools.convert_video_playback import media_id_for_path

OUTPUT_ROOT = HERE.parent / "outputs"
DATA_ROOT = WATCHER_DATA_ROOT
CACHE_ROOT = HERE / "cache"
STATIC_FILES = {"/": "index.html", "/app.js": "app.js", "/utc.js": "utc.js", "/live_refresh.js": "live_refresh.js", "/styles.css": "styles.css"}
VIDEO_EXTENSIONS = {".ogv", ".ogg", ".webm", ".mp4", ".m4v", ".mov", ".mkv", ".avi"}
CSV_NAME = re.compile(r"^(?P<base>.+_experiment3_events)(?:_part(?P<part>\d+))?\.csv$", re.I)
MAX_EVENT_LIMIT = 500
INDEX_SCHEMA_VERSION = "3"

csv.field_size_limit(min(sys.maxsize, 2_147_483_647))

_catalog_lock = threading.Lock()
_catalog_cache: dict | None = None
_index_lock = threading.Lock()
_index_states: dict[str, dict] = {}


def select_csv_inputs(canonical_path: Path) -> list[Path]:
    """Use the full CSV, or numerically ordered parts when the full file is absent."""
    canonical_path = Path(canonical_path)
    if canonical_path.is_file():
        return [canonical_path]
    parts = []
    for path in canonical_path.parent.glob(f"{canonical_path.stem}_part*.csv"):
        match = re.fullmatch(re.escape(canonical_path.stem) + r"_part(\d+)\.csv", path.name, re.I)
        if match:
            parts.append((int(match.group(1)), path))
    return [path for _, path in sorted(parts)]


def event_group(row: dict[str, str]) -> str:
    source = (row.get("source_type") or "").casefold()
    if source.startswith(("uat", "terminal")):
        return "operator"
    if source.startswith(("host_", "auth", "syslog")):
        return "host"
    if source.startswith(("sensor_", "background_telemetry")):
        return "sensor"
    if source.startswith(("apt_repo", "hacktools", "tool", "repository")):
        return "tools"
    if source.startswith(("zeek_", "suricata", "network")) or any(
        isinstance(key, str) and value not in (None, "", "0") and key.startswith(("zeek_", "suricata_"))
        and not key.endswith("_availability") for key, value in row.items()
    ):
        return "network"
    if any(row.get(key) for key in ("command", "typed_text", "terminal_text")):
        return "operator"
    if row.get("host_syslog_message"):
        return "host"
    return "other"


def _parse_epoch(value: str | None) -> float | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _fingerprint(paths: list[Path]) -> str:
    values = [INDEX_SCHEMA_VERSION]
    for path in paths:
        stat = path.stat()
        values.append(f"{path.resolve()}:{stat.st_size}:{stat.st_mtime_ns}")
    return hashlib.sha256("\n".join(values).encode()).hexdigest()


def _read_csv_record(handle) -> bytes | None:
    """Read one logical CSV record, including embedded newlines in quoted fields."""
    chunks = bytearray()
    in_quotes = False
    while True:
        line = handle.readline()
        if not line:
            return bytes(chunks) if chunks else None
        chunks.extend(line)
        if line.count(b'"') % 2:
            in_quotes = not in_quotes
        if not in_quotes:
            return bytes(chunks)


def _csv_values(record: bytes) -> list[str]:
    return next(csv.reader([record.decode("utf-8-sig")]))


def _iter_csv_records(handle):
    while True:
        offset = handle.tell()
        record = _read_csv_record(handle)
        if record is None:
            return
        yield offset, record


def _compact_summary(row: dict[str, str], group: str) -> dict:
    preferred = (
        "timestamp_utc", "event_id", "source_type", "event_type", "zeek_event_type",
        "suricata_event_type", "source_host", "host", "user", "username", "action_name",
        "action_category", "command", "typed_text", "application", "window_title", "working_dir",
        "source_file", "source_row", "scenario", "participant", "src_ip",
        "src_port", "dest_ip", "dest_port", "protocol", "zeek_conn_service", "zeek_dns_query",
        "zeek_http_host", "zeek_http_uri", "zeek_ssh_auth_success", "suricata_alert_signature",
        "suricata_alert_signature_id", "suricata_alert_severity", "suricata_alert_action",
        "suricata_http_hostname", "suricata_dns_query", "source_origin", "extraction_method",
        "event_summary", "summary",
    )
    output = {
        key: row[key][:8192 if key in {"command", "typed_text"} else 320]
        for key in preferred if row.get(key)
    }
    if len(row.get("command", "")) > 8192:
        output["command_truncated"] = True
    output["source_group"] = group
    return output


def build_index(csv_paths: list[Path], database_path: Path, progress=None) -> dict:
    """Index timestamps and feed summaries, keeping full row details in the source CSV."""
    paths = [Path(path) for path in csv_paths]
    if not paths:
        raise FileNotFoundError("No normalized CSV input files were found")
    fingerprint = _fingerprint(paths)
    database_path = Path(database_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=".session-index-", suffix=".sqlite3", dir=database_path.parent)
    os.close(fd)
    temporary = Path(temporary_name)
    event_count = untimed_count = 0
    availability = {"zeek_availability": 0, "suricata_availability": 0}
    groups = {}
    try:
        connection = sqlite3.connect(temporary)
        connection.execute("PRAGMA journal_mode=OFF")
        connection.execute("PRAGMA synchronous=OFF")
        connection.execute("PRAGMA temp_store=MEMORY")
        connection.executescript("""
            CREATE TABLE events (
                row_id INTEGER PRIMARY KEY,
                epoch REAL,
                timestamp TEXT NOT NULL,
                event_id TEXT NOT NULL,
                source_group TEXT NOT NULL,
                source_type TEXT NOT NULL,
                event_type TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                file_index INTEGER NOT NULL,
                byte_offset INTEGER NOT NULL
            );
            CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        insert_sql = """INSERT INTO events
            (epoch, timestamp, event_id, source_group, source_type, event_type, summary_json, file_index, byte_offset)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"""
        pending = []
        expected_header = None
        for file_index, path in enumerate(paths):
            with path.open("rb", buffering=1024 * 1024) as handle:
                header_record = _read_csv_record(handle)
                header = _csv_values(header_record) if header_record else []
                if not header or "timestamp_utc" not in header:
                    raise ValueError(f"Normalized CSV has no timestamp_utc column: {path}")
                if expected_header is None:
                    expected_header = header
                elif header != expected_header:
                    raise ValueError(f"CSV part schema differs from its first part: {path}")
                for byte_offset, raw_record in _iter_csv_records(handle):
                    if not raw_record.strip():
                        continue
                    values = _csv_values(raw_record)
                    if len(values) != len(header):
                        raise ValueError(f"{path}: record at byte {byte_offset} has {len(values)} values; expected {len(header)}")
                    row = dict(zip(header, values))
                    timestamp = (row.get("timestamp_utc") or "").strip()
                    epoch = _parse_epoch(timestamp)
                    if epoch is None:
                        untimed_count += 1
                    group = event_group(row)
                    groups[group] = groups.get(group, 0) + 1
                    for family in availability:
                        try:
                            availability[family] = max(availability[family], int(row.get(family) or 0))
                        except ValueError:
                            pass
                    summary = _compact_summary(row, group)
                    pending.append((epoch, timestamp, row.get("event_id") or "", group,
                                    row.get("source_type") or "", row.get("event_type") or "",
                                    json.dumps(summary, separators=(",", ":"), ensure_ascii=False),
                                    file_index, byte_offset))
                    event_count += 1
                    if len(pending) >= 1000:
                        connection.executemany(insert_sql, pending)
                        connection.commit()
                        pending.clear()
                        if progress:
                            progress(event_count, untimed_count)
        if pending:
            connection.executemany(insert_sql, pending)
        connection.execute("CREATE INDEX events_epoch_idx ON events(epoch)")
        connection.execute("CREATE INDEX events_group_epoch_idx ON events(source_group, epoch)")
        min_epoch, max_epoch = connection.execute("SELECT MIN(epoch), MAX(epoch) FROM events").fetchone()
        groups = dict(connection.execute("SELECT source_group, COUNT(*) FROM events GROUP BY source_group"))
        metadata = {
            "fingerprint": fingerprint,
            "schema_version": INDEX_SCHEMA_VERSION,
            "event_count": event_count,
            "untimed_count": untimed_count,
            "min_epoch": min_epoch,
            "max_epoch": max_epoch,
            "groups": groups,
            **availability,
        }
        connection.executemany("INSERT INTO metadata(key, value) VALUES (?, ?)",
                               [(key, json.dumps(value)) for key, value in metadata.items()])
        connection.commit()
        connection.close()
        connection = None
        os.replace(temporary, database_path)
        if progress:
            progress(event_count, untimed_count)
        return metadata
    except Exception:
        try:
            connection.close()
        except (UnboundLocalError, AttributeError):
            pass
        temporary.unlink(missing_ok=True)
        raise


def read_index_status(database_path: Path) -> dict:
    if not Path(database_path).is_file():
        return {"state": "missing"}
    with sqlite3.connect(database_path) as connection:
        metadata = {key: json.loads(value) for key, value in connection.execute("SELECT key, value FROM metadata")}
    metadata["state"] = "ready"
    return metadata


def _load_summary(row) -> dict:
    item = json.loads(row[7])
    item.update({"row_id": row[0], "epoch": row[1], "timestamp_utc": row[2], "event_id": row[3],
                 "source_group": row[4], "source_type": row[5], "event_type": row[6]})
    return item


def query_events(database_path: Path, start_epoch: float, end_epoch: float,
                 group: str = "all", limit: int = 200, kind: str = "all") -> list[dict]:
    if end_epoch < start_epoch:
        raise ValueError("end_epoch must not be before start_epoch")
    if kind not in {"all", "terminal_commands"}:
        raise ValueError(f"Unsupported event kind: {kind}")
    limit = max(1, min(int(limit), MAX_EVENT_LIMIT))
    query = "SELECT row_id, epoch, timestamp, event_id, source_group, source_type, event_type, summary_json FROM events WHERE epoch BETWEEN ? AND ?"
    params: list = [float(start_epoch), float(end_epoch)]
    if group != "all":
        query += " AND source_group = ?"
        params.append(group)
    if kind == "terminal_commands":
        query += " AND COALESCE(json_extract(summary_json, '$.command'), '') <> '' AND ((source_type LIKE 'terminal%' AND event_type = 'terminal_command') OR (source_type = 'uat' AND event_type = 'terminal_input'))"
    query += " ORDER BY epoch, row_id LIMIT ?"
    params.append(limit)
    with sqlite3.connect(database_path) as connection:
        return [_load_summary(row) for row in connection.execute(query, params)]


def query_event_detail(database_path: Path, row_id: int, csv_paths: list[Path]) -> dict:
    with sqlite3.connect(database_path) as connection:
        row = connection.execute("SELECT file_index, byte_offset FROM events WHERE row_id = ?", (int(row_id),)).fetchone()
    if not row:
        raise KeyError(row_id)
    file_index, byte_offset = row
    if file_index >= len(csv_paths):
        raise ValueError("Normalized CSV file order changed; rebuild the local index")
    path = Path(csv_paths[file_index])
    with path.open("rb", buffering=1024 * 1024) as handle:
        header_record = _read_csv_record(handle)
        header = _csv_values(header_record) if header_record else []
        handle.seek(byte_offset)
        record = _read_csv_record(handle)
    if record is None:
        raise ValueError("Normalized CSV row is no longer available; rebuild the local index")
    values = _csv_values(record)
    if len(values) != len(header):
        raise ValueError("Normalized CSV schema changed; rebuild the local index")
    return {key: value for key, value in zip(header, values) if value not in (None, "")}


def count_events(database_path: Path, start_epoch: float, end_epoch: float,
                 group: str = "all", kind: str = "all") -> int:
    if kind not in {"all", "terminal_commands"}:
        raise ValueError(f"Unsupported event kind: {kind}")
    query = "SELECT COUNT(*) FROM events WHERE epoch BETWEEN ? AND ?"
    params: list = [float(start_epoch), float(end_epoch)]
    if group != "all":
        query += " AND source_group = ?"
        params.append(group)
    if kind == "terminal_commands":
        query += " AND COALESCE(json_extract(summary_json, '$.command'), '') <> '' AND ((source_type LIKE 'terminal%' AND event_type = 'terminal_command') OR (source_type = 'uat' AND event_type = 'terminal_input'))"
    with sqlite3.connect(database_path) as connection:
        return int(connection.execute(query, params).fetchone()[0])


def query_untimed(database_path: Path, offset: int = 0, limit: int = 100) -> list[dict]:
    limit = max(1, min(int(limit), MAX_EVENT_LIMIT))
    with sqlite3.connect(database_path) as connection:
        rows = connection.execute("""SELECT row_id, epoch, timestamp, event_id, source_group,
            source_type, event_type, summary_json FROM events WHERE epoch IS NULL
            ORDER BY row_id LIMIT ? OFFSET ?""", (limit, max(0, int(offset))))
        return [_load_summary(row) for row in rows]


def query_density(database_path: Path, start_epoch: float, end_epoch: float, buckets: int = 500) -> list[int]:
    buckets = max(10, min(int(buckets), 2000))
    if end_epoch <= start_epoch:
        return [0] * buckets
    result = [0] * buckets
    with sqlite3.connect(database_path) as connection:
        rows = connection.execute("""SELECT CAST(((epoch - ?) / ?) * ? AS INTEGER), COUNT(*)
            FROM events WHERE epoch BETWEEN ? AND ? GROUP BY 1""",
            (start_epoch, end_epoch - start_epoch, buckets, start_epoch, end_epoch))
        for index, count in rows:
            result[min(max(index, 0), buckets - 1)] = count
    return result


def _raw_dataset_root(dataset: str, data_root: Path) -> Path | None:
    candidates = [data_root / f"{dataset}_COMPLETE" / dataset,
                  data_root / dataset, data_root / f"{dataset}_COMPLETE"]
    return next((candidate for candidate in candidates if candidate.is_dir()), None)


def _participant_dir(root: Path | None, participant: str) -> Path | None:
    if root is None:
        return None
    expected = participant.casefold().removeprefix("p")
    try:
        for child in root.iterdir():
            if child.is_dir() and child.name.casefold().removeprefix("p") == expected:
                return child
    except OSError:
        return None
    return None


def _cast_anchor(video_path: Path, participant_root: Path) -> dict:
    """Read only colocated asciinema headers; cast events are never ingested."""
    candidates = []
    for cast_path in sorted(video_path.parent.glob("*.cast")):
        try:
            with cast_path.open("r", encoding="utf-8", errors="replace") as handle:
                header = json.loads(handle.readline())
            epoch = float(header.get("timestamp"))
            if header.get("version") != 2 or not math.isfinite(epoch) or epoch <= 0:
                continue
            instant = datetime.fromtimestamp(epoch, timezone.utc)
            timestamp = instant.strftime("%Y-%m-%dT%H:%M:%S")
            if instant.microsecond:
                timestamp += f".{instant.microsecond:06d}".rstrip("0")
            timestamp += "Z"
            candidates.append((epoch, timestamp, cast_path.relative_to(participant_root).as_posix()))
        except (OSError, ValueError, TypeError, json.JSONDecodeError, OverflowError):
            continue
    if not candidates:
        return {"anchor_timestamp": None, "anchor_epoch": None, "anchor_source_file": None}
    epoch, timestamp, source_file = min(candidates)
    return {"anchor_timestamp": timestamp, "anchor_epoch": epoch,
            "anchor_source_file": source_file, "anchor_method": "asciinema_v2_header"}


def _build_catalog(outputs_root: Path, data_root: Path) -> dict:
    entries: dict[str, dict] = {}
    for path in Path(outputs_root).rglob("*.csv"):
        match = CSV_NAME.fullmatch(path.name)
        if not match:
            continue
        relative = path.relative_to(outputs_root)
        if len(relative.parts) < 3:
            continue
        dataset, participant = relative.parts[0], path.parent.name
        base_name = match.group("base") + ".csv"
        key = (dataset, participant, str(path.parent / base_name))
        record = entries.setdefault(key, {"dataset": dataset, "participant": participant,
            "csv_path": Path(path.parent / base_name), "parts": [], "label": match.group("base")})
        if match.group("part"):
            record["parts"].append((int(match.group("part")), path))
        else:
            record["csv_path"] = path
    runs = {}
    media_cache = {}
    for (dataset, participant, _), record in entries.items():
        inputs = select_csv_inputs(record["csv_path"])
        if not inputs:
            continue
        relative_key = str(record["csv_path"].relative_to(outputs_root)).replace("\\", "/")
        run_id = hashlib.sha1(relative_key.encode()).hexdigest()[:16]
        stem = record["csv_path"].stem.removesuffix("_experiment3_events")
        label = stem
        prefix = dataset.casefold() + "_"
        if label.casefold().startswith(prefix):
            label = label[len(prefix):]
        raw_root = _raw_dataset_root(dataset, data_root)
        person_root = _participant_dir(raw_root, participant)
        media_key = (dataset, participant)
        if media_key not in media_cache:
            media, media_paths = [], []
            if person_root:
                try:
                    for candidate in person_root.rglob("*"):
                        if candidate.is_file() and candidate.suffix.casefold() in VIDEO_EXTENSIONS:
                            media_id = media_id_for_path(candidate)
                            media.append({"id": media_id, "name": candidate.name,
                                          "relative_path": str(candidate.relative_to(person_root)).replace("\\", "/"),
                                          "size_bytes": candidate.stat().st_size,
                                          "browser_copy_available": browser_playback_path(candidate, media_id) != candidate.resolve(),
                                          **_cast_anchor(candidate, person_root),
                                          "url": f"/api/video?media_id={media_id}"})
                            media_paths.append(candidate.resolve())
                except OSError:
                    media, media_paths = [], []
            media_cache[media_key] = (media, media_paths)
        media, media_paths = media_cache[media_key]
        runs[run_id] = {"id": run_id, "dataset": dataset, "participant": participant,
                        "label": label, "csv_files": [str(item.relative_to(outputs_root)).replace("\\", "/") for item in inputs],
                        "media": media, "_csv_paths": inputs, "_media_paths": media_paths}
    return runs


def discover_runs(outputs_root: Path | None = None, data_root: Path | None = None, refresh: bool = False) -> dict:
    global _catalog_cache
    with _catalog_lock:
        if refresh or _catalog_cache is None:
            _catalog_cache = _build_catalog(outputs_root or OUTPUT_ROOT, data_root or DATA_ROOT)
        return _catalog_cache


def _database_path(run_id: str) -> Path:
    return CACHE_ROOT / f"{run_id}.sqlite3"


def _index_stale_reason(status: dict, csv_paths: list[Path]) -> str:
    if status.get("state") != "ready":
        return ""
    if status.get("schema_version") != INDEX_SCHEMA_VERSION:
        return "Local index schema changed; rebuild the local index from the normalized CSV"
    if status.get("fingerprint") != _fingerprint(csv_paths):
        return "Normalized CSV changed since indexing; rebuild the local index"
    return ""


def browser_playback_path(source_path: Path, media_id: str) -> Path:
    """Prefer a browser-compatible cache copy while preserving the source recording."""
    if not re.fullmatch(r"[0-9a-f]{16}", media_id):
        return Path(source_path).resolve()
    converted = (CACHE_ROOT / "converted-media" / f"{media_id}.mp4").resolve()
    cache_root = CACHE_ROOT.resolve()
    if cache_root in converted.parents and converted.is_file():
        return converted
    source = Path(source_path).resolve()
    try:
        parts = source.relative_to(DATA_ROOT.resolve()).parts
    except ValueError:
        parts = ()
    if parts and parts[0].casefold().startswith(("user", "puser")):
        dataset, participant = DATA_ROOT.name, parts[0]
    else:
        dataset_index = 1 if len(parts) > 1 and parts[0].casefold().endswith("_complete") else 0
        dataset = parts[dataset_index] if len(parts) > dataset_index else None
        participant = next(
            (part for part in parts[dataset_index + 1:] if part.casefold().startswith(("user", "puser"))),
            None,
        )
    if dataset:
        candidates = []
        if participant:
            candidates.append(OUTPUT_ROOT / dataset / participant / f"{media_id}.mp4")
        candidates.append(OUTPUT_ROOT / dataset / f"{media_id}.mp4")
        for candidate in candidates:
            resolved = candidate.resolve()
            if OUTPUT_ROOT.resolve() in resolved.parents and resolved.is_file():
                return resolved
    return source


def _start_index(run_id: str, run: dict) -> dict:
    database = _database_path(run_id)
    try:
        fingerprint = _fingerprint(run["_csv_paths"])
    except OSError as exc:
        return {"state": "error", "error": str(exc)}
    existing = read_index_status(database)
    if existing.get("fingerprint") == fingerprint:
        return existing
    with _index_lock:
        state = _index_states.get(run_id)
        if state and state.get("state") == "indexing":
            return dict(state)
        _index_states[run_id] = {"state": "indexing", "rows_indexed": 0, "untimed_count": 0}

    def update(rows, untimed):
        with _index_lock:
            _index_states[run_id].update(rows_indexed=rows, untimed_count=untimed)

    def worker():
        try:
            metadata = build_index(run["_csv_paths"], database, update)
            with _index_lock:
                _index_states[run_id] = {**metadata, "state": "ready"}
        except Exception as exc:
            with _index_lock:
                _index_states[run_id] = {"state": "error", "error": str(exc)}

    threading.Thread(target=worker, name=f"session-index-{run_id}", daemon=True).start()
    return {"state": "indexing", "rows_indexed": 0, "untimed_count": 0}


class ReviewHandler(BaseHTTPRequestHandler):
    server_version = "MultimodalTelemetryViewer/1.0"

    def log_message(self, format, *args):
        print(f"[{self.log_date_time_string()}] {format % args}")

    def _json(self, payload: dict | list, status: int = 200):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _query(self):
        return parse_qs(urlparse(self.path).query)

    def _run(self, query):
        run_id = query.get("run_id", [""])[0]
        run = discover_runs().get(run_id)
        if not run:
            raise KeyError("Unknown normalized run")
        return run_id, run

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        try:
            if parsed.path in STATIC_FILES:
                return self._static(STATIC_FILES[parsed.path])
            if parsed.path == "/api/catalog":
                runs = discover_runs(refresh=query.get("refresh", ["0"])[0] == "1")
                return self._json([{key: value for key, value in run.items() if not key.startswith("_")}
                                   for run in runs.values()])
            if parsed.path == "/api/index/status":
                run_id, run = self._run(query)
                with _index_lock:
                    state = dict(_index_states.get(run_id, {}))
                if state.get("state") == "indexing":
                    return self._json(state)
                status = read_index_status(_database_path(run_id))
                stale_reason = _index_stale_reason(status, run["_csv_paths"])
                if stale_reason:
                    status["state"] = "stale"
                    status["error"] = stale_reason
                return self._json(status)
            if parsed.path in ("/api/events", "/api/event", "/api/untimed", "/api/density"):
                run_id, run = self._run(query)
                database = _database_path(run_id)
                status = read_index_status(database)
                if status.get("state") != "ready":
                    return self._json({"error": "Normalized CSV index is not ready", "index_state": status.get("state")}, 409)
                stale_reason = _index_stale_reason(status, run["_csv_paths"])
                if stale_reason:
                    return self._json({"error": stale_reason}, 409)
                if parsed.path == "/api/events":
                    start, end = float(query["start"][0]), float(query["end"][0])
                    kind = query.get("kind", ["all"])[0]
                    result = query_events(database, start, end, query.get("group", ["all"])[0],
                                          int(query.get("limit", ["200"])[0]), kind=kind)
                    total = count_events(database, start, end, query.get("group", ["all"])[0], kind=kind)
                    return self._json({"events": result, "total_in_window": total})
                if parsed.path == "/api/event":
                    return self._json(query_event_detail(database, int(query["row_id"][0]), run["_csv_paths"]))
                if parsed.path == "/api/untimed":
                    return self._json({"events": query_untimed(database, int(query.get("offset", ["0"])[0]),
                                                                  int(query.get("limit", ["100"])[0])),
                                       "untimed_count": status.get("untimed_count", 0)})
                start, end = float(query["start"][0]), float(query["end"][0])
                return self._json({"buckets": query_density(database, start, end,
                                                              int(query.get("buckets", ["500"])[0]))})
            if parsed.path == "/api/video":
                return self._video(query.get("media_id", [""])[0])
            return self._json({"error": "Not found"}, 404)
        except (KeyError, ValueError, OSError, sqlite3.Error) as exc:
            return self._json({"error": str(exc)}, 400)

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path != "/api/index":
            return self._json({"error": "Not found"}, 404)
        try:
            run_id, run = self._run(parse_qs(parsed.query))
            return self._json(_start_index(run_id, run), 202)
        except (KeyError, ValueError) as exc:
            return self._json({"error": str(exc)}, 400)

    def _static(self, name: str):
        path = HERE / name
        if not path.is_file():
            return self._json({"error": "Prototype asset missing"}, 404)
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(name)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _video(self, media_id: str):
        media = next((item for run in discover_runs().values() for item in run["media"] if item["id"] == media_id), None)
        if not media:
            return self._json({"error": "Unknown recording"}, 404)
        data_root = DATA_ROOT.resolve()
        matching = next((candidate for run in discover_runs().values() for candidate in run.get("_media_paths", [])
                         if media_id_for_path(candidate) == media_id), None)
        if not matching:
            return self._json({"error": "Recording is unavailable"}, 404)
        path = browser_playback_path(matching, media_id)
        allowed_roots = (data_root, CACHE_ROOT.resolve())
        if not any(root == path or root in path.parents for root in allowed_roots):
            return self._json({"error": "Recording path is outside the data and playback-cache directories"}, 403)
        size = path.stat().st_size
        start, end, status = 0, size - 1, 200
        range_header = self.headers.get("Range", "")
        if range_header:
            match = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
            if not match:
                self.send_error(416)
                return
            start = int(match.group(1) or 0)
            end = int(match.group(2) or size - 1)
            if start >= size or end < start:
                self.send_error(416)
                return
            end = min(end, size - 1)
            status = 206
        self.send_response(status)
        self.send_header("Content-Type", mimetypes.guess_type(path.name)[0] or "application/octet-stream")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(end - start + 1))
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Cache-Control", "private, max-age=3600")
        self.end_headers()
        with path.open("rb") as video:
            video.seek(start)
            remaining = end - start + 1
            while remaining:
                chunk = video.read(min(256 * 1024, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)


def _media_paths(run: dict) -> list[Path]:
    # The catalog stores display metadata; re-resolve media by stable ID without trusting request paths.
    root = _raw_dataset_root(run["dataset"], DATA_ROOT)
    person_root = _participant_dir(root, run["participant"])
    if not person_root:
        return []
    try:
        return [path for path in person_root.rglob("*") if path.is_file() and path.suffix.casefold() in VIDEO_EXTENSIONS]
    except OSError:
        return []


def main():
    host, port = "127.0.0.1", int(os.environ.get("MULTIMODAL_TELEMETRY_VIEWER_PORT", "8765"))
    server = ThreadingHTTPServer((host, port), ReviewHandler)
    print(f"Multimodal Telemetry Viewer running at http://{host}:{port}")
    print("Use Ctrl+C to stop. Large normalized runs are indexed only when selected.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
