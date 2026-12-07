from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import os
import re
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

_MODULE_PATH = Path(__file__).resolve()
WORKSPACE_ROOT = _MODULE_PATH.parents[1]
SCRIPTS_DIR = WORKSPACE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
from dataset_pipeline.paths import EXPERIMENT3_ROOT, WATCHER_AGENT_ROOT, WATCHER_DATA_ROOT

ROOT = WATCHER_AGENT_ROOT
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

P025_DATA_ROOT = WATCHER_DATA_ROOT / "P025_COMPLETE" / "P025"
OUTPUT_ROOT = EXPERIMENT3_ROOT / "outputs" / "P025"
MANIFEST_ROOT = OUTPUT_ROOT / "manifests"
MASTER_DATA_DICTIONARY = EXPERIMENT3_ROOT / "notes" / "data_dictionary.csv"
VIDEO_SUFFIXES = {".avi", ".mkv", ".mov", ".mp4", ".ogv", ".webm"}
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
BACKGROUND_LINE_RE = re.compile(
    r"^\[(?P<timestamp>\d{4}-\d\d-\d\dT[^\]]+)\]"
    r"\[(?P<level>[^\]]+)\]\[(?P<component>[^\]]+)\]"
    r"(?:\[(?P<subcomponent>[^\]]+)\])?\s*(?P<message>.*)$"
)
SURICATA_RUNTIME_RE = re.compile(
    r"^\[(?P<pid>\d+)\s*-\s*(?P<thread>[^\]]+)\]\s+"
    r"(?P<timestamp>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\s+"
    r"(?P<level>\w+):\s*(?P<component>[^:]+):\s*(?P<message>.*)$"
)

_BUILDER_SPEC = importlib.util.spec_from_file_location(
    "experiment3_p025_compat_builder",
    SCRIPTS_DIR / "build_experiment3.py",
)
EXPERIMENT3 = importlib.util.module_from_spec(_BUILDER_SPEC)
assert _BUILDER_SPEC and _BUILDER_SPEC.loader
_BUILDER_SPEC.loader.exec_module(EXPERIMENT3)

from src.mixed_data.events import NormalizedEvent
from src.mixed_data.parsers import PARSER_REGISTRY
from src.mixed_data.source_manifest import iter_source_specs, load_manifest, open_source_text, validate_manifest_files


@dataclass(frozen=True)
class P025Run:
    participant: str
    scenario: str
    run: str
    dataset_name: str = "P025"

    @property
    def stem(self) -> str:
        return f"{self.dataset_name.lower()}_{self.participant}_{self.scenario}_{self.run}"


def discover_runs(dataset_root: Path = P025_DATA_ROOT, dataset_name: str = "P025") -> list[P025Run]:
    runs = []
    participant_dirs = sorted(
        path for pattern in ("user*", "puser*") for path in dataset_root.glob(pattern)
    )
    for participant_dir in participant_dirs:
        if not participant_dir.is_dir() or participant_dir.name.lower().endswith((".orig", ".bak")):
            continue
        for scenario_dir in sorted(path for path in participant_dir.iterdir() if path.is_dir()):
            if scenario_dir.name.lower().endswith((".orig", ".bak")):
                continue
            for run_dir in sorted(path for path in scenario_dir.iterdir() if path.is_dir()):
                if run_dir.name.lower().endswith((".orig", ".bak")):
                    continue
                if run_dir.name.isdigit() or any(path.is_file() for path in run_dir.rglob("*")):
                    runs.append(P025Run(participant_dir.name, scenario_dir.name, run_dir.name, dataset_name))
    return runs


def manifest_data(dataset_root: Path, run: P025Run) -> dict[str, Any]:
    sources: list[dict[str, Any]] = []

    def add(source_id: str, source_type: str, parser: str, role: str, path: str) -> None:
        sources.append({
            "id": source_id,
            "source_type": source_type,
            "parser": parser,
            "role": role,
            "path": path,
            "required": False,
        })

    add("uat", "uat", "uat_tsv", "operator_input", "*/UAT-*.tsv*")
    add("terminal_recording", "terminal_recording", "terminal_cast", "operator_terminal", "*/experiment-*.cast")
    add("host_auth", "host_auth", "linux_auth_text", "host_authentication", "*/auth.log")
    add("host_syslog", "host_syslog", "linux_syslog", "host_system", "*/syslog")
    add("background_telemetry", "background_telemetry", "background_json", "host_telemetry", "*/bt.jsonl")
    add("background_telemetry_text", "background_telemetry", "background_text", "host_telemetry", "*/bt.log")
    add("sensor_packet", "sensor_packet", "sensor_text", "packet_metadata", "*/sensor.log")
    add("apt_repo", "apt_repo", "apache_log", "tool_delivery_http", "apt-repo/apt.log")
    add("hacktools", "hacktools", "apache_log", "tool_access_http", "apt-repo/hacktools.log")
    add("suricata_eve", "suricata_event", "suricata_json", "intrusion_detection", "suricata/eve.json")
    add("suricata_runtime", "suricata_runtime", "suricata_runtime_text", "sensor_runtime", "suricata/suricata.log")
    if run.dataset_name.upper() in {"P004", "P022", "PILOT003", "PILOT004"}:
        add("host_crontab", "host_crontab", "crontab_text", "host_configuration", "*/root")
    if run.dataset_name.upper() == "P022":
        add("zeek_analyzer", "zeek_analyzer", "zeek_json", "sensor_diagnostic", "zeek/analyzer.log")

    roles = {
        "conn": "network_connection", "dhcp": "network_assignment", "dns": "dns_activity",
        "files": "file_activity", "ftp": "ftp_activity", "http": "http_activity",
        "irc": "irc_activity", "kerberos": "authentication", "modbus": "industrial_protocol",
        "mysql": "database_activity", "ntlm": "authentication", "notice": "network_notice",
        "radius": "authentication", "rdp": "remote_desktop", "sip": "voip_activity",
        "smb_files": "file_activity", "smb_mapping": "file_activity", "smtp": "email_activity",
        "snmp": "network_management", "ssh": "ssh_activity", "ssl": "tls_activity",
        "weird": "network_anomaly", "x509": "certificate_activity", "capture_loss": "sensor_visibility",
        "stats": "sensor_statistics", "telemetry": "sensor_telemetry",
    }
    for filename, source_type in sorted(EXPERIMENT3.ZEEK_LOG_TO_FAMILY.items()):
        family = source_type.removeprefix("zeek_")
        add(source_type, source_type, "zeek_json", roles.get(family, family), f"zeek/{filename}")

    # These logs describe the original sensor's runtime and cannot be recreated
    # from a PCAP. Select originals when present, but never request them from replay.
    for filename, source_type, role in (
        ("capture_loss.log", "zeek_capture_loss", "sensor_visibility"),
        ("stats.log", "zeek_stats", "sensor_statistics"),
        ("telemetry.log", "zeek_telemetry", "sensor_telemetry"),
    ):
        add(source_type, source_type, "zeek_json", role, f"zeek/{filename}")

    return {
        "prototype": {
            "name": f"{run.dataset_name.lower()}-{run.participant}-{run.scenario}-{run.run}-experiment3",
            "description": f"{run.dataset_name} raw-run normalization using the P050-compatible Experiment 3 event layout.",
            "dataset_root": str(dataset_root.resolve()),
            "scenario_path": f"{run.participant}/{run.scenario}/{run.run}",
            "window_seconds": 30,
            "log_year": 2025,
            "log_timezone": "UTC",
        },
        "selected_sources": sources,
        "future_sources": ["**/*.pcap", "**/*.pcap.*"],
        "excluded_sources": {
            "suricata_fast": "Not selected; structured Suricata EVE is canonical when present.",
            "video": "Video files are retained in the raw dataset but excluded from event normalization.",
        },
    }


def _event_id(source: Any, row: int, timestamp: str, message: str) -> str:
    digest = hashlib.sha256(f"{source.id}|{row}|{timestamp}|{message}".encode("utf-8")).hexdigest()[:12]
    return f"{source.id}:{row}:{digest}"


def _normalized_text_event(
    source: Any,
    timestamp_text: str,
    row: int,
    fields: dict[str, Any],
    *,
    source_type: str,
    parser: str,
    role: str,
) -> NormalizedEvent | None:
    try:
        timestamp = datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    timestamp = timestamp.astimezone(timezone.utc)
    iso = timestamp.isoformat().replace("+00:00", "Z")
    host = source.path.parent.name
    message = str(fields.get("message") or "")
    available = ["host", *(key for key, value in fields.items() if value not in (None, ""))]
    return NormalizedEvent(
        event_id=_event_id(source, row, iso, message),
        timestamp=iso,
        timestamp_epoch=timestamp.timestamp(),
        source_id=source.id,
        source_type=source_type,
        parser=parser,
        role=role,
        host=host,
        src_ip=None,
        dst_ip=None,
        src_port=None,
        dst_port=None,
        username=None,
        uid=None,
        event_type="telemetry_message" if source_type == "background_telemetry" else "suricata_runtime_message",
        summary=f"{host}: {fields.get('level', '')} {message}".strip(),
        features=fields,
        stable_ids={"host": host},
        available_fields=available,
        missing_fields=["src_ip", "dst_ip", "src_port", "dst_port", "username", "uid"],
    )


def parse_background_text(source: Any, manifest: Any) -> Iterable[NormalizedEvent]:
    with open_source_text(source.resolved_path, encoding="utf-8", errors="replace") as file:
        for row, raw_line in enumerate(file, start=1):
            line = ANSI_RE.sub("", raw_line.rstrip("\r\n"))
            match = BACKGROUND_LINE_RE.match(line)
            if not match:
                continue
            yield _normalized_text_event(
                source,
                match.group("timestamp"),
                row,
                {
                    "level": match.group("level"),
                    "component": match.group("component"),
                    "subcomponent": match.group("subcomponent"),
                    "message": match.group("message"),
                },
                source_type="background_telemetry",
                parser="background_text",
                role="host_telemetry",
            )


def parse_suricata_runtime_text(source: Any, manifest: Any) -> Iterable[NormalizedEvent]:
    with open_source_text(source.resolved_path, encoding="utf-8", errors="replace") as file:
        for row, raw_line in enumerate(file, start=1):
            match = SURICATA_RUNTIME_RE.match(raw_line.rstrip("\r\n"))
            if not match:
                continue
            timestamp_text = datetime.strptime(
                match.group("timestamp"), "%Y-%m-%d %H:%M:%S.%f" if "." in match.group("timestamp") else "%Y-%m-%d %H:%M:%S"
            ).replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
            yield _normalized_text_event(
                source,
                timestamp_text,
                row,
                {
                    "process_id": int(match.group("pid")),
                    "thread": match.group("thread"),
                    "level": match.group("level"),
                    "component": match.group("component"),
                    "message": match.group("message"),
                },
                source_type="suricata_runtime",
                parser="suricata_runtime_text",
                role="sensor_runtime",
            )


PARSER_REGISTRY["background_text"] = parse_background_text
PARSER_REGISTRY["suricata_runtime_text"] = parse_suricata_runtime_text


def identify_p025_event(event: dict[str, Any], participant: str, scenario: str, run: str, dataset_name: str = "P025") -> None:
    old_id = str(event.get("event_id") or "")
    prefix = dataset_name.lower()
    digest = hashlib.sha256(f"{dataset_name}|{participant}|{scenario}|{run}|{old_id}".encode("utf-8")).hexdigest()[:24]
    event["project_id"] = dataset_name
    event["event_id"] = f"{prefix}-event-{digest}"
    event["stable_record_id"] = f"{prefix}-record-{hashlib.sha256(event['event_id'].encode()).hexdigest()[:24]}"


def rewrite_event_identity(source: Path, target: Path, run: P025Run) -> tuple[int, Counter[str], Counter[str]]:
    count = 0
    sources: Counter[str] = Counter()
    generated: Counter[str] = Counter()
    with source.open("r", encoding="utf-8") as infile, target.open("w", encoding="utf-8") as outfile:
        for line in infile:
            if not line.strip():
                continue
            event = json.loads(line)
            identify_p025_event(event, run.participant, run.scenario, run.run, run.dataset_name)
            source_type = str(event.get("source_type") or "")
            family = EXPERIMENT3._event_source_family(source_type)
            sources[source_type] += 1
            if family and event.get("source_origin") not in (None, "", "original_source"):
                generated[family] += 1
            outfile.write(json.dumps(event, ensure_ascii=True, separators=(",", ":")) + "\n")
            count += 1
    return count, sources, generated


def source_availability(
    source_counts: dict[str, int], generated_counts: dict[str, int]
) -> dict[str, int]:
    family_counts: Counter[str] = Counter()
    for source_type, count in source_counts.items():
        family = EXPERIMENT3._event_source_family(source_type)
        if family:
            family_counts[family] += int(count or 0)
    return {
        family: EXPERIMENT3.availability_code(
            family_counts[family], int(generated_counts.get(family, 0) or 0)
        )
        for family in EXPERIMENT3.SOURCE_AVAILABILITY_COLUMNS
    }


def cached_event_counts(metadata: dict[str, Any]) -> tuple[Counter[str], Counter[str]] | None:
    """Reuse counts already recorded in metadata instead of rescanning large JSONL."""
    try:
        source_counts = Counter({key: int(value) for key, value in json.loads(metadata["source_types"]).items()})
        if sum(source_counts.values()) != int(metadata["event_count"]):
            return None
        pcap_count = int(metadata.get("pcap_count") or 0)
        pcap_statuses = json.loads(metadata.get("pcap_tools_status") or "[]")
        if pcap_count and (
            len(pcap_statuses) != pcap_count
            or any(not isinstance(item.get("generated_source_counts"), dict) for item in pcap_statuses)
        ):
            return None
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None

    generated_counts: Counter[str] = Counter()
    for pcap in pcap_statuses:
        for source_type, count in pcap["generated_source_counts"].items():
            family = EXPERIMENT3._event_source_family(source_type)
            if family:
                generated_counts[family] += int(count or 0)
    return source_counts, generated_counts


def participant_output_dir(output_root: Path, run: P025Run, participant_subdirs: bool) -> Path:
    return output_root / run.participant if participant_subdirs else output_root


def discard_event_jsonl_intermediates(
    output_root: Path, runs: Iterable[P025Run], participant_subdirs: bool
) -> None:
    for run in runs:
        name = f"{run.stem}_experiment3_events.jsonl"
        (output_root / name).unlink(missing_ok=True)
        (participant_output_dir(output_root, run, participant_subdirs) / name).unlink(missing_ok=True)


def apply_dictionary_schema(schema: dict[str, Any], dictionary_path: Path) -> tuple[dict[str, Any], list[dict[str, str]]]:
    with dictionary_path.open("r", newline="", encoding="utf-8-sig") as file:
        rows = list(csv.DictReader(file))
    columns = [row["column_name"] for row in rows]
    if not columns or len(columns) != len(set(columns)):
        raise ValueError(f"data dictionary has no columns or duplicate names: {dictionary_path}")

    discovered = set(schema["columns"])
    aliases = EXPERIMENT3.CSV_FIELD_ALIASES
    omitted_empty_object_fields = EXPERIMENT3.CSV_EMPTY_OBJECT_COLUMNS
    omitted_unpopulated_fields = EXPERIMENT3.CSV_UNPOPULATED_SCHEMA_COLUMNS
    reconstructed_fields = EXPERIMENT3.CSV_RECONSTRUCTED_COLUMNS
    canonical_discovered = {
        aliases.get(name, name)
        for name in discovered
        if name not in omitted_empty_object_fields | omitted_unpopulated_fields | reconstructed_fields
    }
    undocumented = sorted(canonical_discovered - set(columns))
    if undocumented:
        raise ValueError(
            "Observed fields have no canonical master-dictionary column; add a reviewed "
            f"field or explicit alias before export: {undocumented[:30]}"
        )

    schema = dict(schema)
    schema["participant_schema_policy"] = "master_data_dictionary_order"
    schema["dictionary_column_count"] = len(columns)
    schema["source_schema_columns"] = sorted(discovered)
    schema["source_column_aliases"] = {
        name: aliases[name] for name in sorted(discovered & set(aliases))
    }
    schema["omitted_empty_object_columns"] = sorted(discovered & omitted_empty_object_fields)
    schema["omitted_unpopulated_schema_columns"] = sorted(discovered & omitted_unpopulated_fields)
    schema["omitted_reconstructed_columns"] = sorted(discovered & reconstructed_fields)
    schema["data_columns"] = sorted(
        row["column_name"] for row in rows if row["column_role"].startswith("Observation / data")
    )
    schema["metadata_columns"] = sorted(
        row["column_name"] for row in rows if row["column_role"] != "Observation / data"
    )
    schema["columns"] = columns
    return schema, rows


def raw_file_inventory(run_root: Path, manifest: Any, dataset_root: Path) -> list[dict[str, Any]]:
    selected: dict[Path, tuple[str, str]] = {}
    for spec in manifest.selected_sources:
        for expanded in iter_source_specs(manifest, spec):
            if expanded.resolved_path.is_file():
                selected[expanded.resolved_path.resolve()] = (spec.source_type, spec.parser)
    pcap_paths = {path.resolve() for path in EXPERIMENT3.iter_pcaps(run_root)}
    inventory = []
    for path in sorted(item for item in run_root.rglob("*") if item.is_file()):
        resolved = path.resolve()
        effective_suffix = path.name[:-3] if path.name.lower().endswith(".gz") else path.name
        if Path(effective_suffix).suffix.lower() in VIDEO_SUFFIXES:
            included, method, note = False, "excluded", "Video input is intentionally not processed."
        elif effective_suffix == "fast.log" and path.parent.name == "suricata":
            included, method, note = False, "excluded", "Suricata EVE is canonical; fast.log remains raw for audit."
        elif resolved in selected:
            source_type, parser = selected[resolved]
            included, method, note = True, parser, source_type
        elif resolved in pcap_paths:
            included, method, note = True, "pcap_fallback_input", "Used to generate missing Zeek/Suricata families where tools are available."
        else:
            included, method, note = False, "inventory_only", "Retained raw; not mapped to a P050-compatible event parser."
        inventory.append({
            "path": path.relative_to(dataset_root).as_posix(),
            "bytes": path.stat().st_size,
            "included": included,
            "handling": method,
            "source_or_reason": note,
        })
    return inventory


def write_manifest(path: Path, run: P025Run, dataset_root: Path) -> dict[str, Any]:
    import yaml

    data = manifest_data(dataset_root, run)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return data


def iter_all_events(paths: list[Path]) -> Iterable[dict[str, Any]]:
    for path in paths:
        yield from EXPERIMENT3.iter_jsonl_events(path)


def build_all(
    dataset_name: str = "P025",
    dataset_root: Path = P025_DATA_ROOT,
    output_root: Path = OUTPUT_ROOT,
    retain_event_jsonl: bool = False,
    dictionary_path: Path | None = None,
    participant_subdirs: bool = False,
) -> dict[str, Any]:
    dataset_name = dataset_name.upper()
    prefix = dataset_name.lower()
    manifest_root = output_root / "manifests"
    if not dataset_root.is_dir():
        raise FileNotFoundError(f"{dataset_name} data root not found: {dataset_root}")
    runs = discover_runs(dataset_root, dataset_name)
    if not runs:
        raise RuntimeError(f"No participant runs found under {dataset_root}")

    output_root.mkdir(parents=True, exist_ok=True)
    manifest_root.mkdir(parents=True, exist_ok=True)
    old_roots = EXPERIMENT3.DATA_ROOT, EXPERIMENT3.OUTPUT_ROOT, EXPERIMENT3.DATASET_OUTPUT_ROOT
    EXPERIMENT3.DATA_ROOT = dataset_root
    EXPERIMENT3.DATASET_OUTPUT_ROOT = output_root
    manifests: dict[P025Run, Path] = {}
    for run in runs:
        manifest_path = manifest_root / f"{run.stem}.yaml"
        write_manifest(manifest_path, run, dataset_root)
        manifests[run] = manifest_path

    run_records: list[dict[str, Any]] = []
    final_jsonls: list[Path] = []
    try:
        rules = EXPERIMENT3.suricata_rules_metadata()
        with tempfile.TemporaryDirectory(prefix=f"{prefix}-build-", dir=output_root) as temp:
            EXPERIMENT3.OUTPUT_ROOT = Path(temp)
            for run in runs:
                manifest_path = manifests[run]
                manifest = load_manifest(manifest_path)
                errors = validate_manifest_files(manifest)
                if errors:
                    raise RuntimeError("\n".join(errors))
                built = EXPERIMENT3.build_participant(
                    run.participant,
                    run.scenario,
                    run.run,
                    rules,
                    manifest_path=manifest_path,
                    output_stem=run.stem,
                )
                source_event_path = Path(built["event_output"])
                output_jsonl = output_root / f"{run.stem}_experiment3_events.jsonl"
                staged_jsonl = output_jsonl.with_name(output_jsonl.name + ".tmp")
                event_count, source_counts, generated_counts = rewrite_event_identity(source_event_path, staged_jsonl, run)
                if event_count != int(built["event_count"]):
                    raise RuntimeError(f"event count changed while namespacing {run.stem}")
                os.replace(staged_jsonl, output_jsonl)
                final_jsonls.append(output_jsonl)

                root = EXPERIMENT3.scenario_root(run.participant, run.scenario, run.run)
                extraction = built["extraction"]
                coverage = EXPERIMENT3.build_source_coverage(dict(source_counts), root, extraction)
                participant_root = participant_output_dir(output_root, run, participant_subdirs)
                participant_root.mkdir(parents=True, exist_ok=True)
                inventory = {
                    "participant_id": run.participant,
                    "scenario_name": run.scenario,
                    "run": run.run,
                    "raw_root": str(root),
                    "event_count": event_count,
                    "source_types": dict(sorted(source_counts.items())),
                    "source_coverage": coverage,
                    "files": raw_file_inventory(root, manifest, dataset_root),
                }
                inventory_path = participant_root / f"{run.stem}_source_inventory.json"
                inventory_path.write_text(json.dumps(inventory, indent=2), encoding="utf-8")
                (participant_root / f"{run.stem}_extraction_status.json").write_text(
                    json.dumps(extraction, indent=2), encoding="utf-8"
                )
                availability = source_availability(dict(source_counts), dict(generated_counts))
                metadata = {
                    "participant_name": dataset_name,
                    "participant_id": run.participant,
                    "scenario_name": run.scenario,
                    "run": run.run,
                    "dataset_root": str(dataset_root),
                    "event_count": event_count,
                    "source_types": json.dumps(dict(sorted(source_counts.items())), separators=(",", ":")),
                    "host_event_count": coverage["host"]["event_count"],
                    "zeek_event_count": coverage["zeek"]["event_count"],
                    "suricata_event_count": coverage["suricata"]["event_count"],
                    "source_coverage": json.dumps(coverage, separators=(",", ":")),
                    "pcap_count": extraction["pcap_count"],
                    "pcap_tools_status": json.dumps(extraction["pcaps"], separators=(",", ":")),
                }
                EXPERIMENT3.write_participant_metadata(
                    participant_root / f"{run.stem}_participant_metadata.csv", [metadata]
                )
                run_records.append({
                    "run": run,
                    "manifest": str(manifest_path.relative_to(ROOT)).replace("\\", "/"),
                    "jsonl": output_jsonl,
                    "inventory": inventory,
                    "extraction": extraction,
                    "source_counts": dict(sorted(source_counts.items())),
                    "availability": availability,
                    "metadata": metadata,
                })

        schema = EXPERIMENT3.build_csv_schema(iter_all_events(final_jsonls), version=EXPERIMENT3.CSV_SCHEMA_VERSION)
        schema["participant_schema_policy"] = f"shared_ordered_union_across_all_{dataset_name}_runs"
        schema["zeek_family_schema_version"] = "recorded_per_run_in_extraction_status"
        schema["suricata_eve_schema_version"] = "recorded_per_run_in_extraction_status"
        if dictionary_path is not None:
            schema, _ = apply_dictionary_schema(schema, dictionary_path)
        schema_path = output_root / f"{prefix}_event_csv_schema.json"
        schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
        for record in run_records:
            run = record["run"]
            participant_root = participant_output_dir(output_root, run, participant_subdirs)
            output_csv = participant_root / f"{run.stem}_experiment3_events.csv"
            staged_csv = output_csv.with_name(output_csv.name + ".tmp")
            merge_summary = EXPERIMENT3.write_event_type_consolidated_csv_from_jsonl(
                record["jsonl"], staged_csv, schema, record["availability"]
            )
            os.replace(staged_csv, output_csv)
            record["csv"] = output_csv
            record["csv_rows"] = merge_summary["output_row_count"]
            record["merge_summary"] = merge_summary

        inventory_path = output_root / f"{prefix}_experiment3_source_inventory.json"
        inventory_path.write_text(json.dumps({"runs": [record["inventory"] for record in run_records]}, indent=2), encoding="utf-8")
        extraction_path = output_root / f"{prefix}_experiment3_extraction_status.json"
        extraction_path.write_text(json.dumps({"runs": [record["extraction"] for record in run_records]}, indent=2), encoding="utf-8")
        summary = {
            "dataset": dataset_name,
            "data_root": str(dataset_root),
            "schema": str(schema_path),
            "run_count": len(run_records),
            "runs": [
                {
                    "participant_id": record["run"].participant,
                    "scenario_name": record["run"].scenario,
                    "run": record["run"].run,
                    "event_count": record["metadata"]["event_count"],
                    "csv_row_count": record["csv_rows"],
                    "source_types": record["source_counts"],
                    "csv": str(record["csv"]),
                    "pcap_count": record["extraction"]["pcap_count"],
                }
                for record in run_records
            ],
            "event_jsonl_retained": retain_event_jsonl,
            "inventory": str(inventory_path),
            "extraction_status": str(extraction_path),
        }
        summary_path = output_root / f"{prefix}_experiment3_summary.json"
        summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        if not retain_event_jsonl:
            discard_event_jsonl_intermediates(output_root, runs, participant_subdirs)
        return summary
    finally:
        EXPERIMENT3.DATA_ROOT, EXPERIMENT3.OUTPUT_ROOT, EXPERIMENT3.DATASET_OUTPUT_ROOT = old_roots


def export_saved_jsonl(
    dataset_name: str = "P025",
    dataset_root: Path = P025_DATA_ROOT,
    output_root: Path = OUTPUT_ROOT,
    *,
    dictionary_path: Path | None = None,
    participant_subdirs: bool = False,
    retain_event_jsonl: bool = False,
) -> dict[str, Any]:
    """Regenerate CSV and summary artifacts from completed event JSONL without replaying PCAPs."""
    dataset_name = dataset_name.upper()
    prefix = dataset_name.lower()
    runs = discover_runs(dataset_root, dataset_name)
    schema_path = output_root / f"{prefix}_event_csv_schema.json"
    if not schema_path.is_file():
        raise FileNotFoundError(f"Saved CSV schema not found: {schema_path}")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if dictionary_path is not None:
        schema, _ = apply_dictionary_schema(schema, dictionary_path)
    old_data_root = EXPERIMENT3.DATA_ROOT
    EXPERIMENT3.DATA_ROOT = dataset_root
    run_records: list[dict[str, Any]] = []
    inventories = []
    extraction_statuses = []
    try:
        for run in runs:
            jsonl_path = output_root / f"{run.stem}_experiment3_events.jsonl"
            participant_root = participant_output_dir(output_root, run, participant_subdirs)
            metadata_path = participant_root / f"{run.stem}_participant_metadata.csv"
            if not jsonl_path.is_file() or not metadata_path.is_file():
                raise FileNotFoundError(f"Saved JSONL or participant metadata is missing for {run.stem}")
            with metadata_path.open("r", newline="", encoding="utf-8-sig") as file:
                metadata = next(csv.DictReader(file), {})
            cached_counts = cached_event_counts(metadata)
            if cached_counts is None:
                source_counts: Counter[str] = Counter()
                generated_counts: Counter[str] = Counter()
                event_count = 0
                for event in EXPERIMENT3.iter_jsonl_events(jsonl_path):
                    source_type = str(event.get("source_type") or "")
                    family = EXPERIMENT3._event_source_family(source_type)
                    source_counts[source_type] += 1
                    if family and event.get("source_origin") not in (None, "", "original_source"):
                        generated_counts[family] += 1
                    event_count += 1
            else:
                source_counts, generated_counts = cached_counts
                event_count = sum(source_counts.values())
            availability = source_availability(dict(source_counts), dict(generated_counts))
            csv_path = participant_root / f"{run.stem}_experiment3_events.csv"
            staged_csv = csv_path.with_name(csv_path.name + ".tmp")
            merge_summary = EXPERIMENT3.write_event_type_consolidated_csv_from_jsonl(
                jsonl_path, staged_csv, schema, availability
            )
            os.replace(staged_csv, csv_path)

            root = EXPERIMENT3.scenario_root(run.participant, run.scenario, run.run)
            manifest_path = output_root / "manifests" / f"{run.stem}.yaml"
            manifest = load_manifest(manifest_path)
            coverage = json.loads(metadata.get("source_coverage") or "{}")
            source_types = json.loads(metadata.get("source_types") or "{}")
            pcap_entries = json.loads(metadata.get("pcap_tools_status") or "[]")
            inventory = {
                "participant_id": run.participant,
                "scenario_name": run.scenario,
                "run": run.run,
                "raw_root": str(root),
                "event_count": event_count,
                "source_types": dict(sorted(source_counts.items())),
                "source_coverage": coverage,
                "files": raw_file_inventory(root, manifest, dataset_root),
            }
            extraction = {
                "participant_id": run.participant,
                "scenario_name": run.scenario,
                "run": run.run,
                "pcap_count": int(metadata.get("pcap_count") or 0),
                "pcaps": pcap_entries,
                "limitations": [
                    "Historical Zeek capture_loss and internal telemetry are sensor-runtime measurements and cannot be reconstructed from PCAP.",
                    "Zeek stats are reported as extraction metrics, not as historical sensor stats.",
                ],
            }
            inventories.append(inventory)
            extraction_statuses.append(extraction)
            run_records.append({
                "run": {
                    "participant": run.participant,
                    "scenario": run.scenario,
                    "run": run.run,
                    "dataset_name": run.dataset_name,
                },
                "event_count": event_count,
                "csv_row_count": merge_summary["output_row_count"],
                "source_types": dict(sorted(source_counts.items())),
                "jsonl": str(jsonl_path),
                "csv": str(csv_path),
                "pcap_count": extraction["pcap_count"],
                "merge_summary": merge_summary,
            })
    finally:
        EXPERIMENT3.DATA_ROOT = old_data_root

    inventory_path = output_root / f"{prefix}_experiment3_source_inventory.json"
    inventory_path.write_text(json.dumps({"runs": inventories}, indent=2), encoding="utf-8")
    extraction_path = output_root / f"{prefix}_experiment3_extraction_status.json"
    extraction_path.write_text(json.dumps({"runs": extraction_statuses}, indent=2), encoding="utf-8")
    schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    summary = {
        "dataset": dataset_name,
        "data_root": str(dataset_root),
        "schema": str(schema_path),
        "run_count": len(run_records),
        "runs": run_records,
        "inventory": str(inventory_path),
        "extraction_status": str(extraction_path),
        "resumed_from_saved_jsonl": True,
        "event_jsonl_retained": retain_event_jsonl,
    }
    summary_path = output_root / f"{prefix}_experiment3_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if not retain_event_jsonl:
        discard_event_jsonl_intermediates(output_root, runs, participant_subdirs)
    return summary


def summarize_existing_outputs(dataset_name: str, dataset_root: Path, output_root: Path) -> dict[str, Any]:
    """Write a compact summary without rereading large event streams or CSVs."""
    prefix = dataset_name.lower()
    inventory_path = output_root / f"{prefix}_experiment3_source_inventory.json"
    extraction_path = output_root / f"{prefix}_experiment3_extraction_status.json"
    schema_path = output_root / f"{prefix}_event_csv_schema.json"
    inventories = json.loads(inventory_path.read_text(encoding="utf-8"))["runs"]
    runs = []
    for item in inventories:
        run = P025Run(item["participant_id"], item["scenario_name"], str(item["run"]), dataset_name)
        csv_path = output_root / f"{run.stem}_experiment3_events.csv"
        runs.append({
            "run": {"participant": run.participant, "scenario": run.scenario,
                    "run": run.run, "dataset_name": run.dataset_name},
            "event_count": item["event_count"],
            "source_types": item["source_types"],
            "csv": str(csv_path),
            "csv_bytes": csv_path.stat().st_size,
        })
    summary = {
        "dataset": dataset_name,
        "data_root": str(dataset_root),
        "schema": str(schema_path),
        "run_count": len(runs),
        "runs": runs,
        "event_jsonl_retained": any(
            (output_root / f"{run.stem}_experiment3_events.jsonl").is_file()
            for run in discover_runs(dataset_root, dataset_name)
        ),
        "inventory": str(inventory_path),
        "extraction_status": str(extraction_path),
        "summary_only": True,
    }
    (output_root / f"{prefix}_experiment3_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Normalize all participant runs into P050-compatible Experiment 3 event files.")
    parser.add_argument("--dataset-name", default="P025", help="Dataset label for event IDs and output filenames (default: P025).")
    parser.add_argument("--data-root", type=Path, default=P025_DATA_ROOT, help="Root containing participant directories.")
    parser.add_argument("--output-root", type=Path, default=OUTPUT_ROOT, help="Isolated output folder for this dataset.")
    parser.add_argument("--summary", action="store_true", help="Print the compact output summary as JSON.")
    parser.add_argument("--export-saved-jsonl", action="store_true", help="Rebuild CSV and summary artifacts from saved event JSONL without rerunning parsers or PCAP tools.")
    parser.add_argument("--summary-existing", action="store_true", help="Write summary from existing metadata without rereading large event files.")
    parser.add_argument("--retain-event-jsonl", action="store_true", help="Keep normalized event JSONL files after a successful build; by default they are temporary intermediates and removed after CSV export.")
    parser.add_argument("--data-dictionary", type=Path, help="Use this ordered data dictionary as the export schema and save a dataset copy.")
    parser.add_argument("--participant-subdirs", action="store_true", help="Place each participant's CSV and metadata in a participant subfolder.")
    args = parser.parse_args()
    if args.summary_existing:
        summary = summarize_existing_outputs(args.dataset_name, args.data_root, args.output_root)
    elif args.export_saved_jsonl:
        summary = export_saved_jsonl(
            args.dataset_name,
            args.data_root,
            args.output_root,
            dictionary_path=args.data_dictionary,
            participant_subdirs=args.participant_subdirs,
            retain_event_jsonl=args.retain_event_jsonl,
        )
    else:
        summary = build_all(
            args.dataset_name,
            args.data_root,
            args.output_root,
            retain_event_jsonl=args.retain_event_jsonl,
            dictionary_path=args.data_dictionary,
            participant_subdirs=args.participant_subdirs,
        )
    print(json.dumps(summary, indent=2) if args.summary else "\n".join(item["csv"] for item in summary["runs"]))


if __name__ == "__main__":
    main()
