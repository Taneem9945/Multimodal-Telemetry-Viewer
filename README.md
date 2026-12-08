# Experiment 3 Data Cleaned

## Code layout

- `dataset_pipeline/` is the single home for dataset creation, export, and maintenance
  commands. `build.py` is the shared orchestration entry; `profiles.py` owns dataset paths,
  schema references, and capabilities. `tools/` groups CSV/dictionary operations.
- Run dataset tasks through the unified CLI: `python -m dataset_pipeline --help`.
- `dataset_pipeline/tests/` is the single conversion test suite. `test_build_workflow.py`
  covers shared CLI/profile orchestration; focused modules cover ingestion, event handling,
  schema/export, and inventory contracts without mixing unrelated failures.
- `outputs/`, `notes/`, and `schemas/` are durable data products and documentation; do not
  use them for temporary files or test fixtures.
- `multimodal_telemetry_viewer/` contains the video and normalized-event viewer, its own tests, and runtime cache.

The unified CLI subcommands are `build`, `convert-video`, `split-csv`,
`export-dictionary`, `align-p003`, `apply-p050-categories`, `drop-zeek-duplicates`,
`flatten-sensor-payload`, and `sync-dictionary`. Run each with `--help` before using
an output-changing operation.

Dataset-conversion tests live in `dataset_pipeline/tests/`; viewer tests live in
`multimodal_telemetry_viewer/tests/`. They each have a local pytest configuration. From the relevant
folder, run its suite with a fresh basetemp in Windows Temp (not `C:\Windows\System32`):

```powershell
$pytestTemp = Join-Path $env:TEMP ("experiment3-pytest-" + [guid]::NewGuid().ToString("N"))
Push-Location dataset_pipeline
python -m pytest -q --basetemp $pytestTemp
Pop-Location
```

Run the Multimodal Telemetry Viewer tests separately using the commands in
[`multimodal_telemetry_viewer/README.md`](multimodal_telemetry_viewer/README.md).

Dataset normalization lives under `dataset_pipeline/` behind one `build` command. The
selected dataset name chooses a profile that supplies default paths and capabilities. P050
declares PCAP fallback and the associated extraction/repair operations. All command parsing,
validation, and result reporting are centralized in the shared build entry point; legacy
module commands only forward to it. Specialized source extraction remains an internal
capability, while event parsing and export use shared pipeline primitives. The P050 schema
accepts its current version plus legacy versions 21 and 22. Versions 1 through 20 are no
longer migrated in place; rebuild those schemas from source data if they are encountered.

Before every build or validation run, follow the [Run Efficiency Checklist](notes/run_efficiency_checklist.md). Check for changed inputs and reusable per-PCAP results first, and avoid rebuilding or rescanning unaffected multi-gigabyte artifacts.

This isolated pipeline builds a loss-minimizing, timestamped P050 event stream for
`user1025/ckc1c/1` and `user3025/ckc2c/1`.

The Experiment 3 workspace is a sibling of the source repository at
`D:\Apps\Experiment 3 Data Cleaned`; the Watcher Agent source is at
`D:\Apps\Watcher Agent` and raw datasets are at `D:\Apps\Experiment 3 Data Raw`.
The scripts discover all three workspaces automatically. Set
`EXPERIMENT3_CLEANED_ROOT`, `WATCHER_AGENT_ROOT`, or `WATCHER_DATA_ROOT` to override
them on another machine. Experiment 3 conversion tests are kept in this workspace's
`tests/` folder and import source modules from the Watcher Agent repository.

The shared all-runs normalizer can also build another dataset into an isolated
output folder. For example, to process canonical P003 participant runs (excluding
`.orig` snapshots) into `outputs/P003`, run it from WSL:

```powershell
wsl -d Ubuntu --cd "/mnt/d/Apps/Experiment 3 Data Cleaned" -- python3 -m dataset_pipeline build --dataset-name P003 --data-root "/mnt/d/Apps/Experiment 3 Data Raw/P003_COMPLETE/P003" --output-root "/mnt/d/Apps/Experiment 3 Data Cleaned/outputs/P003" --summary
```

The output includes separate participant/scenario/run CSV files, a shared schema,
source inventory, extraction status, and participant metadata. Normalized event JSONL
files are temporary export intermediates and are removed after a successful build;
`--retain-event-jsonl` keeps them only when explicitly requested. The
`--export-saved-jsonl` option therefore applies only to runs previously built with JSONL
retention enabled. Training runs
are included by default; `.orig` and `.bak` participant, scenario, and run snapshots are
excluded to prevent duplicate records.

It reads the raw P050 folder, not `P050_COMPLETE.csv`, excludes video files, preserves
source-specific records, and records whether an event came from an original source or
from a real Zeek/Suricata PCAP extraction. Each source event keeps its exact UTC
timestamp; during CSV export, uniquely matched Zeek and Suricata records can share a
row even when their event types differ. A
pair is eligible only when both records identify the same PCAP, directed source and
destination addresses/ports, protocol, and one-second timestamp bucket, and the match
is a unique mutual-nearest timestamp match within that bucket. There is no millisecond
distance cutoff. Event type is not used to reject a match: each source's event
type and exact timestamp remain in separate columns. Ambiguous candidates remain as
separate rows; sharing a second by itself never merges records. The row keeps separate
Zeek and Suricata types, timestamps, IDs, and source fields. Timestamps are not grouped
into analysis windows.

The CSV exports retain SANN's event and Experiment 3 provenance columns, then append flat Zeek, Suricata, UAT, terminal, and host detail columns. Network identifiers and protocol/HTTP/alert attributes are source-prefixed (for example, `zeek_conn_uid`, `suricata_flow_id`, and `suricata_alert_signature_id`). Redundant `stable_id_*` and unprefixed aliases are omitted after their values are retained in the corresponding source-specific fields. Repeated
Suricata, Zeek, and host `feature_*` mirrors are omitted when the same value is retained
in a canonical or source-specific CSV column; unmatched and derived feature values
remain. Host auth and syslog share `host_features_*` columns for common behavior indicators, while the distinct syslog message is kept as `host_syslog_message`. Host, username, and summary values use the common `source_host`, `user`, and `event_summary` fields instead of duplicate host-family columns. The auth/syslog `username_present`, `src_ip_present`, and `dst_ip_present` flags are omitted: username presence is represented by `user`, and the parser's IP-presence flags are always zero rather than observed evidence. Event indicators remain in the schema even when absent in the current P050 runs, so other participants can populate them. Both participant CSVs use the same ordered, versioned schema. Availability is
tracked once per source family, not once per data field: `host_availability`,
`zeek_availability`, `suricata_availability`, `uat_availability`,
`terminal_availability`, `background_telemetry_availability`, `apt_repo_availability`,
`hacktools_availability`, and `sensor_packet_availability`. Numeric codes are `0` = no
family events available, `1` = original/raw records present, and `2` = generated
records present. Code `2` takes precedence when a family mixes raw and generated
records; inspect each row's `source_origin` and `extraction_method` for its actual
provenance. A zero does not distinguish “no source file” from “fallback unavailable”;
consult extraction status for that reason. Individual missing data cells remain empty.
The mapping is recorded in `schemas/p050_event_csv_schema.json` (currently schema v23).
DNS and mDNS share the
`suricata_dns_*` columns, while `event_type` preserves which EVE event occurred. Repeated
query/answer records and Suricata detection-engine metrics are flattened into named scalar
columns rather than stored as JSON objects in CSV cells; the full original records remain in
JSONL. Terminal cast header fields are flat columns on the session row only. The cast start
timestamp is represented by that row's `timestamp_utc`. The session-level command array is
omitted only after it matches the individual terminal-command rows by source-row number;
terminal output chunks remain in a named JSON cell because the current saved event stream has
no separate output-chunk rows.
Suricata endpoint values use
the shared `src_ip`, `src_port`, `dest_ip`, and `dest_port` columns; duplicate
Suricata-prefixed copies are omitted. HTTP, HTTP/2, HTTP/3, and DoH2 values use shared
`suricata_http_*` columns, while `event_type` retains the EVE subtype. Suricata flow counters
remain under source-specific names (`suricata_flow_bytes_toserver`,
`suricata_flow_bytes_toclient`, `suricata_flow_pkts_toserver`, and
`suricata_flow_pkts_toclient`); duplicate generic `orig_*`/`resp_*` cells are left empty on
Suricata flow rows. Zeek counters remain in corresponding `zeek_<family>_*` columns; the
generic `orig_bytes`, `resp_bytes`, `orig_packets`, and `resp_packets` columns are removed
from the CSV schema.
Event and participant-metadata files are kept separate for each participant; no combined
event stream is produced. The CSV export summary reports source-event counts separately
from physical CSV row counts and records the HTTP/SSH pair counts and row reduction.
The saved JSONL event records are not consolidated or modified by CSV-only export.
The participant metadata also includes Host, Zeek, and Suricata event counts and a
source-coverage status for each family (`present`, empty, missing, or unavailable for
PCAP fallback).

## 25,000-Row CSV Parts

To create spreadsheet-friendly parts for every canonical normalized event CSV while
keeping the full CSVs unchanged, run:

```powershell
python -m dataset_pipeline split-csv --dry-run
python -m dataset_pipeline split-csv
```

Each part repeats the original header and contains at most 25,000 data rows. Files are
named with `_part1.csv`, `_part2.csv`, and so on. The splitter streams rows, validates
the shared schema, stages every participant's parts before replacing existing parts,
and leaves the canonical full CSVs in place. For P050 user3025 it replaces old CSV
partitions and exploratory row slices after successful staging; the XLSX copy is kept.

Run the PCAP pipeline in WSL, where Zeek and Suricata are installed. From the repository
root in PowerShell, prepare/update the default ET Open rules once (this explicitly
contacts the rules feed):

```powershell
wsl -d Ubuntu --cd "/mnt/d/Apps/Experiment 3 Data Cleaned" -- python3 -m dataset_pipeline build --update-et-open
wsl -d Ubuntu --cd "/mnt/d/Apps/Experiment 3 Data Cleaned" -- python3 -m dataset_pipeline build --compare-p025-suricata
wsl -d Ubuntu --cd "/mnt/d/Apps/Experiment 3 Data Cleaned" -- python3 -m dataset_pipeline build --summary
```

If an already-built output contains Suricata flow-summary records with a zero-valued
top-level timestamp, repair the saved outputs without rerunning Zeek or Suricata:

```powershell
wsl -d Ubuntu --cd "/mnt/d/Apps/Experiment 3 Data Cleaned" -- python3 -m dataset_pipeline build --repair-saved-suricata-timestamps --summary
```

This repairs only normalized timestamps for Suricata `flow` records whose timestamp is
the Unix epoch, using the preserved `raw_record.flow.start` value. It leaves the raw
record intact, re-sorts each participant's event stream, and rebuilds that user's CSV
and participant metadata.

To rebuild only the two participant CSVs from the saved JSONL files, without rerunning
PCAP tools or changing event JSONL, inventory, or extraction status:

```powershell
python -m dataset_pipeline build --export-csv-only --summary
```

`suricata-update` uses ET Open as the default rule source. The original P025 rules file
is not present in this repository, so ET Open is a reproducible approximation, not a
verified recreation. The P025 comparison report records signature ID/name, timestamp,
protocol, and flow tuple matches/differences, along with engine/rules metadata.
P025 source files are read-only inputs; comparison output is written under this
Experiment 3 `outputs/` folder.

Optional tool overrides are supported through:

```text
EXPERIMENT3_ZEEK
EXPERIMENT3_SURICATA
EXPERIMENT3_TSHARK
EXPERIMENT3_SURICATA_CONFIG
EXPERIMENT3_SURICATA_RULES
EXPERIMENT3_SURICATA_RULES_DIR
```

The updater writes to WSL user's `~/.local/share/watcher-agent/suricata-rules/` by
default, avoiding edits to system Suricata configuration or `/var/lib`.

If Zeek, Suricata, ET Open rules, or tshark is unavailable, the status output reports
that clearly. PCAP-derived events are only emitted by the real tools; no Python
approximation or fabricated IDS records are created. Existing non-empty Zeek families
and valid Suricata EVE records take precedence, so PCAP extraction only fills missing
families. Historical capture-loss and internal Zeek telemetry are not regenerated.
Original UAT, terminal, Zeek, Suricata, host, and telemetry files remain available in
the raw P050 folder for audit.

Host events are retained as `host_auth` and `host_syslog` rows. Their common identity,
summary, and behavior fields are consolidated into shared columns; raw host source records
remain available in the lossless JSONL audit artifacts. Zeek rows retain their
source-specific identifiers and complete parsed records in `source_specific_fields`
and `raw_record`. Suricata EVE is treated as the canonical alert source; an empty or
missing EVE file is reported explicitly, and PCAP-derived Suricata rows are only added
when the real Suricata executable is available.

Sensor-packet rows use common endpoint and host fields instead of duplicate
`sensor_packet_*` aliases. The copied `normalized_features` representation and its
duplicate raw-file/row pointers are omitted from CSV. The storage-only
`sensor_packet_inline_record` flag is also omitted; `sensor_packet_raw_line` remains
available. Payload-derived fields keep their current layout; this change does not add
parsing or flattening behavior. Apt-repository and Hacktools source IPs use the shared
`src_ip` field; duplicate raw-line and message-feature copies are omitted while parsed
HTTP fields remain. Zeek connection endpoint-presence flags are omitted because endpoint
values already show presence. Other Zeek HTTP-derived indicators remain. The common
`connection_history` and `duration_seconds` fields are retained.

Background telemetry uses the common `source_host`, `timestamp_utc`, `source_file`, and
`source_row` fields instead of duplicate host/timestamp/provenance columns. Copied
`normalized_features`, its duplicate message mirror, and the inline-storage flag are
omitted from CSV. Distinct telemetry values remain, including component index, source,
message, interface/network identity, both level fields, and sparse INI context/method/
response/state fields.

Event CSV outputs include:

```text
outputs/P050/user1025/p050_user1025_experiment3_events.csv
outputs/P050/user1025/p050_user1025_participant_metadata.csv
outputs/P050/user3025/p050_user3025_experiment3_events.csv
outputs/P050/user3025/p050_user3025_participant_metadata.csv
outputs/P050/user3025/p050_user3025_experiment3_events_part*.csv
```

The single human-readable dictionary is maintained at `notes/data_dictionary.csv`.
Dataset builds and report exports reference this canonical dictionary rather than
creating per-dataset copies. Machine-readable `*_event_csv_schema.json` files and
dictionary-alignment audit reports remain separate because they serve validation and
audit workflows, not as alternate human dictionaries. P050 source-column counts are
provided separately:

```text
outputs/P050/p050_column_and_event_counts_v22.csv
```

The shared dictionary describes normalized CSV columns with their group, data/metadata
role, meaning, and value format. The P050 count report shows exact column counts per
source group and source-event counts for each participant. Regenerate that report after
changing participant metadata:

```powershell
python -m dataset_pipeline export-dictionary
```

The appended detail columns include event type, application/window, source-prefixed Zeek
UID/community ID, Suricata flow ID, service/protocol, connection history, duration,
directional byte/packet counts, missed bytes, Suricata alert metadata, transaction ID,
and flattened source-specific scalar fields. The CSV is the analysis source of truth: redundant
feature copies are not repeated when a canonical or source-specific value is retained.
Variable-length values remain in named JSON cells. Event JSONL streams are temporary
sorting/export intermediates and are deleted when a build finishes; final P050 outputs are
CSVs, participant metadata, and dataset-level inventory/status reports. This avoids keeping
several gigabytes of duplicate event data. CSV-only re-export and saved-JSONL repair commands
require retained intermediates and are unavailable after a normal build; run the full builder
to regenerate outputs from raw data.

P050 CSV exports apply the SANN Mythos heuristic inference rules for `attack_phase`,
`mitre_tactic`, and `mitre_technique` only when those values were not already supplied.
Rules use action-name overrides, selected sensor/event evidence, command-pattern matches,
and a small keyword fallback. Unmatched events receive `attack_phase=unknown` and empty
MITRE IDs; `unknown` means no rule matched, not benign. These are heuristic annotations,
not ground-truth labels. When Zeek and Suricata records are paired into one CSV row and
their inferred labels conflict, the shared classification fields keep Suricata's
inference; each sensor's distinct event type, timestamp, provenance, and evidence remain
in their separate source-prefixed columns. The implementation is based on SANN's
[`mythos` ingestion rules](https://github.com/vidzza/SANN/blob/mythos/ingest_v2.py)
and [shared analysis mappings](https://github.com/vidzza/SANN/blob/mythos/analysis/common.py);
see `dataset_pipeline/heuristic_inference.py` and the generated data dictionary for the current rule
categories and value meanings.

Historical Zeek capture-loss and internal telemetry cannot be reconstructed from PCAP;
the status output records that limitation instead of labeling derived metrics as original.
