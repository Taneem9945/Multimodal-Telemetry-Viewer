# Source Data Availability and Recoverability Inventory

Snapshot date: 2026-11-09  
Scope: all participant/run folders found under `data/`; no event conversion or source-content transformation was run.

## Inventory summary

- Dataset folders: **29**
- Participant/run trees, including alternate snapshots and backup runs: **99**
- Unique canonical participants: **86**
- Canonical participant/run trees: **94**
- Data-point categories tracked per run: **51**
- Detailed matrix rows: **5,049**
- Source files categorized by path/name: **3,248**
- Wide matrix shape: **86 participant rows x 173 columns**
- Existing aggregate `*_COMPLETE.csv` artifacts in `data/`: `P050_COMPLETE/P050_COMPLETE.csv`
- Wide participant/run matrix: [`Experiment 3 Data Cleaned/notes/data_source_availability_matrix.csv`](Experiment 3 Data Cleaned/notes/data_source_availability_matrix.csv)
- Long-form per-data-point details: [`Experiment 3 Data Cleaned/notes/data_source_availability_details.csv`](Experiment 3 Data Cleaned/notes/data_source_availability_details.csv)

## Status meanings

- `present`: at least one non-zero-size source file exists. This confirms file presence, not successful parsing or meaningful records.
- `compressed_present`: non-zero-size source exists only as `.gz`; compressed data was not decompressed or validated.
- `empty_only`: matching file(s) exist, but all are zero bytes. This is not the same as absent.
- `absent`: no matching filename/path was found for that data point in that run.
- Backup (`.bak`) runs and `.orig` participant snapshots are included in the detailed table and excluded from canonical coverage counts.

Collection metadata files such as `.vm_list`, `vmlist-*`, and `.scenario_*` are intentionally excluded from event-data categories; they describe the capture/run setup rather than participant event data.

## How to read the wide matrix

- The wide matrix has one row per canonical participant within a dataset. `canonical_run_count`, `scenarios_included`, and `run_paths_included` identify the runs combined into that row.
- Family columns (`zeek__family_presence`, `suricata__family_presence`, `host_logs__family_presence`, `background_telemetry__family_presence`, `uat__family_presence`, `terminal__family_presence`, and others) give a quick family-level status. `present` means at least one point in that family has a nonempty file.
- Namespaced point columns show the specific item, such as `zeek__conn__presence`, `suricata__eve_json__presence`, `host_logs__auth__presence`, `background_telemetry__bt_jsonl__presence`, `uat__event_files__presence`, or `terminal__session_cast__presence`.
- Each point has `__presence`, `__file_count`, and `__if_missing` columns. Detailed file counts, zero-byte counts, compressed counts, examples, and recovery explanations are in the long-form details CSV.

## Data-point coverage across canonical runs

Counts below describe source files, not row/record counts.

| Data point | Present | Empty-only | Absent | Recoverability if missing |
|---|---:|---:|---:|---|
| Original PCAP capture (`pcap_capture`) | 22 | 0 | 72 | `not_regenerable` |
| Zeek connections (`zeek_conn`) | 28 | 0 | 66 | `regenerable_from_pcap` |
| Zeek DHCP (`zeek_dhcp`) | 28 | 0 | 66 | `regenerable_from_pcap` |
| Zeek DNS (`zeek_dns`) | 19 | 0 | 75 | `regenerable_from_pcap` |
| Zeek file analysis (`zeek_files`) | 16 | 0 | 78 | `regenerable_from_pcap` |
| Zeek FTP (`zeek_ftp`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek HTTP (`zeek_http`) | 17 | 0 | 77 | `regenerable_from_pcap` |
| Zeek IRC (`zeek_irc`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek Kerberos (`zeek_kerberos`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek Modbus (`zeek_modbus`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek MySQL (`zeek_mysql`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek notices (`zeek_notice`) | 23 | 0 | 71 | `partially_regenerable_from_pcap` |
| Zeek NTLM (`zeek_ntlm`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek RADIUS (`zeek_radius`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek RDP (`zeek_rdp`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek SIP (`zeek_sip`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek SMB (`zeek_smb`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek SMTP (`zeek_smtp`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek SNMP (`zeek_snmp`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek SSH (`zeek_ssh`) | 25 | 0 | 69 | `regenerable_from_pcap` |
| Zeek SSL/TLS (`zeek_ssl`) | 2 | 0 | 92 | `regenerable_from_pcap` |
| Zeek statistics (`zeek_stats`) | 28 | 0 | 66 | `partially_regenerable_from_pcap` |
| Zeek telemetry (`zeek_telemetry`) | 28 | 0 | 66 | `not_regenerable` |
| Zeek weird/anomaly records (`zeek_weird`) | 16 | 0 | 78 | `partially_regenerable_from_pcap` |
| Zeek X.509 certificates (`zeek_x509`) | 0 | 0 | 94 | `regenerable_from_pcap` |
| Zeek capture-loss records (`zeek_capture_loss`) | 24 | 0 | 70 | `not_regenerable` |
| Zeek analyzer diagnostics (`zeek_analyzer`) | 8 | 0 | 86 | `partially_regenerable_from_pcap` |
| Zeek DPD diagnostics (`zeek_dpd`) | 4 | 0 | 90 | `partially_regenerable_from_pcap` |
| Other Zeek log family (`zeek_other_log`) | 0 | 0 | 94 | `review_required` |
| Auth log stored under zeek/ (`zeek_aux_auth`) | 30 | 0 | 64 | `not_regenerable` |
| Syslog stored under zeek/ (`zeek_aux_syslog`) | 30 | 0 | 64 | `not_regenerable` |
| Zeek standard output (`zeek_stdout`) | 28 | 0 | 66 | `not_regenerable` |
| Zeek standard error (`zeek_stderr`) | 1 | 27 | 66 | `not_regenerable` |
| Suricata EVE JSON (`suricata_eve`) | 19 | 10 | 65 | `regenerable_from_pcap` |
| Suricata fast.log (`suricata_fast`) | 21 | 8 | 65 | `regenerable_from_pcap` |
| Suricata runtime log (`suricata_log`) | 19 | 10 | 65 | `not_regenerable` |
| Syslog stored under suricata/ (`suricata_syslog`) | 29 | 0 | 65 | `not_regenerable` |
| Auth log stored under suricata/ (`suricata_auth`) | 29 | 0 | 65 | `not_regenerable` |
| PCAP stored under suricata/ (`suricata_capture`) | 29 | 0 | 65 | `not_regenerable` |
| Host authentication logs (`host_auth`) | 78 | 0 | 16 | `not_regenerable` |
| Host syslog (`host_syslog`) | 78 | 0 | 16 | `not_regenerable` |
| Host cron configuration snapshot (`host_crontab`) | 24 | 0 | 70 | `not_regenerable` |
| UAT keyboard/application/window data (`operator_uat`) | 69 | 0 | 25 | `not_regenerable` |
| Terminal session recording (`terminal_cast`) | 69 | 0 | 25 | `not_regenerable` |
| Screen video (`screen_video`) | 69 | 0 | 25 | `not_regenerable` |
| Background telemetry JSONL (`background_bt_jsonl`) | 53 | 0 | 41 | `not_regenerable` |
| Background telemetry text log (`background_bt_log`) | 26 | 0 | 68 | `not_regenerable` |
| Sensor packet log (`sensor_packet_log`) | 25 | 1 | 68 | `partially_regenerable_from_pcap` |
| APT repository activity (`apt_repo_log`) | 24 | 0 | 70 | `partially_regenerable_from_pcap` |
| Hacktools activity (`hacktools_log`) | 24 | 0 | 70 | `partially_regenerable_from_pcap` |
| Other/unclassified source file (`other_unclassified`) | 0 | 0 | 94 | `review_required` |

## Per-run source overview

Each family status means at least one data point in that family has a nonempty file. Individual point statuses and missing-data recovery are in the wide matrix; exact counts and example paths are in the detail CSV.

| Dataset | Participant | Scenario | Run | PCAP | Zeek | Suricata | Host logs | Background telemetry | UAT | Terminal | Sensor | App/tool | Video |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| P003_COMPLETE | user0003 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P003_COMPLETE | user2003 | ckc1 | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P003_COMPLETE | user4002 | ckc2 | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P004_COMPLETE | user0004 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P004_COMPLETE | user2004 | ckc1 | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P004_COMPLETE | user4003 | ckc2 | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P008_COMPLETE | user0008 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P008_COMPLETE | user1003 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P008_COMPLETE | user4005 | ckc2 | ckc2 | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| P009_COMPLETE | user0009 | training | training | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| P009_COMPLETE | user1004 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P009_COMPLETE | user3004 | ckc2c | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P022_COMPLETE | user0022 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P022_COMPLETE | user1012 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P022_COMPLETE | user3011 | ckc2c | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P023_COMPLETE | user0023 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P023_COMPLETE | user2011 | ckc1 | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P023_COMPLETE | user3012 | ckc2c | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P024_COMPLETE | user0024 | training | training | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| P024_COMPLETE | user1013 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P024_COMPLETE | user4012 | ckc2 | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P025_COMPLETE | user0025 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P025_COMPLETE | user1014 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P025_COMPLETE | user3013 | ckc2c | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P027_COMPLETE | user0027 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P027_COMPLETE | user2013 | ckc1 | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P027_COMPLETE | user4014 | ckc2 | ckc2 | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| P029_COMPLETE | user0029 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P029_COMPLETE | user2015 | ckc1 | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P029_COMPLETE | user3015 | ckc2c | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P032_COMPLETE | user0032 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P032_COMPLETE | user2016 | ckc1 | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P032_COMPLETE | user3017 | ckc2c | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P036_COMPLETE | user0036 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P036_COMPLETE | user1019 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P036_COMPLETE | user3020 | ckc2c | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P038_COMPLETE | user0038 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P038_COMPLETE | user2019 | ckc1 | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P038_COMPLETE | user4018 | ckc2 | 1 | absent | absent | absent | present | present | present | present | present | present | present |
| P048_COMPLETE | user0048 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P048_COMPLETE | user1024 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P048_COMPLETE | user3023 | ckc2c | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P050_COMPLETE | user0050 | training | training | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| P050_COMPLETE | user1025 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P050_COMPLETE | user3025 | ckc2c | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P052_COMPLETE | user0052 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P052_COMPLETE | user0052 | training2 | training2 | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| P052_COMPLETE | user1027 | ckc1c | 1 | present | present | present | present | absent | present | present | absent | absent | present |
| P052_COMPLETE | user4027 | ckc2 | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P053_COMPLETE | user0053 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P053_COMPLETE | user2026 | ckc1 | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P053_COMPLETE | user3026 | ckc2c | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P056_COMPLETE | user0056 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P056_COMPLETE | user1049 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P056_COMPLETE | user4050 | ckc2 | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P057_COMPLETE | user0057 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P057_COMPLETE | user0057 | training7 | training7 | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| P057_COMPLETE | user1029 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P057_COMPLETE | user1029 | ckc1c_og | 1 | present | present | present | absent | absent | absent | absent | absent | absent | absent |
| P057_COMPLETE | user4029 | ckc2 | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P058_COMPLETE | user0058 | training | 1 | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| P058_COMPLETE | user1046 | ckc1c | 1 | absent | absent | absent | present | present | present | present | absent | absent | present |
| P058_COMPLETE | user1046 | ckc2 | 1 | present | absent | absent | present | present | absent | absent | present | absent | absent |
| P059_COMPLETE | user0059 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P059_COMPLETE | user1030 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P059_COMPLETE | user4047 | ckc2 | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P060_MISSING_ATKR-KALI | user0060 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P060_MISSING_ATKR-KALI | user1044 | ckc1c | 1 | present | present | present | present | present | absent | absent | absent | absent | absent |
| P060_MISSING_ATKR-KALI | user4030 | ckc2 | 1 | present | absent | absent | present | present | absent | absent | present | present | absent |
| P061_COMPLETE | user0061 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P061_COMPLETE | user1031 | ckc1c | 1 | present | present | present | present | present | absent | absent | absent | absent | absent |
| P061_COMPLETE | user4031 | ckc2 | 1 | absent | absent | absent | present | present | present | present | empty only | present | present |
| P063_COMPLETE | user0063 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| P063_COMPLETE | user0063 | training4 | training4 | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| P063_COMPLETE | user1032 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P063_COMPLETE | user1032 | ckc1c_partialattempt | 1 | present | present | present | present | present | absent | absent | absent | absent | absent |
| P063_COMPLETE | user4033 | ckc2 | 1 | present | absent | absent | present | present | present | present | present | present | present |
| P066_COMPLETE | user0066 | training | 1 | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| P066_COMPLETE | user1034 | ckc1c | 1 | present | present | present | present | present | present | present | absent | absent | present |
| P066_COMPLETE | user4035 | ckc2 | 1 | present | absent | absent | present | present | present | present | present | present | present |
| Pilot001 | puser0001 | training | training | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| Pilot001 | puser2001 | ckc1 | 1 | present | present | present | present | present | present | present | absent | absent | present |
| Pilot001 | puser3001 | ckc2c | ckc2c | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| Pilot002 | puser0002 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| Pilot002 | puser2002 | ckc2 | ckc2 | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| Pilot002 | puser4001 | ckc1 | 1 | present | present | present | present | absent | absent | absent | absent | absent | absent |
| Pilot003 | puser0003 | training | 1 | absent | absent | absent | present | absent | present | present | absent | absent | present |
| Pilot003 | puser2003 | ckc1 | 1 | absent | present | absent | present | absent | absent | absent | absent | absent | absent |
| Pilot003 | puser3002 | ckc2c | 1 | absent | absent | absent | present | present | present | present | present | present | present |
| Pilot004 | puser0004 | ckc2 | 1 | present | absent | absent | present | present | present | present | present | present | present |
| Pilot004 | puser0004 | ckc3 | ckc3 | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| Pilot004 | puser0004 | training | 1 | absent | absent | absent | absent | absent | absent | absent | absent | absent | absent |
| Pilot004 | puser2004 | ckc1 | 1 | present | present | present | present | present | absent | absent | absent | absent | absent |
| Pilot004 | puser3003 | ckc2c | 1 | absent | absent | absent | present | present | absent | absent | present | absent | absent |

Family status is `present` if any point has a nonempty file, `empty only` if files exist but all are zero bytes, or `absent` if no matching file exists.

## Regeneration and irrecoverability guidance

| Data point group | If missing | Conditions/limits |
|---|---|---|
| Original PCAP capture | `not_regenerable` | The original packet capture cannot be reconstructed from logs. |
| Zeek connections | `regenerable_from_pcap` | Replay a complete PCAP with compatible Zeek scripts/config; output may differ by version/config. |
| Zeek DHCP | `regenerable_from_pcap` | Only if DHCP packets are present and decoded. |
| Zeek DNS | `regenerable_from_pcap` | Only if DNS traffic is present and decoded. |
| Zeek file analysis | `regenerable_from_pcap` | Only files/protocols visible in the available capture can be re-extracted. |
| Zeek FTP | `regenerable_from_pcap` | Only if FTP traffic is present and decoded. |
| Zeek HTTP | `regenerable_from_pcap` | Only HTTP details visible in the available capture can be re-extracted. |
| Zeek IRC | `regenerable_from_pcap` | Only if IRC traffic is present and decoded. |
| Zeek Kerberos | `regenerable_from_pcap` | Only if Kerberos traffic is present and decoded. |
| Zeek Modbus | `regenerable_from_pcap` | Only if Modbus traffic is present and decoded. |
| Zeek MySQL | `regenerable_from_pcap` | Only if MySQL traffic is present and decoded. |
| Zeek notices | `partially_regenerable_from_pcap` | Depends on the notice scripts/policy used during replay; exact historical notices are not guaranteed. |
| Zeek NTLM | `regenerable_from_pcap` | Only if NTLM traffic is present and decoded. |
| Zeek RADIUS | `regenerable_from_pcap` | Only if RADIUS traffic is present and decoded. |
| Zeek RDP | `regenerable_from_pcap` | Only if RDP traffic is present and decoded. |
| Zeek SIP | `regenerable_from_pcap` | Only if SIP traffic is present and decoded. |
| Zeek SMB | `regenerable_from_pcap` | Only if SMB traffic is present and decoded. |
| Zeek SMTP | `regenerable_from_pcap` | Only if SMTP traffic is present and decoded. |
| Zeek SNMP | `regenerable_from_pcap` | Only if SNMP traffic is present and decoded. |
| Zeek SSH | `regenerable_from_pcap` | Only if SSH traffic is present; some application/session fields may not be recoverable. |
| Zeek SSL/TLS | `regenerable_from_pcap` | Handshake metadata may be recovered; encrypted application content is not. |
| Zeek statistics | `partially_regenerable_from_pcap` | A new replay can produce new stats, but they do not reproduce historical sensor-runtime measurements. |
| Zeek telemetry | `not_regenerable` | Historical sensor/runtime telemetry is not encoded in the PCAP. |
| Zeek weird/anomaly records | `partially_regenerable_from_pcap` | Depends on Zeek version, analyzers, and policy scripts; exact historical output is not guaranteed. |
| Zeek X.509 certificates | `regenerable_from_pcap` | Certificate metadata can be re-extracted when the relevant TLS handshakes are present; encrypted application content is not. |
| Zeek capture-loss records | `not_regenerable` | Describes what the original sensor failed to capture; PCAP replay cannot recover that history. |
| Zeek analyzer diagnostics | `partially_regenerable_from_pcap` | New analyzer diagnostics may be produced on replay, but are not the original sensor diagnostics. |
| Zeek DPD diagnostics | `partially_regenerable_from_pcap` | New DPD diagnostics may be produced on replay, but are not the original sensor diagnostics. |
| Other Zeek log family | `review_required` | A future/unknown Zeek family may be PCAP-derived; confirm its semantics before claiming recoverability. |
| Auth log stored under zeek/ | `not_regenerable` | Host authentication history is not recoverable from PCAP. |
| Syslog stored under zeek/ | `not_regenerable` | Host/system log history is not recoverable from PCAP. |
| Zeek standard output | `not_regenerable` | Original process output is not recoverable from PCAP. |
| Zeek standard error | `not_regenerable` | Original process diagnostics are not recoverable from PCAP. |
| Suricata EVE JSON | `regenerable_from_pcap` | Requires compatible Suricata config and rules; exact results depend on engine/rule versions. |
| Suricata fast.log | `regenerable_from_pcap` | Can be emitted on replay if the same alert/rule configuration is used; not guaranteed byte-for-byte. |
| Suricata runtime log | `not_regenerable` | A new run creates a new runtime log, not the historical one. |
| Syslog stored under suricata/ | `not_regenerable` | Original host/system log history is not recoverable from PCAP. |
| Auth log stored under suricata/ | `not_regenerable` | Original host authentication history is not recoverable from PCAP. |
| PCAP stored under suricata/ | `not_regenerable` | This is itself a capture artifact; it cannot be recreated from derived IDS logs. |
| Host authentication logs | `not_regenerable` | Exact login/authentication events are not recoverable from network captures. |
| Host syslog | `not_regenerable` | Exact host/system messages are not recoverable from network captures. |
| Host cron configuration snapshot | `not_regenerable` | The file is a captured host configuration artifact; PCAP does not contain it. |
| UAT keyboard/application/window data | `not_regenerable` | Keystrokes, application/window context, and local input timing are not reconstructable from PCAP. |
| Terminal session recording | `not_regenerable` | Commands/output can be parsed from a cast if present; a missing original cast cannot be recovered from PCAP. |
| Screen video | `not_regenerable` | Video is an original artifact and is excluded from this pipeline; missing video cannot be recreated from PCAP. |
| Background telemetry JSONL | `not_regenerable` | Historical endpoint/background telemetry is not recoverable from PCAP. |
| Background telemetry text log | `not_regenerable` | Historical endpoint/background telemetry is not recoverable from PCAP. |
| Sensor packet log | `partially_regenerable_from_pcap` | Some packet/network observations can be re-extracted; exact original sensor fields/records are not guaranteed. |
| APT repository activity | `partially_regenerable_from_pcap` | Some network requests may be observable in PCAP, but package-manager/application logs cannot be recreated exactly. |
| Hacktools activity | `partially_regenerable_from_pcap` | Some network behavior may be observable in PCAP, but tool-local records cannot be recreated exactly. |
| Other/unclassified source file | `review_required` | Manual classification is needed before deciding whether it can be regenerated. |

## Important interpretation limits

- This is a file-presence inventory, not a content-validation or event-count audit. Nonempty files may still be malformed, truncated, or contain no usable records.
- EVE files are counted as files only; their internal event types (alert, DNS, HTTP, TLS, flow, etc.) were not scanned.
- PCAP regeneration is conditional on a complete capture and compatible tool configuration. Suricata alert reproduction additionally depends on rules; missing historical rule files prevent exact replay.
- Zeek `capture_loss.log` and `telemetry.log` describe original sensor/runtime conditions and cannot be reconstructed from packet contents.
- UAT key/application/window details, host auth/syslog, background telemetry, terminal output, and configuration snapshots are not recoverable from PCAP.
- Video files are cataloged as present/absent but remain excluded from the current normalization pipeline.
- Unclassified files are retained as an explicit inventory category; review them before adding new parsers or claiming they are irrelevant.
