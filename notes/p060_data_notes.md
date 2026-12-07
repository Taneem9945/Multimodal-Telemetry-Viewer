# P060 Data Notes

- Raw input: `data/P060_MISSING_ATKR-KALI/P060.missing-atkr-kali`; normalized from participant run folders, not a pre-combined CSV.
- Canonical runs: `user0060/training/1`, `user1044/ckc1c/1`, and `user4030/ckc2/1`.
- `user0060/training/1.bak` was a byte-identical backup of `training/1` and was excluded; discovery now excludes `.bak` run snapshots as well as `.orig` snapshots.
- The dataset is explicitly marked `MISSING_ATKR-KALI`. The expected `atkr-kali` host is absent from CKC1/CKC2 inputs, so those runs cannot be considered complete for that host.
- Five PCAPs were present across the dataset (1,191,631,985 bytes total). Zeek 9.0.1 and Suricata 8.0.3 were used; ET Open rules SHA-256: `f4ac43bc8708b230c3ea9b1931f9be6d65817b5468a19a382cc2eec430b0d1cb`. `tshark` was unavailable and not run.
- `user0060/training/1`: 3,701 events/CSV rows, no PCAP; host auth/syslog, terminal recording, and UAT data retained.
- `user1044/ckc1c/1`: 104,840 events/CSV rows; original Suricata EVE and Zeek families retained, with 49 generated Zeek records for missing families. Its one PCAP was 781,399,172 bytes.
- `user4030/ckc2/1`: four PCAPs totaling 410,232,813 bytes; generated 254,601 Zeek records and 364,117 Suricata records. Original host, sensor-packet, background telemetry, APT repository, and hacktool records were retained.
- Dataset totals: 1,119,287 normalized source events; 1,098,922 CSV rows after consolidating 20,365 linked network pairs; 1,661 ordered columns; 2,876,125,173 CSV bytes.
- Per-user CSVs: `user0060` 3,701 rows / 8,466,157 bytes; `user1044` 104,840 rows / 263,759,384 bytes; `user4030` 990,381 rows / 2,603,899,632 bytes.
- Historical Zeek capture-loss/internal telemetry cannot be recreated from PCAP; original sensor telemetry is retained where it exists. No JSONL event intermediates are retained.
- Exhaustive CSV validation passed: all three headers match the master data dictionary, all records have exactly 1,661 fields, and scanned row counts match the build summary. Full test suite: 216 passed; 64 existing aiohttp warnings.
