# Pilot001 Normalization Notes

- Normalized the populated run `puser2001/ckc1/1` from `data/Pilot001/Pilot001` using the shared Experiment 3 CSV schema.
- Exported 109,715 event rows with 1,661 columns to `outputs/Pilot001/puser2001/pilot001_puser2001_ckc1_1_experiment3_events.csv` (261,580,434 bytes).
- Preserved the non-empty original Suricata EVE feed (21,008 events) and existing Zeek families; PCAP replay with Zeek 9.0.1 completed successfully and added 3,926 accepted events for missing Zeek families.
- Recorded Suricata 8.0.3, ET Open rule metadata, and the extraction command/status; Suricata was not replayed because original EVE data was valid. Historical capture-loss/internal sensor telemetry remains unrecoverable from PCAP.
- Excluded `recording.ogv`; `tshark` was unavailable and is recorded as such.
- `puser0001/training` and `puser3001/ckc2c` contain VM-list inventory files but no run directory or event files, so they were not emitted as empty fabricated event datasets.
- Validation: schema/header match, all 109,715 rows have 1,661 fields, timestamps parse and are chronologically ordered, no JSONL intermediate remains, and full tests pass (218 passed; 64 existing aiohttp warnings).
