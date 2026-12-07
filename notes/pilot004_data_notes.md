# Pilot004 Normalization Notes

- Processed raw files under `data/Pilot004/Pilot004`; excluded video files and kept participant/run outputs separate.
- Normalized four discovered runs: `puser0004/ckc2/1`, `puser0004/training/1`, `puser2004/ckc1/1`, and `puser3003/ckc2c/1`. The training run exists but is empty; no numbered run was present for the `puser0004/ckc3` scenario marker.
- Exported all participant CSVs with the same ordered 1,661-column schema at `outputs/Pilot004/pilot004_event_csv_schema.json`.
- CSV row counts: `puser0004/ckc2/1` 869,276; `puser0004/training/1` 0; `puser2004/ckc1/1` 142,840; `puser3003/ckc2c/1` 9,827. Total: 1,021,943 rows, approximately 2.55 GiB.
- `puser0004/ckc2/1` had 890,028 source events; 20,752 linked Zeek/Suricata pairs were consolidated into single CSV rows while retaining source-specific fields.
- `puser0004/ckc2/1` had no original Zeek logs or valid Suricata EVE; Zeek 9.0.1 and Suricata 8.0.3 processed all four PCAPs. Generated 602,386 network events total. ET Open rules were used (53,281 loaded rules; SHA-256 `f4ac43bc8708b230c3ea9b1931f9be6d65817b5468a19a382cc2eec430b0d1cb`).
- `puser2004/ckc1/1` retained valid original Suricata EVE and existing Zeek families, then used Zeek on its PCAP to fill missing Zeek families; Suricata was not rerun. The run contains 61,614 original Suricata EVE events.
- `puser3003/ckc2c/1` had no PCAP, so only its available host and background telemetry was normalized; no network events were generated.
- The Zeek run on `puser0004`'s `eth3.pcap` completed with a checksum-offloading warning. Zeek warned that invalid-checksum TCP packets may be discarded; this is recorded in extraction stderr and is a capture-analysis limitation.
- `tshark` was unavailable in WSL and was not required for this Zeek/Suricata pipeline. Historical Zeek capture-loss and internal sensor telemetry cannot be reconstructed from PCAP.
- Temporary JSONL and sort artifacts were removed after CSV export. Per-run inventories and extraction status retain source/tool provenance.
- Full test suite: `224 passed, 64 warnings` using a workspace-local pytest temporary directory; warnings are existing aiohttp deprecation/application-key warnings.
