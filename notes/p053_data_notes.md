# P053 Normalization Notes

- Raw input: `data/P053_COMPLETE/P053`; normalized output is isolated under `outputs/P053/` with one participant subfolder per run.
- `user0053/training/1`: no PCAP; 10,632 rows from host logs, terminal recordings, and UAT. No Zeek or Suricata events were fabricated.
- `user2026/ckc1/1`: one PCAP; retained original Suricata EVE (32,394 alerts) and existing Zeek sources. Generated 3,801 Zeek records for missing families; no Suricata fallback was needed.
- `user3026/ckc2c/1`: four PCAPs; generated 667,432 Zeek records and 1,125,738 Suricata events. Historical sensor-only capture-loss/telemetry is not recreated from PCAP.
- Shared CSV schema: 1,661 ordered columns. Added `feature_sensor_packet_payload_get_login_username_json` to the master dictionary after the first export audit found it in P053.
- Counts: 2,551,240 source events; 2,355,772 CSV rows. The exporter consolidated 195,468 reliably matched Zeek/Suricata pairs for user3026; user0053 and user2026 had no matched pairs.
- Event CSV sizes: user0053 24,083,031 bytes; user2026 348,495,823 bytes; user3026 5,812,500,445 bytes; total 6,185,079,299 bytes.
- All participant CSV headers match the same 1,661-column schema and dictionary. Event JSONL intermediates and temporary files were removed after export.
- Zeek 9.0.1 and Suricata 8.0.3 were used for PCAP fallback. `tshark` was unavailable and not run. Extraction status preserves commands, versions, return codes, and per-PCAP generated counts.
