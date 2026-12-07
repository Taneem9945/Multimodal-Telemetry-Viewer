# P056 Normalization Notes

- Raw input: `data/P056_COMPLETE/P056`; output is isolated under `outputs/P056/` in separate participant folders. Videos were excluded.
- `user0056/training/1`: 6,829 rows from host logs, terminal recordings, and UAT; no PCAP, so no Zeek or Suricata data was generated. The sibling `1.orig` snapshot was excluded.
- `user1049/ckc1c/1`: one PCAP; retained 50,974 original Suricata EVE events and existing Zeek logs. Generated 18 Zeek records for missing families; no Suricata fallback was needed.
- `user4050/ckc2/1`: four PCAPs; generated 417,789 Zeek records and 513,197 Suricata events. Historical sensor-only metrics were not fabricated from PCAP.
- PCAP input total: 845,184,827 bytes. Zeek 9.0.1 and Suricata 8.0.3 were used; `tshark` was unavailable.
- Counts: 1,518,299 source events and 1,493,422 CSV rows. The exporter consolidated 24,877 reliably matched Zeek/Suricata pairs for user4050.
- Shared CSV schema: 1,661 ordered columns, matching the P056 dictionary. CSV sizes: user0056 15,392,897 bytes; user1049 440,370,996 bytes; user4050 3,452,379,658 bytes; total 3,908,143,551 bytes.
- No event JSONL or temporary files remain. Source/tool commands, versions, return codes, and generated counts are recorded in extraction status.
- Fixed run discovery to exclude `.orig` snapshots at participant, scenario, and run directory levels; added a regression test.
