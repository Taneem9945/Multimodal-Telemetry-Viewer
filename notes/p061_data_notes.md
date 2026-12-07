# P061 Data Notes

- Raw input: `data/P061_COMPLETE/P061`; normalized the three canonical runs from participant folders. Videos were excluded.
- Canonical runs: `user0061/training/1`, `user1031/ckc1c/1`, and `user4031/ckc2/1`.
- Dataset totals: 211,249 events and 211,249 CSV rows; 1,661 shared ordered columns; 510,656,925 CSV bytes. No linked network pairs were consolidated.
- `user0061/training/1`: 8,032 rows; host auth/syslog, terminal recordings, and UAT. No PCAP or Zeek/Suricata source files.
- `user1031/ckc1c/1`: 111,894 rows; one 175,644,180-byte PCAP. Original Zeek log families were retained; the empty original Suricata EVE was not treated as data. PCAP replay completed with Zeek 9.0.1 and Suricata 8.0.3 (both return code 0), producing 9 Zeek FTP events and 23,566 Suricata events. Other populated Zeek families are from original logs.
- `user4031/ckc2/1`: 91,323 rows of APT repository, host, background telemetry, terminal, and UAT activity. No PCAP, Zeek logs, or Suricata logs were present, so network sensor records were not generated.
- Coverage caveat: `vmlist-ckc1c` names 10 VMs but only 7 VM directories are present; `atkr-kali`, `gndph9`, and `k0stc2` are missing. `vmlist-ckc2` names 14 VMs but only 5 directories are present; `dmz-jumpbox-2`, `dmz-ws532a7`, `int-jumpbox-1`, `int-jumpbox-2`, `mgmt-db-1`, `sec-hp`, `sec-workstation-1`, `sec-workstation-2`, and `pcapsensor` are missing. Treat these runs as incomplete for those expected hosts.
- Rules/tooling: ET Open, 53,281 loaded rules, rules SHA-256 `f4ac43bc8708b230c3ea9b1931f9be6d65817b5468a19a382cc2eec430b0d1cb`; `tshark` unavailable and not run. Historical Zeek capture-loss/internal telemetry cannot be reconstructed from PCAP.
- Every CSV was fully scanned: its header matches the master dictionary, all rows have exactly 1,661 fields, and row counts match the build summary. No JSONL event intermediates remain.
- Full test suite: 216 passed, 64 existing aiohttp warnings.
