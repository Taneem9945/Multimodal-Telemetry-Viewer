# P066 Data Notes

- Raw input: `data/P066_COMPLETE/P066`; three runs are represented: `user0066/training/1`, `user1034/ckc1c/1`, and `user4035/ckc2/1`. Videos were excluded; the `1.orig` snapshot was not treated as a canonical run.
- `user0066/training/1` exists but contains no event files. Its `vmlist-training` expects `atkr-kali`, but no host directory or records are present. The run is represented by a header-only CSV and zero-event metadata.
- Totals: 1,318,636 normalized source events; 1,310,839 CSV rows after consolidating 7,797 linked network rows; 1,661 shared columns; 3,031,640,057 CSV bytes.
- `user1034/ckc1c/1`: 1,166,599 events and 1,166,591 CSV rows; one 180,925,632-byte PCAP. Original Zeek `conn`, `dhcp`, and `ssh` families were retained; Zeek 9.0.1 generated missing families. Original Suricata EVE was empty, so Suricata 8.0.3 generated 27,671 events from PCAP. Both tools returned 0.
- `user4035/ckc2/1`: 152,037 events and 144,248 CSV rows; four PCAPs totaling 351,500,402 bytes. No original Zeek event families or Suricata EVE records were present; PCAP replay generated 40,168 Suricata events and the populated Zeek families. All eight tool executions returned 0.
- All expected VM directories listed in the CKC1 and CKC2 `vmlist` files were present. The training run is the exception noted above.
- Tool/rule provenance: Zeek 9.0.1; Suricata 8.0.3; ET Open with 53,281 loaded rules and SHA-256 `f4ac43bc8708b230c3ea9b1931f9be6d65817b5468a19a382cc2eec430b0d1cb`. `tshark` was unavailable and not run. Historical Zeek capture-loss/internal telemetry cannot be reconstructed from PCAP.
- All three CSVs passed exhaustive row-width/count validation and ordered-header comparison with the master dictionary. No JSONL or temporary event artifacts remain.
- Full test suite: 217 passed, 64 existing aiohttp warnings. Focused empty-run discovery test passed.
- End-to-end build took about 29 minutes; CKC1's high-volume host syslog and wide CSV export dominated.
