# P063 Data Notes

- Raw input: `data/P063_COMPLETE/P063`; the normalizer discovered four runs and excluded video files.
- Runs are kept separate: `user0063/training/1`, `user1032/ckc1c/1`, `user1032/ckc1c_partialattempt/1`, and `user4033/ckc2/1`.
- Totals: 1,267,129 normalized source events; 1,239,716 CSV rows after consolidating 27,413 linked Zeek/Suricata rows; 1,661 shared columns; 3,289,882,490 CSV bytes.
- PCAPs: six run-level references totaling 673,352,689 bytes; the two `user1032` CKC1 scenarios reference byte-identical 177,063,107-byte PCAPs (SHA-256 `47101ac34d4946e2ce02ec143ee37142fe18de26dfc72f5386dc9ab690470d53`). Both scenarios remain separate, and their regenerated network evidence is repeated accordingly. The unique PCAP content is 496,289,582 bytes.
- `user0063/training/1`: 11,989 rows; host authentication/syslog, terminal recordings, and UAT. No PCAP.
- `user1032/ckc1c/1`: 230,335 rows; original Suricata EVE is empty and no original Zeek event families were present. Zeek 9.0.1 and Suricata 8.0.3 PCAP replay both returned 0; generated Suricata events are 21,713 (including 3,510 rows paired with Zeek). The `ckc1c_partialattempt` run uses the same PCAP and has 159,127 rows with the same network evidence counts.
- `user4033/ckc2/1`: four PCAPs totaling 319,226,475 bytes; all eight tool invocations (Zeek and Suricata per PCAP) returned 0. The output has 364,126 Suricata events, including 20,393 rows paired with Zeek; source records also include host, sensor-packet, background telemetry, terminal/UAT, APT repository, and hacktool activity.
- Coverage caveat: `user4033/ckc2/vmlist-ckc2` lists 14 VMs, but only 8 corresponding directories are present. Missing: `dmz-hp`, `mgmt-db-1`, `sec-hp`, `sec-workstation-1`, `sec-workstation-2`, and `workstation-3354a`.
- Rules/tooling: ET Open with 53,281 loaded rules; rules SHA-256 `f4ac43bc8708b230c3ea9b1931f9be6d65817b5468a19a382cc2eec430b0d1cb`. `tshark` was unavailable and not run. Historical Zeek capture-loss/internal telemetry cannot be reconstructed from PCAP.
- All four CSVs passed complete row-width/count scans and their ordered headers match the master dictionary. No JSONL or temporary event files remain. Full test suite: 216 passed, 64 existing aiohttp warnings.
- End-to-end build took about 39 minutes; most time was spent consolidating and writing the multi-gigabyte CKC2 output.
