# P058 Normalization Notes

- Normalized `user1046/ckc1c/1` and `user1046/ckc2/1` from raw P058 participant folders; video was excluded.
- `ckc1c` had no PCAP, Zeek logs, or valid Suricata EVE, so network sensor data is recorded as unavailable rather than fabricated.
- `ckc2` had four PCAPs (602,800,330 bytes); Zeek 9.0.1 and Suricata 8.0.3 with ET Open completed every replay with return code 0. The extraction status records the ET Open SHA-256 and commands.
- `ckc2` produced 245,426 Zeek and 301,395 Suricata events. Original host logs and 1,032 sensor-packet records were also retained.
- Historical Zeek capture-loss and sensor telemetry cannot be recovered from PCAP; `tshark` was unavailable and is recorded as not run.
- Both CSVs use the same 1,661-column master-dictionary schema: `ckc1c` 243,645 rows (558,169,046 bytes); `ckc2` 536,432 rows (1,480,940,112 bytes). The latter consolidates 30,408 linked network event pairs.
- Streamed validation confirmed exact row widths/counts for both files; no JSONL or temporary event files remain. Total CSV size: 2,039,109,158 bytes.
- Full test suite passed: 214 tests, with 64 existing aiohttp warnings.
