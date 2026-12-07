# P057 Normalization Notes

- Processed four canonical runs from `data/P057_COMPLETE/P057`; video files and `.orig` snapshots were excluded.
- Outputs are separated by participant under `outputs/P057/{user0057,user1029,user4029}` and use one shared 1,661-column ordered schema matching the master dictionary.
- The four event CSVs contain 2,378,172 rows from 2,545,039 normalized source events; 166,867 linked Zeek/Suricata events were consolidated for user4029. Total CSV size is 6,257,634,497 bytes.
- PCAP extraction used Zeek 9.0.1 and Suricata 8.0.3. All generated Zeek and Suricata PCAP replays completed with return code 0; original Suricata EVE was retained for `user1029/ckc1c_og`. `tshark` was unavailable.
- Focused rebuild of `user4029/ckc2/1` used Suricata's single-thread PCAP-file runmode after the initial `eth3.pcap` replay hit a shutdown assertion. All four Zeek and four Suricata commands succeeded; `eth3.pcap` produced 246,173 normalized Suricata events. The rebuilt user4029 CSV passed a full 1,926,253-row width scan with 1,661 columns and no malformed rows. The previous partial CSV was replaced only after successful extraction and validation.
- The build's source inventories, extraction statuses, participant metadata, schema, and summary are retained. Temporary event JSONL files were removed after CSV export.
- Full test suite after the focused-rebuild fix: 214 passed, 64 existing aiohttp warnings (2026-11-12).
