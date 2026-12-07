# P059 Normalization Notes

- Processed the raw P059 participant folders for `user0059/training/1`, `user1030/ckc1c/1`, and `user4047/ckc2/1`; excluded all three video recordings.
- `user0059` had host, UAT, and terminal records but no Zeek/Suricata files or PCAP, so network sensor data is unavailable rather than fabricated.
- `user1030` retained existing Zeek logs and 32,443 original Suricata EVE events. The nonstandard capture filename `suricata/log.pcap.1753970112` (183,449,475 bytes) was detected; Zeek generated 14,311 records for missing families. Suricata was not regenerated.
- `user4047` had four PCAPs (448,694,951 bytes). Zeek 9.0.1 and Suricata 8.0.3 completed all eight tool runs with return code 0, generating 287,090 Zeek and 381,256 Suricata events. ET Open rules hash and tool commands are in extraction status.
- P059 contains 1,209,332 source events and 1,178,013 CSV rows; 31,319 uniquely linked Zeek/Suricata pairs were consolidated. The three separate CSVs share the 1,661-column master dictionary order and total 3,052,765,466 bytes.
- Full row-width/count validation passed; dictionary copy semantically matches the master; no JSONL or temporary CSV files remain. `tshark` was unavailable. PCAP cannot recreate historical Zeek capture-loss/telemetry; original telemetry logs from `user1030` were retained.
- Initial export validation caught the source spelling `feature_sensor_packet_payload_passwprd_json`; it was verified as the existing `...password_json` field, added as an explicit alias with a regression test, and export resumed from saved events without rerunning PCAP tools. The validation reader also needed its CSV field-size limit raised for large preserved cells; the CSV itself was valid.
- End-to-end build, schema recovery, and export took about 47 minutes. Full test suite passed: 215 tests, with 64 existing aiohttp warnings.
