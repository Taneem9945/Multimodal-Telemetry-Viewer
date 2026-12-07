# P048 Data Notes

- `user0048/training/1` has no PCAP; no network sensor records were fabricated.
- `user1024/ckc1c/1` has a non-empty PCAP, an empty Suricata EVE file, and a non-empty `fast.log`. Suricata and missing Zeek families were generated from the PCAP; `fast.log` remains excluded from event ingestion per the established policy.
- `user3023/ckc2c/1` has four PCAPs; Zeek and Suricata records were generated from those captures.
