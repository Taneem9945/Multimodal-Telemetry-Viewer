# P029 Data Notes

- `user0029/training/1` has host, terminal, and UAT records but no PCAP, Zeek, or Suricata data; network sensor records were not fabricated.
- `user2015/ckc1/1` contains original Zeek and Suricata data; these were retained, with no PCAP-derived records needed.
- `user3015/ckc2c/1` has four PCAPs; Zeek and Suricata generated 369,579 records where original sensor logs were absent.
- The original Zeek SSL data contains `ja3`; `zeek_ssl_ja3` was added to the master dictionary. A misspelled password-feature key is mapped to its existing canonical dictionary field.
