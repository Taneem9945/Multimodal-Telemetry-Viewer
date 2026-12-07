# Pilot002 Normalization Notes

- Added gzip-transparent source discovery, text parsing, raw-record attachment, and temporary-only PCAP decompression; original `.gz` files were not modified.
- Normalized `puser0002/training/1` to 11,846 rows and `puser4001/ckc1/1` to 87,916 rows, each using the shared 1,661-column schema.
- `puser0002/training/1` includes 11,330 host syslog events, 246 authentication events, 19 reconstructed UAT actions, and 251 terminal recording events.
- `puser4001/ckc1/1` includes 34,651 original Suricata EVE events; original Zeek conn, DHCP, DNS, files, HTTP, notice, SSH, SSL, stats, telemetry, capture-loss, and weird records; and host authentication/syslog events.
- Zeek 9.0.1 replayed the 153,774,902-byte compressed PCAP after temporary decompression to 175,398,044 bytes and returned code 0. No additional generated Zeek rows were accepted over the existing original Zeek families. Suricata EVE was valid, so Suricata was not replayed; `fast.log.gz` remains excluded.
- Excluded `recording.ogv.gz`; `puser2002/ckc2` contains only a VM-list inventory file and no run data, so no empty event CSV was fabricated.
- Both CSVs passed schema, row-width, timestamp parsing, and chronological-order checks; no JSONL intermediates remain. Full suite: 224 passed, 64 existing aiohttp warnings.
