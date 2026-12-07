# Pilot003 Normalization Notes

- Normalized three populated runs to separate CSVs using the shared 1,661-column dictionary schema: `puser0003/training/1` (65,211 rows), `puser2003/ckc1/1` (42,906 rows), and `puser3002/ckc2c/1` (78,915 rows).
- Captured UAT and terminal recordings for `puser0003` (39 UAT actions, 1,005 terminal events) and `puser3002` (143 UAT actions, 2,762 terminal events).
- `puser2003/ckc1` contains original Zeek connection, DHCP, DNS, files, HTTP, notice, SSH, stats, telemetry, capture-loss, and weird records alongside host auth/syslog.
- `puser3002/ckc2c` contains host auth/syslog, apt-repo and hacktools logs, background telemetry, sensor packet records, and two cron configuration observations (`*/10 * * * * /bin/connection_check.sh`). The cron rows document configured jobs, not execution.
- No PCAP or Suricata event files were present. Video recordings were excluded. There are no retained JSONL intermediates.
- VM-list gaps: `puser2003/ckc1` lacks `atkr-kali`, `ccr15y`, `dmz-cdn-front-server`, `dmz-container-compute-server`, `dmz-log-agg-server`, `qcd3df`, and `suricata`; `puser3002/ckc2c` lacks `workstation-3354a`. `puser0003/training` has its listed `atkr-kali` directory.
- All CSV headers and row widths validated; all timestamps parsed and were chronologically ordered. Full tests: 224 passed, 64 existing aiohttp warnings.
