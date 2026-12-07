# P050 Data Preparation And Size History

- **Starting-size caveat:** A 35 GB starting figure was mentioned, but I could not verify it in the current run notes or output artifacts. The current raw `data/P050_COMPLETE/P050` folder measures **2,795,191,150 bytes (2.80 GB; 2.60 GiB, 125 files)**. These may refer to different scopes or earlier copies.
- **Input selection:** Read the participant folders under raw `P050`; do not use `P050_COMPLETE.csv` as source input. Exclude videos and keep output separated by participant.
- **Source enrichment:** Preserve usable original Zeek and Suricata records; generate missing source records from PCAPs with the real tools. Label generated data and retain tool, rules, PCAP, and source provenance. Do not invent historical capture-loss or sensor telemetry.
- **Timestamp and row model:** Keep exact event timestamps and distinct source events. Where Zeek and Suricata records can be reliably linked by PCAP, directed flow tuple, protocol, and one-second matching bucket, pair them in one CSV row while keeping separate source event types, timestamps, IDs, and provenance. A shared timestamp alone is not a match.
- **Normalization and flattening:** Use named, stable columns for source-specific fields; flatten supported scalar/structured values, keep genuine repeated values in named JSON cells, and retain the complete source records in per-participant JSONL.
- **Evidence-based column reduction:** Remove verified duplicate feature mirrors and stable-ID aliases when the canonical/source-specific value is retained; consolidate common endpoints, Zeek timestamps/UID, HTTP and DNS/mDNS fields; remove duplicate endpoint and generic flow-counter copies; remove storage-only inline flags and redundant raw-file/row pointers; share host indicators and canonical host/user/summary fields; omit parser-generated constant-zero presence flags and duplicated feature/message columns. Preserve distinct values and fields not proven redundant.
- **Fixed shared schema:** Both participant CSVs use the same ordered **v21 schema with 1,579 columns**, including nine source-family availability fields. Empty observation cells remain empty; availability is `Yes`, blank, or `N/A` at the family level.
- **Integrity repairs:** Recovered inferable source paths and participant/scenario metadata; corrected timestamp epochs and terminal cast timestamps; sorted chronologically; regenerated collision-safe stable IDs; escaped NUL characters in CSV text. Final audit found no duplicate IDs, invalid timestamps, epoch mismatches, out-of-order events, or missing source paths.

## Recorded CSV Size Milestones

- **Historical v2:** **16,844,131,281 bytes (16.84 GB)** total across two participant CSVs.
- **v6:** **11,582,700,315 bytes (11.58 GB)** total.
- **v7:** **5,413,283,045 bytes (5.41 GB)** total, about **53.3% smaller than v6**.
- **v20:** **4,387,127,701 bytes (4.39 GB)** total; 1,915,927 source events before pairing, exported as 1,915,927 rows with 1,557 columns.
- **Current v21 CSV source of truth:** **4,781,110,163 bytes (4.78 GB)** total: user1025 **407,612,146 bytes**, 170,886 rows; user3025 **4,373,498,017 bytes**, 1,682,717 rows. This is about **71.6% smaller than v2**.
- **Why v21 is larger than v20:** Pairing removed **62,324 rows (3.25%)**, but the v21 schema added 22 source-specific event/provenance columns. Those columns made the combined CSV **393,982,462 bytes larger than v20** despite fewer rows. Pairing is a row reduction, not a guaranteed byte reduction.
- **Retained lossless event records:** The two participant JSONL files total **5,631,371,013 bytes (5.63 GB)**. They remain as detailed build/audit artifacts; the participant CSVs are the analysis source of truth. Current CSV plus JSONL event artifacts together occupy **10,412,481,176 bytes (10.41 GB)**.

- **Interpretation:** These figures describe different artifacts and stages, not a direct raw-to-output compression ratio. The raw folder size, historical CSV exports, current CSV source of truth, and retained JSONL evidence have different contents and should not be compared as if they were identical formats.
