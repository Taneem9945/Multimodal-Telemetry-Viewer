# Multimodal Telemetry Viewer

A standalone, local prototype for pairing a participant's recording with event rows from the normalized Experiment 3 CSVs. The existing Watcher Agent is not modified or required.

## Start

From the Experiment 3 workspace root (`D:\Apps\Experiment 3 Data Cleaned`):

```powershell
python "multimodal_telemetry_viewer/server.py"
```

Open <http://127.0.0.1:8765>. Press `Ctrl+C` in the terminal to stop the server. The server binds only to loopback.

## Use

1. Choose dataset, participant, scenario/run, and recording.
2. Select **Build local index**. This streams the normalized CSV into a compact SQLite timestamp/summary index and reports row progress. Large runs, especially P050 user 3025, still require one full CSV read, but the cache stores row offsets rather than a second copy of event data. The source CSV is not modified.
3. When a colocated asciinema v2 cast is available, the app reads only its header timestamp and uses it as the suggested video start, matching SANN's cast-based anchor. The app applies that anchor when video metadata is ready; you can edit the UTC field and confirm to override it. Without a cast header, enter a verified ISO-8601 UTC recording start manually.
4. Play or seek the recording. The event feed follows the playhead and refreshes about every 0.7 seconds during playback; updates are coalesced so playback cannot starve refreshes. Selecting a timestamped row seeks the recording.
5. Use the feed categories and expand a row to inspect every populated field from that normalized CSV row. Select the untimed-row count to inspect records that cannot be located on the timeline.

The prototype uses a full `*_experiment3_events.csv` when available. If it is absent, it reads the numerically ordered `_partN.csv` files instead. It never combines a full file with its parts and ignores `.xlsx` copies.

## Data And Synchronization Notes

- Normalized CSVs under `outputs/` are the only event-data source. Raw recordings are discovered under the sibling Watcher Agent `data/` directory. The application does not parse raw logs/PCAPs or create events from video.
- The SQLite index under `cache/` is a disposable query aid. It stores timestamps, compact feed summaries, and byte offsets into normalized CSV rows. Full row details are read from the CSV on demand; the cache is excluded from version control.
- A video file's filesystem modified/created time is not assumed to be its session start. A colocated cast header is used as the anchor under the explicit assumption that terminal cast and video recording began together. The cast's event stream is never ingested by this viewer. If no cast header is available, a user-supplied UTC anchor is required. In either case, no synchronized state is claimed unless the recording and normalized CSV time ranges overlap.
- OGV conversion is a dataset-pipeline tool, not viewer code. Builds create H.264/AAC copies beside normalized participant outputs. To convert separately, run `python -m dataset_pipeline convert-video --ffmpeg "C:\path\to\ffmpeg.exe"` from the workspace root; this writes to `multimodal_telemetry_viewer/cache/converted-media/`. Both modes use the viewer's path-derived media IDs, skip existing non-empty copies, and never change raw videos.
- Rows without valid `timestamp_utc` are retained in the index and shown separately as untimed, not silently discarded.
- Video is served locally with HTTP byte-range support. Unsupported source codecs can use an MP4 copy under `cache/converted-media/<media-id>.mp4`; the cache copy takes precedence while the original recording remains unchanged.
- Zeek and Suricata coverage shows the normalized family-level availability codes: `0` absent, `1` original/raw, `2` generated.

## Tests

The viewer tests are isolated from the dataset-conversion suite. Run them from this folder
with a fresh basetemp path; the local `pytest.ini` collects only this app's `tests/`.
The basetemp is placed in Windows Temp to avoid permission issues and repository clutter.

```powershell
Push-Location "D:\Apps\Experiment 3 Data Cleaned\multimodal_telemetry_viewer"
$pytestTemp = Join-Path $env:TEMP ("session-review-pytest-" + [guid]::NewGuid().ToString("N"))
python -m pytest -q --basetemp $pytestTemp
node --test tests/test_live_refresh.js tests/test_utc_anchor.js
Pop-Location
```
