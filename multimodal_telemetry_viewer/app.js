const byId = (id) => document.getElementById(id)
const state = { runs: [], run: null, media: null, index: null, group: 'all', anchor: null, dataOnly: false, events: [], commandEvents: [], commandTotal: 0, requestKey: '', castAnchorAppliedFor: '' }

const groupNames = { all: 'All', operator: 'Operator', host: 'Host', network: 'Network', sensor: 'Sensor/Telemetry', tools: 'Tool/Repository', other: 'Other' }
const eventRefreshScheduler = createLatestRefreshScheduler(fetchEvents)

async function api(path, options = {}) {
  const response = await fetch(path, options)
  const body = await response.json().catch(() => ({}))
  if (!response.ok && response.status !== 409) throw new Error(body.error || `Request failed (${response.status})`)
  return { response, body }
}

function formatUtc(epoch) {
  if (!Number.isFinite(Number(epoch))) return 'Timestamp unavailable'
  return new Date(Number(epoch) * 1000).toISOString().replace('T', ' ').replace('.000Z', 'Z')
}

function formatClock(seconds) {
  if (!Number.isFinite(seconds)) return '--:--'
  const whole = Math.max(0, Math.floor(seconds))
  return `${String(Math.floor(whole / 3600)).padStart(2, '0')}:${String(Math.floor((whole % 3600) / 60)).padStart(2, '0')}:${String(whole % 60).padStart(2, '0')}`
}

function option(label, value) {
  const element = document.createElement('option')
  element.value = value
  element.textContent = label
  return element
}

function clearSelect(select, label) {
  select.replaceChildren(option(label, ''))
}

async function loadCatalog(refresh = false) {
  byId('refresh-catalog').disabled = true
  byId('index-message').textContent = 'Discovering normalized event CSVs and participant recordings...'
  try {
    const { body } = await api(`/api/catalog${refresh ? '?refresh=1' : ''}`)
    state.runs = body
    const datasets = [...new Set(body.map((run) => run.dataset))].sort()
    const select = byId('dataset-select')
    clearSelect(select, datasets.length ? 'Choose dataset' : 'No normalized datasets found')
    datasets.forEach((dataset) => select.append(option(dataset, dataset)))
    clearSelect(byId('participant-select'), 'Choose participant')
    clearSelect(byId('run-select'), 'Choose scenario / run')
    clearSelect(byId('media-select'), 'Choose recording')
    byId('participant-select').disabled = true
    byId('run-select').disabled = true
    byId('media-select').disabled = true
    byId('index-title').textContent = datasets.length ? 'Choose a normalized run' : 'No normalized event CSVs found'
    byId('index-message').textContent = datasets.length
      ? 'Events are read only from normalized CSVs under Experiment 3 Data Cleaned/outputs.'
      : 'Build the normalized CSV outputs first. This prototype does not read raw logs or PCAPs.'
  } catch (error) {
    byId('index-title').textContent = 'Dataset discovery failed'
    byId('index-message').textContent = error.message
  } finally {
    byId('refresh-catalog').disabled = false
  }
}

function updateParticipants() {
  const dataset = byId('dataset-select').value
  const participants = [...new Set(state.runs.filter((run) => run.dataset === dataset).map((run) => run.participant))].sort()
  const select = byId('participant-select')
  clearSelect(select, participants.length ? 'Choose participant' : 'No participants')
  participants.forEach((participant) => select.append(option(participant, participant)))
  select.disabled = !participants.length
  clearSelect(byId('run-select'), 'Choose scenario / run')
  clearSelect(byId('media-select'), 'Choose recording')
  byId('run-select').disabled = true
  byId('media-select').disabled = true
  state.run = null
  state.media = null
  hideReview()
}

function updateRuns() {
  const dataset = byId('dataset-select').value
  const participant = byId('participant-select').value
  const runs = state.runs.filter((run) => run.dataset === dataset && run.participant === participant)
  const select = byId('run-select')
  clearSelect(select, runs.length ? 'Choose scenario / run' : 'No normalized runs')
  runs.forEach((run) => select.append(option(run.label, run.id)))
  select.disabled = !runs.length
  clearSelect(byId('media-select'), 'Choose recording')
  byId('media-select').disabled = true
  state.run = null
  state.media = null
  hideReview()
}

function updateMedia() {
  state.run = state.runs.find((run) => run.id === byId('run-select').value) || null
  state.media = null
  const select = byId('media-select')
  const media = state.run?.media || []
  clearSelect(select, media.length ? 'Choose recording' : 'No recording found for this participant')
  media.forEach((item) => {
    const playbackNote = item.browser_copy_available ? ' - MP4 playback copy ready' : ''
    select.append(option(`${item.relative_path} (${humanBytes(item.size_bytes)}${playbackNote})`, item.id))
  })
  select.disabled = !media.length
  byId('index-title').textContent = state.run ? `${state.run.dataset} / ${state.run.participant}` : 'Choose a normalized run'
  byId('index-message').textContent = state.run
    ? `Input: ${state.run.csv_files.join(', ')}. The event index is a local cache derived from these CSV file(s).`
    : 'Choose a normalized run to inspect its CSV and recordings.'
  byId('build-index').disabled = !state.run
  hideReview()
  if (state.run) refreshIndexStatus()
}

function humanBytes(size) {
  if (!Number.isFinite(size)) return 'unknown size'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let value = size, unit = 0
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1 }
  return `${value.toFixed(unit ? 1 : 0)} ${units[unit]}`
}

function hideReview() {
  eventRefreshScheduler.cancel()
  byId('review-layout').classList.add('hidden')
  byId('video').pause()
  byId('video').removeAttribute('src')
  byId('video').load()
  byId('video-empty').classList.remove('hidden')
  byId('index-progress').textContent = ''
  byId('build-index').textContent = 'Build local index'
  byId('build-index').disabled = !state.run
  state.index = null
  state.anchor = null
  state.dataOnly = false
  state.media = null
  state.castAnchorAppliedFor = ''
  state.requestKey = ''
  state.commandEvents = []
  state.commandTotal = 0
  byId('terminal-command-count').textContent = '0 commands'
  byId('terminal-command-status').textContent = 'Waiting for a synchronized playhead.'
  byId('terminal-command-search').value = ''
  byId('terminal-command-source').value = 'all'
  byId('copy-terminal-commands').disabled = true
  byId('terminal-command-list').replaceChildren(makeEmpty('Select a run and synchronize the timeline to view terminal commands.'))
}

async function refreshIndexStatus() {
  if (!state.run) return
  try {
    const { body } = await api(`/api/index/status?run_id=${encodeURIComponent(state.run.id)}`)
    state.index = body
    if (body.state === 'indexing') {
      byId('build-index').disabled = true
      byId('build-index').textContent = 'Indexing...'
      byId('index-progress').textContent = `${Number(body.rows_indexed || 0).toLocaleString()} rows indexed`
      byId('index-title').textContent = 'Building local index'
      byId('index-message').textContent = 'This one-time pass reads the selected normalized CSV(s), compresses populated fields, and leaves the source CSV untouched.'
      window.setTimeout(refreshIndexStatus, 1500)
      return
    }
    if (body.state === 'ready') {
      byId('index-title').textContent = 'Local index ready'
      byId('index-message').textContent = `${Number(body.event_count).toLocaleString()} normalized rows indexed; ${Number(body.untimed_count).toLocaleString()} have no usable timestamp and will stay outside the synchronized timeline.`
      byId('index-progress').textContent = `${Number(body.event_count).toLocaleString()} rows`
      byId('build-index').textContent = 'Rebuild index'
      byId('build-index').disabled = false
      renderAvailability(body)
      if (state.run && (!state.run.media.length || state.media)) showReview()
      return
    }
    byId('build-index').disabled = false
    byId('build-index').textContent = 'Build local index'
    byId('index-progress').textContent = body.state === 'error' ? 'Index failed' : ''
    byId('index-title').textContent = body.state === 'error' ? 'Index could not be built' : 'Ready to index normalized data'
    byId('index-message').textContent = body.error || `CSV input size: ${state.run.csv_files.join(', ')}`
  } catch (error) {
    byId('index-title').textContent = 'Index status unavailable'
    byId('index-message').textContent = error.message
  }
}

function availabilityLabel(value) {
  const code = Number(value || 0)
  return code === 2 ? ['Generated data present', 'generated'] : code === 1 ? ['Raw data present', 'available'] : ['Absent', 'absent']
}

function renderAvailability(index) {
  const [zeek, zeekClass] = availabilityLabel(index.zeek_availability)
  const [suricata, suricataClass] = availabilityLabel(index.suricata_availability)
  byId('zeek-status').textContent = zeek
  byId('zeek-status').className = zeekClass
  byId('suricata-status').textContent = suricata
  byId('suricata-status').className = suricataClass
  byId('untimed-count').textContent = Number(index.untimed_count || 0).toLocaleString()
  byId('untimed-count').className = Number(index.untimed_count || 0) ? 'generated' : 'available'
}

async function startIndex() {
  if (!state.run) return
  byId('build-index').disabled = true
  byId('index-title').textContent = 'Starting index build'
  try {
    await api(`/api/index?run_id=${encodeURIComponent(state.run.id)}`, { method: 'POST' })
    await refreshIndexStatus()
  } catch (error) {
    byId('build-index').disabled = false
    byId('index-title').textContent = 'Index could not be started'
    byId('index-message').textContent = error.message
  }
}

function showReview() {
  if (!state.run || state.index?.state !== 'ready') return
  byId('review-layout').classList.remove('hidden')
  const video = byId('video')
  state.dataOnly = !state.media
  if (state.media) {
    byId('video-title').textContent = state.media.browser_copy_available
      ? `${state.media.name} - MP4 playback copy`
      : state.media.name
    byId('video-empty').textContent = 'Loading recording metadata...'
    byId('video-empty').classList.remove('hidden')
    video.classList.remove('hidden')
    video.controls = true
    video.src = state.media.url
    video.load()
    byId('anchor-row').classList.remove('hidden')
    byId('anchor-help').textContent = state.media.anchor_timestamp
      ? `Cast header time is available from ${state.media.anchor_source_file}. This assumes the video and cast began together; edit the UTC value to override.`
      : 'No colocated terminal-cast timestamp was found. Enter a verified ISO-8601 UTC recording start; filesystem time is not treated as the session start.'
    byId('anchor-input').disabled = false
    byId('confirm-anchor').disabled = false
    byId('anchor-input').value = state.media.anchor_timestamp || localStorage.getItem(`session-review-anchor:${state.run.id}:${state.media.id}`) || ''
    state.anchor = null
    setSyncStatus('Not synchronized', 'Video can play without an anchor; the event feed will remain unsynchronized.', '')
    byId('timeline-seek').disabled = true
    byId('feed-status').textContent = 'Confirm the verified recording start time to align normalized event timestamps.'
    byId('events-list').replaceChildren(makeEmpty('Events will appear here after you confirm a UTC time anchor.'))
    tryApplyCastAnchor()
  } else {
    byId('video-title').textContent = 'No recording for this run'
    video.pause()
    video.removeAttribute('src')
    video.controls = false
    video.classList.add('hidden')
    video.load()
    byId('video-empty').textContent = 'No participant recording was found. You can still browse normalized events by UTC timestamp.'
    byId('video-empty').classList.remove('hidden')
    byId('anchor-row').classList.add('hidden')
    byId('anchor-help').textContent = ''
    byId('anchor-input').value = ''
    state.anchor = null
    setSyncStatus('Data-only review', 'The timeline uses normalized CSV timestamps; no video is available for this run.', 'ready')
    byId('timeline-seek').disabled = !Number.isFinite(state.index.min_epoch) || !Number.isFinite(state.index.max_epoch)
    byId('timeline-start').textContent = state.index.min_epoch == null ? 'No timestamps' : formatUtc(state.index.min_epoch)
    byId('timeline-end').textContent = state.index.max_epoch == null ? 'No timestamps' : formatUtc(state.index.max_epoch)
    byId('timeline-label').textContent = 'Normalized CSV time range'
    byId('feed-status').textContent = 'Use the timeline to browse normalized rows by UTC time.'
    if (Number.isFinite(state.index.min_epoch) && Number.isFinite(state.index.max_epoch)) {
      byId('timeline-seek').value = '0'
      fetchDensity()
      updatePlayhead()
    } else {
      byId('events-list').replaceChildren(makeEmpty('No timestamped rows. Use the untimed-row control to inspect remaining records.'))
    }
  }
}

function setSyncStatus(label, message, stateClass) {
  byId('sync-badge').textContent = label
  byId('sync-badge').className = `badge ${stateClass}`.trim()
  byId('sync-message').textContent = message
  byId('sync-message').className = `sync-message ${stateClass}`.trim()
}

function confirmAnchor() {
  if (!state.run || !state.media || state.index?.state !== 'ready') return
  const value = byId('anchor-input').value.trim()
  const parsedAnchor = parseUtcAnchor(value)
  if (parsedAnchor == null) {
    setSyncStatus('Invalid UTC time', 'Use a real ISO-8601 UTC timestamp ending in Z or +00:00, for example 2025-07-22T14:00:00Z.', 'warn')
    return
  }
  const epoch = parsedAnchor / 1000
  const duration = byId('video').duration
  if (!Number.isFinite(duration) || duration <= 0) {
    setSyncStatus('Video not ready', 'Wait until video metadata loads, then confirm the start time.', 'warn')
    return
  }
  const start = Number(state.index.min_epoch)
  const end = Number(state.index.max_epoch)
  const castAnchored = value === state.media.anchor_timestamp && Boolean(state.media.anchor_source_file)
  if (!Number.isFinite(start) || !Number.isFinite(end) || epoch > end || epoch + duration < start) {
    state.anchor = null
    const videoRange = `${formatUtc(epoch)} to ${formatUtc(epoch + duration)}`
    const eventRange = `${formatUtc(start)} to ${formatUtc(end)}`
    const sourceNote = castAnchored ? ` Cast source: ${state.media.anchor_source_file}.` : ''
    setSyncStatus(castAnchored ? 'Cast time, no overlap' : 'Valid time, no overlap', `The UTC value is valid, but the recording spans ${videoRange} and normalized events span ${eventRange}. Verify the recording start; no synchronization is claimed.${sourceNote}`, 'warn')
    return
  }
  state.anchor = epoch
  localStorage.setItem(`session-review-anchor:${state.run.id}:${state.media.id}`, value)
  setSyncStatus(castAnchored ? 'Cast-anchored sync' : 'UTC anchor confirmed',
    castAnchored
      ? `Aligned from ${state.media.anchor_source_file}; this assumes the terminal cast and video started together.`
      : 'The selected video time is now aligned to the normalized CSV using your confirmed UTC start time.', 'ready')
  byId('timeline-seek').disabled = false
  byId('timeline-start').textContent = formatClock(0)
  byId('timeline-end').textContent = formatClock(duration)
  byId('timeline-label').textContent = `${new Date(epoch * 1000).toISOString()} UTC start`
  fetchDensity()
  updatePlayhead()
}

function tryApplyCastAnchor() {
  if (!state.media?.anchor_timestamp || state.castAnchorAppliedFor === state.media.id) return
  const video = byId('video')
  if (!Number.isFinite(video.duration) || video.duration <= 0) return
  byId('anchor-input').value = state.media.anchor_timestamp
  confirmAnchor()
  state.castAnchorAppliedFor = state.media.id
}

function makeEmpty(message) {
  const element = document.createElement('div')
  element.className = 'empty-feed'
  element.textContent = message
  return element
}

function summaryText(event) {
  const fields = ['event_summary', 'summary', 'command', 'typed_text', 'terminal_text', 'zeek_dns_query', 'suricata_dns_query', 'zeek_http_uri', 'suricata_http_url', 'suricata_alert_signature', 'host_syslog_message']
  for (const key of fields) if (event[key]) return event[key]
  return 'No concise description field is populated; expand the normalized row to inspect its values.'
}

function factPairs(event) {
  const labels = [
    ['user', 'user'], ['source_host', 'host'], ['application', 'app'], ['window_title', 'window'],
    ['src_ip', 'src'], ['dest_ip', 'dst'], ['dest_port', 'port'], ['protocol', 'protocol'],
    ['zeek_conn_service', 'service'], ['suricata_alert_severity', 'severity'],
    ['suricata_alert_signature_id', 'signature'], ['zeek_uid', 'uid'], ['community_id', 'community'],
  ]
  return labels.filter(([key]) => event[key]).slice(0, 5).map(([key, label]) => [label, event[key]])
}

function appendEventCard(container, event, untimed = false) {
  const card = document.createElement('article')
  card.className = 'event-card'
  card.dataset.rowId = String(event.row_id)
  card.tabIndex = 0
  const top = document.createElement('div')
  top.className = 'event-topline'
  const timestamp = document.createElement('span')
  timestamp.className = 'event-time'
  timestamp.textContent = event.timestamp_utc ? formatUtc(event.epoch) : 'No timestamp'
  const source = document.createElement('span')
  source.className = 'event-source'
  source.textContent = event.source_type || 'source unavailable'
  top.append(timestamp, source)
  const type = document.createElement('div')
  type.className = 'event-type'
  type.textContent = event.event_type || 'event type unavailable'
  const summary = document.createElement('p')
  summary.className = 'event-summary'
  summary.textContent = summaryText(event)
  const facts = document.createElement('div')
  facts.className = 'event-facts'
  for (const [name, value] of factPairs(event)) {
    const chip = document.createElement('span')
    chip.className = 'fact-chip'
    chip.textContent = `${name}: ${value}`
    chip.title = `${name}: ${value}`
    facts.append(chip)
  }
  const details = document.createElement('details')
  details.className = 'event-details'
  const detailToggle = document.createElement('summary')
  detailToggle.textContent = 'Inspect all populated normalized fields'
  const detailBody = document.createElement('dl')
  detailBody.className = 'field-table'
  details.append(detailToggle, detailBody)
  details.addEventListener('toggle', async () => {
    if (!details.open || details.dataset.loaded) return
    try {
      const { body } = await api(`/api/event?run_id=${encodeURIComponent(state.run.id)}&row_id=${event.row_id}`)
      for (const [key, value] of Object.entries(body)) {
        const term = document.createElement('dt')
        term.textContent = key
        const description = document.createElement('dd')
        description.textContent = typeof value === 'string' ? value : JSON.stringify(value)
        const row = document.createElement('div')
        row.className = 'field-row'
        row.append(term, description)
        detailBody.append(row)
      }
      details.dataset.loaded = '1'
    } catch (error) {
      detailBody.textContent = error.message
    }
  })
  card.addEventListener('click', (eventClick) => {
    if (eventClick.target.closest('details')) return
    if (!untimed && state.dataOnly && event.epoch != null && Number.isFinite(Number(event.epoch))) {
      const span = Number(state.index.max_epoch) - Number(state.index.min_epoch)
      if (span > 0) {
        byId('timeline-seek').value = String(Math.round((Number(event.epoch) - Number(state.index.min_epoch)) / span * 1000))
        updatePlayhead()
      }
      return
    }
    if (!untimed && state.anchor != null && event.epoch != null && Number.isFinite(Number(event.epoch))) {
      const offset = Number(event.epoch) - state.anchor
      const video = byId('video')
      if (offset >= 0 && offset <= video.duration) {
        video.currentTime = offset
        video.play().catch(() => {})
      } else {
        setSyncStatus('Outside recording', 'This event is outside the selected recording duration; the CSV row remains available for inspection.', 'warn')
      }
    }
  })
  card.addEventListener('keydown', (keyEvent) => {
    if ((keyEvent.key === 'Enter' || keyEvent.key === ' ') && !keyEvent.target.closest('details')) {
      keyEvent.preventDefault()
      card.click()
    }
  })
  card.append(top, type, summary, facts, details)
  container.append(card)
}

function syncEventCards(list, events) {
  const scrollTop = list.scrollTop
  const followLatest = list.scrollTop + list.clientHeight >= list.scrollHeight - 40
  const existing = new Map([...list.querySelectorAll('.event-card')].map((card) => [card.dataset.rowId, card]))
  const wanted = new Set(events.map((event) => String(event.row_id)))
  for (const child of [...list.children]) {
    if (!child.classList.contains('event-card') || !wanted.has(child.dataset.rowId)) child.remove()
  }
  if (!events.length) {
    list.append(makeEmpty(`No ${groupNames[state.group] || ''} normalized rows in this time range.`))
    return
  }
  for (const event of events) {
    const card = existing.get(String(event.row_id))
    if (card) list.append(card)
    else appendEventCard(list, event)
  }
  list.scrollTop = followLatest ? list.scrollHeight : scrollTop
}

function displayTerminalCommand(value) {
  const input = String(value || '').replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '').replace(/\r\n?/g, '\n')
  const output = []
  for (const character of input) {
    if (character === '\b' || character === '\x7f') output.pop()
    else if (character === '\n' || character === '\t' || character >= ' ') output.push(character)
  }
  return output.join('').trim()
}

function commandFilterText(event) {
  return [event.command, event.user, event.username, event.working_dir, event.application, event.window_title,
    event.event_id, event.source_file, event.source_row, event.source_type].filter(Boolean).join(' ').toLowerCase()
}

function visibleTerminalCommands() {
  const query = byId('terminal-command-search').value.trim().toLowerCase()
  const source = byId('terminal-command-source').value
  return state.commandEvents.filter((event) => {
    if (source !== 'all' && event.source_type !== source) return false
    return !query || commandFilterText(event).includes(query)
  })
}

function syncTerminalCommandCards(events, total) {
  state.commandEvents = events
  state.commandTotal = Number(total || 0)
  const list = byId('terminal-command-list')
  const visible = visibleTerminalCommands()
  const truncated = state.commandTotal > events.length
  const label = `${state.commandTotal.toLocaleString()} command${state.commandTotal === 1 ? '' : 's'}${truncated ? ` (${events.length} loaded)` : ''}`
  byId('terminal-command-count').textContent = label
  byId('copy-terminal-commands').disabled = visible.length === 0
  byId('terminal-command-status').textContent = truncated
    ? `Showing ${visible.length} of ${events.length} loaded commands in the current time window; narrow the window or search to review the loaded evidence.`
    : `Showing ${visible.length} of ${events.length} commands in the current time window.`
  const scrollTop = list.scrollTop
  const followLatest = list.scrollTop + list.clientHeight >= list.scrollHeight - 40
  const existing = new Map([...list.querySelectorAll('.terminal-command-card')].map((card) => [card.dataset.rowId, card]))
  const wanted = new Set(visible.map((event) => String(event.row_id)))
  for (const child of [...list.children]) {
    if (!child.classList.contains('terminal-command-card') || !wanted.has(child.dataset.rowId)) child.remove()
  }
  if (!visible.length) {
    const hasData = events.length > 0
    list.replaceChildren(makeEmpty(hasData ? 'No commands match these filters. Clear the search or choose All sources.' : 'No submitted terminal commands were recorded in this time window.'))
    return
  }
  for (const event of visible) {
    let card = existing.get(String(event.row_id))
    if (!card) {
      card = document.createElement('article')
      card.className = 'terminal-command-card'
      card.dataset.rowId = String(event.row_id)
      card.dataset.commandText = String(event.command || '')
      const heading = document.createElement('div')
      heading.className = 'terminal-command-heading'
      const timestamp = document.createElement('time')
      timestamp.dateTime = event.timestamp_utc || ''
      timestamp.textContent = formatUtc(event.epoch)
      const source = document.createElement('span')
      source.className = `terminal-command-source source-${event.source_type === 'uat' ? 'uat' : 'terminal'}`
      source.textContent = event.source_type === 'uat' ? 'UAT submitted input' : 'Terminal recording'
      heading.append(timestamp, source)
      const copy = document.createElement('button')
      copy.type = 'button'
      copy.className = 'command-copy-button'
      copy.textContent = 'Copy command'
      copy.setAttribute('aria-label', 'Copy reconstructed command')
      heading.append(copy)
      const command = document.createElement('pre')
      command.className = 'terminal-command-value'
      command.textContent = displayTerminalCommand(event.command)
      card.append(heading, command)
      const contextValues = []
      if (event.user || event.username) contextValues.push(`User: ${event.user || event.username}`)
      if (event.working_dir) contextValues.push(`Working directory: ${event.working_dir}`)
      if (event.application) contextValues.push(`Application: ${event.application}`)
      if (event.window_title) contextValues.push(`Window: ${event.window_title}`)
      if (contextValues.length) {
        const context = document.createElement('p')
        context.className = 'terminal-command-context'
        context.textContent = contextValues.join('  ·  ')
        card.append(context)
      }
      const provenance = document.createElement('div')
      provenance.className = 'terminal-command-provenance'
      const rowReference = event.source_file
        ? `${event.source_file}${event.source_row ? ` : row ${event.source_row}` : ''}`
        : `Indexed row ${event.row_id}`
      provenance.textContent = `${event.event_id || `Indexed row ${event.row_id}`}  ·  ${rowReference}`
      card.append(provenance)
      if (event.command_truncated) {
        const note = document.createElement('p')
        note.className = 'command-truncation-note'
        note.textContent = 'Command preview is limited to 8,192 characters; inspect the normalized row for the complete value.'
        card.append(note)
      }
    }
    list.append(card)
  }
  list.scrollTop = followLatest ? list.scrollHeight : scrollTop
}

function refreshCommandFilters() {
  syncTerminalCommandCards(state.commandEvents, state.commandTotal)
}

async function copyText(text, successMessage) {
  try {
    await navigator.clipboard.writeText(text)
    byId('terminal-command-status').textContent = successMessage
  } catch {
    byId('terminal-command-status').textContent = 'Clipboard access was blocked by the browser. Select and copy the command text directly.'
  }
}

byId('terminal-command-search').addEventListener('input', refreshCommandFilters)
byId('terminal-command-source').addEventListener('change', refreshCommandFilters)
byId('terminal-command-list').addEventListener('click', (event) => {
  const button = event.target.closest('.command-copy-button')
  if (!button) return
  const card = button.closest('.terminal-command-card')
  if (card) copyText(displayTerminalCommand(card.dataset.commandText), 'Reconstructed command copied.')
})
byId('copy-terminal-commands').addEventListener('click', () => {
  const commands = visibleTerminalCommands().map((event) => displayTerminalCommand(event.command)).filter(Boolean)
  if (commands.length) copyText(commands.join('\n'), `${commands.length} visible commands copied, one per line.`)
})

async function fetchEvents(epoch) {
  if (!state.run || state.index?.state !== 'ready' || (state.anchor == null && !state.dataOnly)) return
  const radius = Number(byId('radius-select').value)
  const start = epoch - radius
  const end = epoch + radius
  const key = `${state.run.id}:${start.toFixed(2)}:${end.toFixed(2)}:${state.group}`
  if (key === state.requestKey) return
  state.requestKey = key
  byId('feed-status').textContent = `Reading ${groupNames[state.group] || 'All'} normalized rows around ${formatUtc(epoch)}...`
  try {
    const runId = state.run.id
    const query = new URLSearchParams({ run_id: runId, start: String(start), end: String(end), group: state.group, limit: '500' })
    const commandQuery = new URLSearchParams({ run_id: runId, start: String(start), end: String(end), kind: 'terminal_commands', limit: '500' })
    const [{ body }, { body: commandBody }] = await Promise.all([
      api(`/api/events?${query}`),
      api(`/api/events?${commandQuery}`),
    ])
    if (state.run?.id !== runId) return
    state.events = body.events
    const list = byId('events-list')
    syncEventCards(list, body.events)
    syncTerminalCommandCards(commandBody.events, commandBody.total_in_window)
    byId('event-count').textContent = `${body.events.length} of ${Number(body.total_in_window).toLocaleString()} normalized rows${body.total_in_window > body.events.length ? ' (showing first 500)' : ''}`
    const mode = state.dataOnly ? 'Timeline' : byId('video').paused ? 'Paused' : 'Live'
    byId('feed-status').classList.toggle('is-live', mode === 'Live')
    byId('feed-status').textContent = `${mode}: showing ±${radius}s around ${formatUtc(epoch)}. Rows are not merged by this viewer.`
  } catch (error) {
    byId('feed-status').textContent = error.message
  }
}

function scheduleEventRefresh(epoch) {
  eventRefreshScheduler.schedule(epoch)
}

function updatePlayhead() {
  if (state.dataOnly && Number.isFinite(state.index?.min_epoch) && Number.isFinite(state.index?.max_epoch)) {
    const ratio = Number(byId('timeline-seek').value) / 1000
    const epoch = state.index.min_epoch + (state.index.max_epoch - state.index.min_epoch) * ratio
    byId('playhead-label').textContent = formatUtc(epoch)
    scheduleEventRefresh(epoch)
    return
  }
  const video = byId('video')
  const duration = video.duration
  if (!Number.isFinite(duration) || duration <= 0) return
  const offset = video.currentTime || 0
  byId('timeline-seek').value = String(Math.round(offset / duration * 1000))
  byId('playhead-label').textContent = state.anchor == null ? formatClock(offset) : formatUtc(state.anchor + offset)
  byId('timeline-start').textContent = formatClock(0)
  byId('timeline-end').textContent = formatClock(duration)
  if (state.anchor != null) scheduleEventRefresh(state.anchor + offset)
}

async function fetchDensity() {
  if (!state.run || (state.anchor == null && !state.dataOnly)) return
  const start = state.dataOnly ? Number(state.index.min_epoch) : state.anchor
  const end = state.dataOnly ? Number(state.index.max_epoch) : state.anchor + byId('video').duration
  if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) return
  try {
    const query = new URLSearchParams({ run_id: state.run.id, start: String(start), end: String(end), buckets: '900' })
    const { body } = await api(`/api/density?${query}`)
    drawDensity(body.buckets)
  } catch (error) {
    byId('timeline-label').textContent = error.message
  }
}

function drawDensity(buckets) {
  const canvas = byId('density-canvas')
  const rect = canvas.getBoundingClientRect()
  const ratio = window.devicePixelRatio || 1
  canvas.width = Math.max(1, Math.floor(rect.width * ratio))
  canvas.height = Math.max(1, Math.floor(rect.height * ratio))
  const context = canvas.getContext('2d')
  context.scale(ratio, ratio)
  context.clearRect(0, 0, rect.width, rect.height)
  const max = Math.max(1, ...buckets)
  const bar = rect.width / buckets.length
  buckets.forEach((value, index) => {
    if (!value) return
    const height = Math.max(2, (value / max) * (rect.height - 8))
    context.fillStyle = `rgba(101, 223, 189, ${0.22 + 0.72 * value / max})`
    context.fillRect(index * bar, rect.height - height, Math.max(1, bar - 1), height)
  })
}

async function showUntimed() {
  if (!state.run || state.index?.state !== 'ready') return
  const panel = byId('untimed-panel')
  panel.classList.remove('hidden')
  const list = byId('untimed-events')
  list.replaceChildren()
  const { body } = await api(`/api/untimed?run_id=${encodeURIComponent(state.run.id)}&offset=0&limit=100`)
  byId('untimed-count').textContent = Number(body.untimed_count).toLocaleString()
  byId('untimed-count').className = body.untimed_count ? 'generated' : 'available'
  if (!body.events.length) list.append(makeEmpty('Every indexed row has a usable timestamp.'))
  else body.events.forEach((item) => appendEventCard(list, item, true))
  if (body.untimed_count > body.events.length) {
    const note = document.createElement('p')
    note.className = 'muted'
    note.textContent = `Showing the first ${body.events.length} of ${Number(body.untimed_count).toLocaleString()} untimed rows.`
    list.append(note)
  }
}

byId('dataset-select').addEventListener('change', updateParticipants)
byId('participant-select').addEventListener('change', updateRuns)
byId('run-select').addEventListener('change', updateMedia)
byId('media-select').addEventListener('change', () => {
  state.media = state.run?.media.find((item) => item.id === byId('media-select').value) || null
  state.anchor = null
  state.castAnchorAppliedFor = ''
  if (state.index?.state === 'ready') showReview()
})
byId('refresh-catalog').addEventListener('click', () => loadCatalog(true))
byId('build-index').addEventListener('click', startIndex)
byId('confirm-anchor').addEventListener('click', confirmAnchor)
byId('radius-select').addEventListener('change', () => {
  state.requestKey = ''
  if (state.anchor != null) updatePlayhead()
})
byId('timeline-seek').addEventListener('input', (event) => {
  const video = byId('video')
  if (state.dataOnly) updatePlayhead()
  else if (Number.isFinite(video.duration)) video.currentTime = Number(event.target.value) / 1000 * video.duration
})
byId('video').addEventListener('loadedmetadata', () => {
  byId('video-empty').classList.add('hidden')
  tryApplyCastAnchor()
  if (state.anchor != null) fetchDensity()
})
byId('video').addEventListener('timeupdate', updatePlayhead)
byId('video').addEventListener('error', () => {
  byId('video-empty').textContent = 'This browser could not decode the recording. Create an MP4 playback copy; the original video and normalized event data remain unchanged.'
  byId('video-empty').classList.remove('hidden')
  setSyncStatus('Playback format unsupported', 'Use a browser-compatible MP4 playback copy, then refresh the recording list.', 'warn')
})
byId('close-untimed').addEventListener('click', () => byId('untimed-panel').classList.add('hidden'))
byId('untimed-open').addEventListener('click', showUntimed)
document.querySelectorAll('.group-tab').forEach((button) => button.addEventListener('click', () => {
  document.querySelectorAll('.group-tab').forEach((item) => {
    const selected = item === button
    item.classList.toggle('active', selected)
    item.setAttribute('aria-selected', String(selected))
  })
  state.group = button.dataset.group
  state.requestKey = ''
  if (state.anchor != null || state.dataOnly) updatePlayhead()
}))
window.addEventListener('resize', () => { if (state.anchor != null || state.dataOnly) fetchDensity() })

loadCatalog()
