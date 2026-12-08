(function (root) {
  function parseUtcAnchor(value) {
    const text = String(value ?? '').trim()
    const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:Z|\+00:00)$/i.exec(text)
    if (!match) return null

    const parts = match.slice(1, 7).map(Number)
    const [year, month, day, hour, minute, second] = parts
    const milliseconds = Date.parse(text)
    if (!Number.isFinite(milliseconds)) return null
    const parsed = new Date(milliseconds)
    if (parsed.getUTCFullYear() !== year || parsed.getUTCMonth() + 1 !== month ||
        parsed.getUTCDate() !== day || parsed.getUTCHours() !== hour ||
        parsed.getUTCMinutes() !== minute || parsed.getUTCSeconds() !== second) return null
    return milliseconds
  }

  root.parseUtcAnchor = parseUtcAnchor
  if (typeof module !== 'undefined' && module.exports) module.exports = { parseUtcAnchor }
})(globalThis)
