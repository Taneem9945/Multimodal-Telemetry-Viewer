const assert = require('node:assert/strict')
const { test } = require('node:test')
const { parseUtcAnchor } = require('../utc.js')

test('accepts the UTC timestamp shown in the review screenshot', () => {
  assert.equal(parseUtcAnchor('2025-07-22T14:00:00Z'), Date.parse('2025-07-22T14:00:00Z'))
})

test('accepts fractional UTC seconds and explicit zero offset', () => {
  assert.equal(parseUtcAnchor('2025-07-22T14:00:00.123456Z'), Date.parse('2025-07-22T14:00:00.123Z'))
  assert.equal(parseUtcAnchor('2025-07-22T14:00:00+00:00'), Date.parse('2025-07-22T14:00:00Z'))
})

test('rejects non-UTC, malformed, and impossible dates', () => {
  for (const value of ['2025-07-22T14:00:00', '2025-07-22T14:00:00-07:00', '2025-02-30T14:00:00Z', 'not-a-time']) {
    assert.equal(parseUtcAnchor(value), null, value)
  }
})
