const assert = require('node:assert/strict')
const { test } = require('node:test')
const { createLatestRefreshScheduler } = require('../live_refresh.js')

class FakeTimers {
  now = 0
  tasks = []

  setTimeout(callback, delay) {
    const task = { callback, at: this.now + delay, cancelled: false }
    this.tasks.push(task)
    return task
  }

  clearTimeout(task) {
    task.cancelled = true
  }

  async advance(milliseconds) {
    this.now += milliseconds
    while (true) {
      const due = this.tasks.filter((task) => !task.cancelled && task.at <= this.now)
        .sort((left, right) => left.at - right.at)[0]
      if (!due) break
      due.cancelled = true
      due.callback()
      await Promise.resolve()
      await Promise.resolve()
    }
  }
}

test('rapid playback ticks coalesce to the latest playhead instead of starving refresh', async () => {
  const timers = new FakeTimers()
  const seen = []
  const scheduler = createLatestRefreshScheduler(async (epoch) => { seen.push(epoch) }, 250,
    timers.setTimeout.bind(timers), timers.clearTimeout.bind(timers))

  for (const epoch of [10, 10.25, 10.5, 10.75]) scheduler.schedule(epoch)
  await timers.advance(250)

  assert.deepEqual(seen, [10.75])
})

test('ticks arriving during a refresh schedule one follow-up using the newest playhead', async () => {
  const timers = new FakeTimers()
  const seen = []
  let finishFirst
  const scheduler = createLatestRefreshScheduler((epoch) => {
    seen.push(epoch)
    if (seen.length === 1) return new Promise((resolve) => { finishFirst = resolve })
  }, 250, timers.setTimeout.bind(timers), timers.clearTimeout.bind(timers))

  scheduler.schedule(20)
  await timers.advance(250)
  scheduler.schedule(20.25)
  scheduler.schedule(20.5)
  finishFirst()
  await Promise.resolve()
  await Promise.resolve()
  await timers.advance(250)

  assert.deepEqual(seen, [20, 20.5])
})
