(function (root) {
  function createLatestRefreshScheduler(refresh, delayMs = 700, setTimer = setTimeout, clearTimer = clearTimeout) {
    let timer = null
    let pending
    let hasPending = false
    let running = false

    function schedule(value) {
      pending = value
      hasPending = true
      if (timer !== null || running) return
      timer = setTimer(() => {
        timer = null
        if (!hasPending) return
        const latest = pending
        hasPending = false
        running = true
        Promise.resolve().then(() => refresh(latest)).finally(() => {
          running = false
          if (hasPending) schedule(pending)
        })
      }, delayMs)
    }

    function cancel() {
      if (timer !== null) clearTimer(timer)
      timer = null
      pending = undefined
      hasPending = false
    }

    return { schedule, cancel }
  }

  if (typeof module !== 'undefined' && module.exports) module.exports = { createLatestRefreshScheduler }
  if (root) root.createLatestRefreshScheduler = createLatestRefreshScheduler
})(typeof window === 'undefined' ? globalThis : window)
