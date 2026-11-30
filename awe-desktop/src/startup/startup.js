const progress = document.querySelector('.progress')
const fill = document.querySelector('.fill')
let previous = 0
let lastStage = 0
window.aweStartup.subscribe(status => {
  const value = Math.max(previous, Math.min(100, Math.round(Number(status.progress) || 0)))
  previous = value
  const stage = status.error ? lastStage : status.stage
  lastStage = stage
  fill.style.strokeDashoffset = String(100 - value)
  document.querySelector('#percentage').replaceChildren(document.createTextNode(String(value)), Object.assign(document.createElement('span'), { className: 'percent', textContent: '%' }))
  progress.setAttribute('aria-valuenow', String(value))
  progress.setAttribute('aria-valuetext', status.label)
  document.querySelector('#status-label').textContent = status.label
  document.querySelector('#status-detail').textContent = status.detail
  document.querySelector('#step-count').textContent = status.error ? 'STARTUP PAUSED' : `STEP ${stage + 1} OF 6`
  document.body.classList.toggle('failed', Boolean(status.error))
  document.querySelector('#footer-label').textContent = status.error ? 'You can retry when you’re ready' : value === 100 ? 'Everything is ready. Let’s begin.' : 'Preparing your local workspace'
  for (const step of document.querySelectorAll('[data-stage]')) {
    const index = Number(step.dataset.stage)
    const done = index < stage || value === 100
    step.classList.toggle('done', done)
    step.querySelector('.step-mark').textContent = done ? '✓' : String(index + 1)
    if (index === stage && value < 100) step.setAttribute('aria-current', 'step')
    else step.removeAttribute('aria-current')
  }
})
