(options) => {
  const visible = element => { const rect = element.getBoundingClientRect(); const style = getComputedStyle(element); return rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none' }
  const label = element => element.getAttribute('aria-label') || (element.labels ? [...element.labels].map(item => item.innerText).join(' ') : '') || element.getAttribute('placeholder') || element.innerText || element.getAttribute('title') || ''
  if (options.action === 'snapshot') {
    const prefix = options.prefix
    const nodes = [...document.querySelectorAll('a,button,input,textarea,select,[role],[contenteditable=true]')].filter(visible).slice(0, 200).map((element, index) => {
      const ref = `${prefix}-${index}`
      element.setAttribute('data-awe-agent-ref', ref)
      return { ref, tag: element.tagName.toLowerCase(), role: element.getAttribute('role'), name: label(element).trim().slice(0, 300), type: element.getAttribute('type'), href: element.tagName === 'A' ? element.href : undefined, disabled: Boolean(element.disabled) }
    })
    return { url: location.href, title: document.title, text: (document.body?.innerText || '').slice(0, options.max_text || 30000), nodes, ready_state: document.readyState }
  }
  if (options.action === 'scroll') { window.scrollBy(options.x || 0, options.y || 0); return { x: scrollX, y: scrollY } }
  let elements
  if (options.ref) elements = [...document.querySelectorAll('[data-awe-agent-ref]')].filter(element => element.getAttribute('data-awe-agent-ref') === options.ref)
  else if (options.selector) elements = [...document.querySelectorAll(options.selector)]
  else elements = [...document.querySelectorAll('a,button,input,textarea,select,[role],[contenteditable=true]')].filter(element => label(element).trim() === options.name)
  elements = elements.filter(visible)
  if (elements.length !== 1) throw Error(elements.length ? 'Target is ambiguous; use a snapshot reference or a more specific selector' : 'Target not found; refresh the page snapshot')
  const element = elements[0]
  if (element.disabled) throw Error('Target is disabled')
  element.scrollIntoView({ block: 'center', inline: 'center' })
  element.focus()
  if (options.action === 'fill') {
    if (element.isContentEditable) element.textContent = options.value
    else {
      const prototype = element.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype
      const setter = Object.getOwnPropertyDescriptor(prototype, 'value')?.set
      if (!setter) throw Error('Target is not a text field')
      setter.call(element, options.value)
    }
    element.dispatchEvent(new Event('input', { bubbles: true }))
    element.dispatchEvent(new Event('change', { bubbles: true }))
  } else if (options.action === 'select') {
    if (element.tagName !== 'SELECT') throw Error('Target is not a select field')
    if (![...element.options].some(option => option.value === options.value)) throw Error('Select option not found')
    element.value = options.value
    element.dispatchEvent(new Event('input', { bubbles: true })); element.dispatchEvent(new Event('change', { bubbles: true }))
  } else if (options.action === 'check' || options.action === 'uncheck') {
    if (!['checkbox', 'radio'].includes(element.type)) throw Error('Target is not a checkbox or radio')
    if (element.checked !== (options.action === 'check')) element.click()
  }
  const rect = element.getBoundingClientRect()
  return { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2, url: location.href }
}
