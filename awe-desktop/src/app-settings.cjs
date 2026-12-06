const schema = require('./settings-schema.json')
const SETTINGS_KEY = 'awe-settings:v1'
function defaults() { return { version: 1, ...Object.fromEntries(Object.entries(schema).map(([section, fields]) => [section, Object.fromEntries(Object.entries(fields).map(([key, field]) => [key, Array.isArray(field.default) ? [...field.default] : field.default]))])) } }
function validateSettings(value, partial = false) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || value.version !== 1) throw Error('Unsupported settings file. Expected AWE preferences version 1.')
  if (Object.keys(value).some(key => key !== 'version' && !Object.hasOwn(schema, key))) throw Error('Unknown settings section.')
  const result = defaults()
  for (const [section, fields] of Object.entries(schema)) {
    const input = value[section]
    if (partial && input === undefined) continue
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(key => !Object.hasOwn(fields, key))) throw Error(`Invalid ${section} settings.`)
    for (const [key, field] of Object.entries(fields)) {
      const entry = input[key]
      if ((partial || field.optional) && entry === undefined) continue
      let valid = field.type === 'user-agent-list' ? Array.isArray(entry) && entry.length <= field.maxItems && entry.every(agent => typeof agent === 'string' && agent.length > 0 && agent.length <= field.maxLength && agent.trim() === agent && !/[\x00-\x1f\x7f]/.test(agent)) : field.type === 'boolean' ? typeof entry === 'boolean' : field.type === 'number' ? typeof entry === 'number' && Number.isFinite(entry) && entry >= field.min && entry <= field.max && (Math.abs((entry - field.min) / field.step - Math.round((entry - field.min) / field.step)) < 0.00001) : field.choices ? field.choices.some(([choice]) => entry === choice) : typeof entry === 'string' && entry.length <= field.maxLength && !/[\r\n\0]/.test(entry)
      if (valid && section === 'browser' && key === 'userAgent') valid = !/[\x00-\x1f\x7f]/.test(entry)
      if (valid && field.type === 'url' && entry !== 'about:blank') { try { const url = new URL(entry); valid = ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password } catch { valid = false } }
      if (valid && field.type === 'session') valid = /^[a-zA-Z0-9_-]{1,80}$/.test(entry)
      if (valid && field.type === 'path' && entry) valid = require('node:path').isAbsolute(entry)
      if (!valid) throw Error(`Invalid setting: ${field.label}.`)
      result[section][key] = field.type === 'user-agent-list' ? [...new Set(entry)] : entry
    }
  }
  return result
}
function readSettings(values) { try { return validateSettings(values?.[SETTINGS_KEY], true) } catch { return defaults() } }
function deniedPermission(settings, permission) {
  const browser = settings.browser
  if (browser.permissions === 'deny') return true
  const field = ({ media: 'mediaPermission', geolocation: 'locationPermission', notifications: 'notificationPermission', 'clipboard-read': 'clipboardPermission', 'clipboard-sanitized-write': 'clipboardPermission' })[permission]
  return field ? browser[field] === 'deny' : false
}
module.exports = { SETTINGS_KEY, defaults, validateSettings, readSettings, deniedPermission }
