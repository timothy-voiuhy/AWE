import { splitMessage } from './httpMessage'

export function requestContentLength(headers: Record<string, string>, body: string) {
  const result = { ...headers }, names = Object.keys(result).filter(name => name.toLowerCase() === 'content-length')
  if (Object.keys(result).some(name => name.toLowerCase() === 'transfer-encoding' && result[name].trim())) {
    names.forEach(name => { delete result[name] })
  } else if (names.length) {
    const name = names[0]
    names.forEach(key => { delete result[key] })
    result[name] = String(new TextEncoder().encode(body).length)
  }
  return result
}

export function syncRawContentLength(value: string) {
  const { head, separator, body } = splitMessage(value)
  if (!separator) return value
  const ending = head.includes('\r\n') ? '\r\n' : '\n'
  const lines = head.split(/\r?\n/), fields = lines.slice(1)
  const hasLength = fields.some(line => /^content-length[\t ]*:/i.test(line))
  const hasTransfer = fields.some(line => /^transfer-encoding[\t ]*:[\t ]*\S/i.test(line))
  const kept = lines.filter((line, index) => index === 0 || !/^content-length[\t ]*:/i.test(line))
  if (!hasTransfer && hasLength) {
    const original = fields.find(line => /^content-length[\t ]*:/i.test(line))
    const prefix = original?.match(/^content-length[\t ]*:[\t ]*/i)?.[0] || 'Content-Length: '
    const index = hasLength ? lines.findIndex(line => /^content-length[\t ]*:/i.test(line)) : kept.length
    kept.splice(index, 0, prefix + new TextEncoder().encode(body).length)
  }
  return kept.join(ending) + separator + body
}

export function parseRepeaterRequest<T extends { method: string; url: string; headers: Record<string, string>; body: string }>(raw: string, current: T): T {
  const { head, body } = splitMessage(raw), lines = head.split(/\r?\n/)
  const [method, path] = lines.shift()?.split(/\s+/) ?? []
  const headers: Record<string, string> = {}
  for (const line of lines) {
    const index = line.indexOf(':')
    if (index > 0) headers[line.slice(0, index).trim()] = line.slice(index + 1).trim()
  }
  const hostName = Object.keys(headers).find(name => name.toLowerCase() === 'host'), host = hostName ? headers[hostName] : ''
  if (hostName) delete headers[hostName]
  const base = current.url ? new URL(current.url).origin : host ? `https://${host}` : ''
  return { ...current, method: method || current.method, url: path && base ? new URL(path, base).toString() : current.url, headers: requestContentLength(headers, body), body }
}
