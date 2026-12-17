// Interpret user input here; browser APIs still receive and validate URLs.
export function browserAddress(value: string): string {
  const text = value.trim()
  if (!text) throw new Error('Enter a web address or search query.')
  const search = () => `https://www.google.com/search?${new URLSearchParams({ q: text })}`
  const explicitWeb = /^https?:/i.test(text)
  const internal = /^(?:about:blank|chrome-extension:\/\/[^\s]+)$/i.test(text)
  if (internal) return text
  if (/^(?:javascript|data|file|blob|chrome|ftp|mailto|view-source|about):/i.test(text)) throw new Error('Use an HTTP or HTTPS web address.')
  if (!explicitWeb && /\s/.test(text)) return search()
  let url: URL
  try { url = new URL(explicitWeb ? text : `https://${text.replace(/^\/\//, '')}`) }
  catch {
    if (explicitWeb) throw new Error('Enter a valid web address.')
    return search()
  }
  if (url.username || url.password) throw new Error('Use a web address without embedded credentials.')
  if (explicitWeb) return url.href
  const host = url.hostname
  const local = host === 'localhost' || host.endsWith('.localhost') || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith('[')
  // Bare words are searches. Explicit ports and paths also support intranet hosts.
  if (!local && !host.includes('.') && !url.port && !/^[^/?#]+\//.test(text)) return search()
  if (local) return new URL(`http://${text.replace(/^\/\//, '')}`).href
  return url.href
}
