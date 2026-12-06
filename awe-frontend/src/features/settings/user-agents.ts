import schema from '../../../../awe-desktop/src/settings-schema.json'

export function addUserAgents(existing: readonly string[], text: string) {
 const { maxItems, maxLength } = schema.browser.userAgents
 if (text.length > maxItems * (maxLength + 2)) throw Error('Paste a smaller collection of user agents.')
 const values = new Set(existing)
 let count = 0
 for (const [index, line] of text.split(/\r\n?|\n/).entries()) {
  const value = line.trim()
  if (!value) continue
  // eslint-disable-next-line no-control-regex -- Reject characters that cannot be sent in an HTTP header.
  if (value.length > maxLength || /[\x00-\x1f\x7f]/.test(value)) throw Error(`User agent on line ${index + 1} must contain at most ${maxLength} characters and no control characters.`)
  values.add(value); count++
  if (values.size > maxItems) throw Error(`The collection can hold up to ${maxItems.toLocaleString()} user agents.`)
 }
 if (!count) throw Error('Paste at least one user agent, one per line.')
 const added = values.size - existing.length
 return { values: [...values], added, duplicates: count - added }
}

export async function importUserAgents(existing: readonly string[], file: Pick<File, 'size'|'name'|'text'>) {
 if (file.size > 5 * 1024 * 1024) throw Error('Choose a user-agent file no larger than 5 MB.')
 let text = (await file.text()).replace(/^\uFEFF/, '')
 if (file.name.toLowerCase().endsWith('.json') || text.trimStart().startsWith('[')) {
  let data: unknown
  try { data = JSON.parse(text) } catch { throw Error('The user-agent JSON file is not valid JSON.') }
  if (!Array.isArray(data) || !data.every(value => typeof value === 'string')) throw Error('A user-agent JSON file must contain an array of strings.')
  // eslint-disable-next-line no-control-regex -- Embedded newlines must not become extra entries when importing JSON.
  if (data.some(value => /[\x00-\x1f\x7f]/.test(value))) throw Error('User agents in a JSON file must not contain control characters or embedded newlines.')
  text = data.join('\n')
 }
 return addUserAgents(existing, text)
}
