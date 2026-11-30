/** Lossless JSON structure: numeric lexemes are never coerced to JS numbers. */
export type JsonNode = { kind: 'object'; entries: Array<[string, JsonNode]> } | { kind: 'array'; items: JsonNode[] } | { kind: 'scalar'; raw: string }
export interface FieldChange { path: string; kind: 'added' | 'removed' | 'changed'; left?: string; right?: string }
export function parseJson(source: string): JsonNode {
  JSON.parse(source)
  const tokens = source.match(/"(?:[^"\\]|\\.)*"|true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}[\],:]/g) || []
  let cursor = 0
  function parse(depth: number): JsonNode {
    if (depth > 128) throw Error('JSON nesting exceeds 128 levels. Use Text mode for a raw comparison.')
    const token = tokens[cursor++]
    if (token === '{') {
      const entries: Array<[string, JsonNode]> = [], names = new Set<string>()
      while (tokens[cursor] !== '}') {
        const name = JSON.parse(tokens[cursor++]) as string
        if (names.has(name)) throw Error(`Duplicate JSON key ${JSON.stringify(name)}. Use Text mode to preserve its meaning.`)
        names.add(name); cursor++; entries.push([name, parse(depth + 1)])
        if (tokens[cursor] === ',') cursor++
      }
      cursor++; return { kind: 'object', entries }
    }
    if (token === '[') {
      const items: JsonNode[] = []
      while (tokens[cursor] !== ']') { items.push(parse(depth + 1)); if (tokens[cursor] === ',') cursor++ }
      cursor++; return { kind: 'array', items }
    }
    return { kind: 'scalar', raw: token.startsWith('"') ? JSON.stringify(JSON.parse(token)) : token }
  }
  return parse(0)
}
export function pointerToken(value: string): string { return value.replace(/~/g, '~0').replace(/\//g, '~1') }
export function ignoredPointer(path: string, patterns: string[]): boolean {
  const tokens = path.split('/').slice(1)
  return patterns.some(pattern => { const parts = pattern.split('/').slice(1); return parts.length <= tokens.length && parts.every((part, index) => part === '*' || part === tokens[index]) })
}
export function validatePointers(text: string): string[] {
  const patterns = text.split('\n').map(value => value.trim()).filter(Boolean)
  if (patterns.length > 100 || patterns.some(pattern => !pattern.startsWith('/') || pattern.length > 2048 || /~(?![01])/g.test(pattern))) throw Error('Use up to 100 JSON Pointer paths, one per line (for example /meta/time or /items/*/nonce).')
  return patterns
}
export function renderJson(node: JsonNode, sorted = true, patterns: string[] = [], path = '', depth = 0): string {
  const parts: string[] = []; let length = 0
  function push(value: string) { length += value.length; if (length > 16 * 1048576) throw Error('Formatted JSON exceeds 16 MiB. Use Text mode.'); parts.push(value) }
  function write(value: JsonNode, target: string, level: number) {
    if (value.kind === 'scalar') { push(value.raw); return }
    const entries: Array<[string, JsonNode]> = value.kind === 'object' ? (sorted ? [...value.entries].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0) : value.entries).filter(([key]) => !ignoredPointer(`${target}/${pointerToken(key)}`, patterns)) : value.items.map((item, index) => [String(index), item])
    push(value.kind === 'object' ? '{' : '[')
    for (let index = 0; index < entries.length; index++) {
      const [key, child] = entries[index], next = `${target}/${pointerToken(key)}`
      push((index ? ',\n' : '\n') + '  '.repeat(level + 1))
      if (value.kind === 'object') push(JSON.stringify(key) + ': ')
      if (ignoredPointer(next, patterns)) push('"[ignored]"'); else write(child, next, level + 1)
    }
    if (entries.length) push('\n' + '  '.repeat(level))
    push(value.kind === 'object' ? '}' : ']')
  }
  write(node, path, depth); return parts.join('')
}
export function compareJson(left: JsonNode, right: JsonNode, patterns: string[] = [], path = '', changes: FieldChange[] = []): FieldChange[] {
  if (path && ignoredPointer(path, patterns)) return changes
  if (changes.length >= 10000) throw Error('More than 10,000 structural changes. Narrow the comparison or use Text mode.')
  if (left.kind === 'object' && right.kind === 'object') {
    const a = new Map(left.entries), b = new Map(right.entries)
    for (const key of [...new Set([...a.keys(), ...b.keys()])].sort()) {
      if (changes.length >= 10000) throw Error('More than 10,000 structural changes. Narrow the comparison.')
      const target = `${path}/${pointerToken(key)}`
      if (ignoredPointer(target, patterns)) continue
      if (!a.has(key)) changes.push({ path: target, kind: 'added', right: renderJson(b.get(key)!) })
      else if (!b.has(key)) changes.push({ path: target, kind: 'removed', left: renderJson(a.get(key)!) })
      else compareJson(a.get(key)!, b.get(key)!, patterns, target, changes)
    }
  } else if (left.kind === 'array' && right.kind === 'array') {
    for (let index = 0; index < Math.max(left.items.length, right.items.length); index++) {
      if (changes.length >= 10000) throw Error('More than 10,000 structural changes. Narrow the comparison.')
      const target = `${path}/${index}`
      if (ignoredPointer(target, patterns)) continue
      if (index >= left.items.length) changes.push({ path: target, kind: 'added', right: renderJson(right.items[index]) })
      else if (index >= right.items.length) changes.push({ path: target, kind: 'removed', left: renderJson(left.items[index]) })
      else compareJson(left.items[index], right.items[index], patterns, target, changes)
    }
  } else if (renderJson(left) !== renderJson(right)) changes.push({ path, kind: 'changed', left: renderJson(left), right: renderJson(right) })
  return changes
}
