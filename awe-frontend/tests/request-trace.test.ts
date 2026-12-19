import { describe, expect, it } from 'vitest'
import { requestMatches, requestReports, requestText, type RequestRecord } from '../src/features/operations/requestTrace'

const record: RequestRecord = {
  id: 'target-1/request-1', target_id: 'target-1', probe_id: 'baseline', purpose: 'baseline',
  method: 'POST', http_version: '1.1', url: 'https://lab.test/ordinary', status: 403,
  request_header_names: ['Host', 'X-Custom'], request_body_sha256: 'body-hash',
  request_trace: { request_line: 'POST /ordinary HTTP/1.1',
    headers: [['Host', 'lab.test'], ['X-Custom', '[redacted]']], body_bytes: 11,
    state: 'sent', started_at: '2026-12-19T10:00:00Z', redacted: true },
}

describe('request trace presentation', () => {
  it('uses aggregate reports without duplicating their per-target records', () => {
    const names = ['step-one/403-bypass-report.json', 'step-one/targets/one/403-bypass-report.json',
      'step-two/403-bypass-report.json', 'step-two/targets/two/403-bypass-report.json', 'other.json']
    const artifacts = names.map((name, id) => ({ id: String(id), name, size: 1, mime_type: 'application/json', sha256: 'hash' }))
    expect(requestReports(artifacts).map(item => item.name)).toEqual([names[0], names[2]])
    expect(requestReports([...artifacts, { ...artifacts[0], id: 'root', name: '403-bypass-report.json' }]).map(item => item.id)).toEqual(['root'])
    expect(requestReports([artifacts[1]]).map(item => item.name)).toEqual([names[1]])
  })

  it('renders the recorded request in order with explicit body omission', () => {
    expect(requestText(record)).toBe('POST /ordinary HTTP/1.1\r\nHost: lab.test\r\nX-Custom: [redacted]\r\n\r\n[11 body bytes omitted]')
    expect(requestText({ ...record, request_trace: undefined })).toContain('predates request tracing')
  })

  it('searches request metadata and failures without case sensitivity', () => {
    for (const query of [' POST ', '403', 'ordinary', 'target-1', 'baseline', 'sent']) expect(requestMatches(record, query)).toBe(true)
    expect(requestMatches({ ...record, error: 'HTTP transport failed' }, 'FAILED')).toBe(true)
    expect(requestMatches(record, 'missing')).toBe(false)
  })
})
