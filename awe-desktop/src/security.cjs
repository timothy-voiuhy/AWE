const { X509Certificate } = require('node:crypto')
const { isIP } = require('node:net')
function webURL(value) {
  const url = new URL(value)
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw Error('Use an HTTP or HTTPS URL without embedded credentials')
  return url.href
}
function addressURL(value) {
  if (typeof value !== 'string' || !value.trim()) throw Error('Enter a website address')
  const text = value.trim()
  const authority = text.split(/[/?#]/,1)[0]
  const hostWithPort = /^(?:\[[\da-f:.]+\]|[\p{L}\p{N}._-]+):\d+$/iu.test(authority)
  // Preserve explicit schemes for the normal navigation policy to validate.
  if (/^(?:https?|chrome-extension|about|javascript|data|file|blob):/i.test(text) || (/^[a-z][a-z\d+.-]*:/i.test(text) && !hostWithPort)) return text
  const address = text.startsWith('//') ? text.slice(2) : text
  const url = new URL(`https://${address}`)
  const hostname = url.hostname.replace(/^\[|\]$/g,'')
  const protocol = hostname === 'localhost' || hostname.endsWith('.localhost') || isIP(hostname) ? 'http' : 'https'
  return webURL(`${protocol}://${address}`)
}
function verifyProxyCertificate(request, pem) {
  try {
    const root = new X509Certificate(pem)
    let certificate = request.certificate
    const leaf = new X509Certificate(certificate.data)
    if (!(isIP(request.hostname) ? leaf.checkIP(request.hostname) : leaf.checkHost(request.hostname))) return false
    const seen = new Set()
    for (let depth = 0; depth < 8; depth++) {
      const current = new X509Certificate(certificate.data)
      if (Date.now() < Date.parse(current.validFrom) || Date.now() > Date.parse(current.validTo)) return false
      if (current.fingerprint256 === root.fingerprint256) return current.ca && current.verify(root.publicKey)
      if (current.verify(root.publicKey) && current.issuer === root.subject) return root.ca && Date.now() <= Date.parse(root.validTo) && Date.now() >= Date.parse(root.validFrom)
      if (!certificate.issuerCert || seen.has(current.fingerprint256)) return false
      seen.add(current.fingerprint256)
      const issuer = new X509Certificate(certificate.issuerCert.data)
      if (!issuer.ca || !current.verify(issuer.publicKey)) return false
      certificate = certificate.issuerCert
    }
  } catch { return false }
  return false
}
function ownedTab(tabs, project, id) {
  const row = tabs.get(id)
  if (!row || row.project_id !== project) throw Error('Browser tab not found in this project')
  return row
}
module.exports = { webURL, addressURL, verifyProxyCertificate, ownedTab }
