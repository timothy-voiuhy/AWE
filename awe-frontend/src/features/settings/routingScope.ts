export function dockerRoutingScope(image:string) {
  const input = image.trim(), parts = input.replace(/^(?:index\.)?docker\.io\//,'').split('/')
  if (!input.includes('@') && !parts.at(-1)!.includes(':')) parts[parts.length-1] += ':latest'
  if (parts.length === 1) parts.unshift('library')
  if (!/[.:]/.test(parts[0]) && parts[0] !== 'localhost') parts.unshift('docker.io')
  return 'docker:' + btoa(parts.join('/')).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
}
