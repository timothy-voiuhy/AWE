const { spawn } = require('node:child_process')
const binary = process.env.AWE_PACKAGED_BINARY
if (!binary) throw Error('Set AWE_PACKAGED_BINARY to an installed/unpacked AWE executable; this is a manual packaging validation step.')
const child = spawn(binary, [], { stdio: 'inherit', env: process.env })
child.on('exit', code => { process.exitCode = code || 0 })
