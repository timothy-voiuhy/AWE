const fs=require('node:fs'),path=require('node:path'),{createHash}=require('node:crypto')
const directory=path.resolve(__dirname,'../release')
const lines=fs.readdirSync(directory).filter(name=>/\.(AppImage|deb|exe|dmg|zip)$/.test(name)).map(name=>`${createHash('sha256').update(fs.readFileSync(path.join(directory,name))).digest('hex')}  ${name}`)
fs.writeFileSync(path.join(directory,'SHA256SUMS.txt'),lines.join('\n')+'\n')
