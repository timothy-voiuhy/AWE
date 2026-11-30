// Explicit manual distribution command. Development never imports this file.
const {execFileSync}=require('node:child_process'),path=require('node:path')
const root=path.resolve(__dirname,'..'),npm=process.platform==='win32'?'npm.cmd':'npm'
execFileSync(npm,['run','build'],{cwd:root,stdio:'inherit',shell:process.platform==='win32'})
execFileSync(process.execPath,[path.join(__dirname,'stage.cjs')],{stdio:'inherit'})
execFileSync(process.execPath,[require.resolve('electron-builder/cli.js'),'--publish','never',...process.argv.slice(2)],{cwd:root,stdio:'inherit'})
execFileSync(process.execPath,[path.join(__dirname,'checksums.cjs')],{stdio:'inherit'})
