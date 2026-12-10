import { defineConfig, searchForWorkspaceRoot } from 'vite'
import react from '@vitejs/plugin-react'
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

export default defineConfig({
  root: process.env.AWE_DESKTOP_VITE_ROOT || process.cwd(),
  plugins: [react(), {
    name: 'awe-local-model-assets',
    configResolved() {
      const base = new URL('./node_modules/@excalidraw/excalidraw/', import.meta.url)
      const version = JSON.parse(readFileSync(new URL('package.json', base), 'utf8')).version
      const destination = fileURLToPath(new URL('./public/vendor/excalidraw/', import.meta.url))
      const marker = destination + '/version.txt'
      if (!existsSync(marker) || readFileSync(marker, 'utf8') !== version) {
        mkdirSync(destination, { recursive: true })
        cpSync(fileURLToPath(new URL('dist/prod/fonts', base)), destination + '/fonts', { recursive: true })
        writeFileSync(marker, version)
      }
    },
  }],
  server: {
    fs: { allow: [searchForWorkspaceRoot(fileURLToPath(new URL('.', import.meta.url))), fileURLToPath(new URL('../awe-desktop/src/settings-schema.json', import.meta.url))] },
    host: '0.0.0.0',
    port: 4000,
    strictPort: true,
    proxy: {
      '/api': { target: process.env.AWE_DESKTOP_BACKEND || 'http://127.0.0.1:33153', ws: true },
    },
  },
})
