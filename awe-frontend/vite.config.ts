import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  root: process.env.AWE_DESKTOP_VITE_ROOT || process.cwd(),
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 4000,
    strictPort: true,
    proxy: {
      '/api': { target: process.env.AWE_DESKTOP_BACKEND || 'http://127.0.0.1:8001', ws: true },
    },
  },
})
