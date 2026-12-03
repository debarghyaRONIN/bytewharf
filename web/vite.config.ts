import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// In development the UI runs on Vite's server and forwards API and Git calls to the Go server.
const backend = process.env.BYTEWHARF_BACKEND ?? 'http://127.0.0.1:3200'

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    proxy: { '/api': backend, '/git': backend },
  },
  build: { outDir: 'dist', emptyOutDir: true },
})
