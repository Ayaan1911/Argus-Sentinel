import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig(({ mode }) => {
  // The API key must never reach the browser. Vite inlines every VITE_*
  // variable (in dev, the whole import.meta.env object goes into any module
  // that reads it), so a key in a VITE_* variable is a key in the page.
  // Older setups wrote VITE_API_KEY into frontend/.env: refuse to start.
  const exposed = loadEnv(mode, process.cwd(), 'VITE_')
  if (exposed.VITE_API_KEY || process.env.VITE_API_KEY) {
    throw new Error('VITE_API_KEY is set (frontend/.env or environment). It would be shipped to every '
      + 'browser. Delete frontend/.env (no longer used) and rotate API_KEY in .env; the dev server '
      + 'now adds the key server-side.')
  }

  return {
    plugins: [react()],
    server: {
      host: '0.0.0.0',
      port: 5173,
      // Self-hosted: the browser calls same-origin /api, and this server-side
      // proxy adds X-API-Key from its runtime environment (API_KEY, not a
      // VITE_* variable), so the key exists only in this Node process.
      proxy: {
        '/api': {
          target: process.env.API_PROXY_TARGET || 'http://localhost:8000',
          headers: { 'X-API-Key': process.env.API_KEY || '' },
        },
      },
    },
    test: {
      environment: 'jsdom',
      globals: true,
    },
  }
})
