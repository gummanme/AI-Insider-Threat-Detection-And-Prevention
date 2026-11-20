import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// https://vitejs.dev/config/
export default defineConfig(({ mode }) => {
  // Load env vars from .env / .env.local so we can use them in the config.
  // This is needed because import.meta.env is not available in vite.config.ts.
  const env = loadEnv(mode, process.cwd(), '')

  // Proxy target:
  //   - Local dev (no Docker):  http://localhost:8000  (set via VITE_PROXY_TARGET in .env)
  //   - Docker Compose:         http://backend:8000    (override in .env when using Docker)
  const proxyTarget = env.VITE_PROXY_TARGET || 'http://localhost:8000'

  return {
    plugins: [react()],
    server: {
      host: '0.0.0.0',
      port: 5173,
      watch: {
        usePolling: true, // Required for hot-reload in Docker bind-mounts on Windows/Mac
      },
      proxy: {
        '/api': {
          target: proxyTarget,
          changeOrigin: true,
          ws: true, // SOC console live feed (/api/v1/soc/ws)
        },
        // SOC console page and its backend health probe
        '^/soc($|/|\\?)': { target: proxyTarget, changeOrigin: true },
        '/health': { target: proxyTarget, changeOrigin: true },
      },
    },
  }
})
