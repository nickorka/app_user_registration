import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

// Proxy keeps API calls same-origin so the HttpOnly cookies just work, even when the
// API server runs on another computer (set API_TARGET in client/.env).
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const allowedHosts = (env.ALLOWED_HOSTS ?? '').split(',').map((h) => h.trim()).filter(Boolean);
  return {
    plugins: [react()],
    server: {
      host: env.CLIENT_HOST || 'localhost',
      port: Number(env.CLIENT_PORT || 5173),
      strictPort: true,
      allowedHosts: allowedHosts.length ? allowedHosts : undefined,
      proxy: {
        '/api': {
          target: env.API_TARGET || 'http://localhost:3001',
          // Keep the browser's Host header; send X-Forwarded-For so the server sees the real client IP.
          changeOrigin: false,
          xfwd: true,
        },
      },
    },
  };
});
