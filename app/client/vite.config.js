import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Dev: Vite runs inside server.js (middleware mode), so the UI and /app/* share one origin.
export default defineConfig({ plugins: [react()] });
