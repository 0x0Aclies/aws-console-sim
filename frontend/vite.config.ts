import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const backendUrl = process.env.SIM_BACKEND_URL || 'http://127.0.0.1:8000';
const backendWsUrl = backendUrl.replace(/^http/, 'ws');

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api/': {
        target: backendUrl,
        changeOrigin: true,
      },
      '/ws/': {
        target: backendWsUrl,
        ws: true,
      },
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          cloudscape: ['@cloudscape-design/components', '@cloudscape-design/global-styles'],
          xterm: ['@xterm/xterm', '@xterm/addon-fit'],
        },
      },
    },
  },
});
