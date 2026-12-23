import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import {defineConfig} from 'vite';

export default defineConfig(() => {
  const allowedHosts = new Set<string>();
  if (process.env.APP_URL) {
    try {
      allowedHosts.add(new URL(process.env.APP_URL).hostname);
    } catch {
      // Ignore malformed APP_URL
    }
  }

  return {
    plugins: [react(), tailwindcss()],
    resolve: {
      alias: {
        '@': path.resolve(import.meta.dirname, '.'),
      },
    },
    ...(allowedHosts.size > 0 ? { server: { allowedHosts: Array.from(allowedHosts) } } : {}),
  };
});
