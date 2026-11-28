import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig(({ command }) => ({
  // built dashboard is served by the gateway at /_soc/ui/
  base: command === 'build' ? '/_soc/ui/' : '/',
  plugins: [react(), tailwindcss()],
  server: { port: 5173, strictPort: true },
}))
