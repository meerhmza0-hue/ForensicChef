/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

/**
 * The privacy guarantee. `connect-src 'none'` makes the browser refuse every
 * fetch/XHR/WebSocket/EventSource/beacon from this page and its workers, so parsed
 * log data has no way out. Everything else is limited to same-origin files.
 * Applied to production builds only: the Vite dev server needs a WebSocket for HMR.
 */
export const CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
  "object-src 'none'",
  "manifest-src 'self'",
].join('; ');

function csp(): Plugin {
  return {
    name: 'forensicchef-csp',
    apply: 'build',
    transformIndexHtml: (html) =>
      html.replace('<meta charset="UTF-8" />', `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`),
  };
}

export default defineConfig({
  // Relative paths so the build runs from any static host, a subfolder, or a USB stick.
  base: './',
  plugins: [svelte(), csp()],
  worker: { format: 'es' },
  build: { target: 'es2022', sourcemap: false, modulePreload: { polyfill: false } },
  // Same policy as a real HTTP header when using `npm run preview`.
  preview: { headers: { 'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' } },
  test: { include: ['tests/**/*.test.ts'] },
});
