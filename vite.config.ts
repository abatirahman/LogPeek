import { defineConfig } from 'vitest/config';
import type { Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const PRODUCTION_META_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; worker-src 'self'; connect-src 'none'; base-uri 'self'; form-action 'none';";

export function productionCspPlugin(): Plugin {
  return {
    name: 'logpeek-production-csp',
    transformIndexHtml: {
      order: 'post',
      handler(html, ctx) {
        if (ctx.server) return html;
        const metaTag = `    <meta http-equiv="Content-Security-Policy" content="${PRODUCTION_META_CSP}" />\n`;
        return html.replace('</head>', `${metaTag}  </head>`);
      },
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), productionCspPlugin()],
  test: {
    environment: 'node',
    include: ['src/**/*.test.{ts,tsx}'],
  },
});
