/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest';
import indexHtml from '../../index.html?raw';
import vercelRaw from '../../vercel.json?raw';
import { productionCspPlugin } from '../../vite.config';

describe('Production CSP configuration', () => {
  it('keeps source index.html free of connect-src none so dev mode works', () => {
    expect(indexHtml).not.toContain("connect-src 'none'");
  });

  it('injects strict CSP with connect-src none and worker-src self in production build only', () => {
    const plugin = productionCspPlugin();
    const hook = plugin.transformIndexHtml as {
      order: string;
      handler: (html: string, ctx: { server?: unknown }) => string;
    };

    const rawHtml = '<html><head><title>LogPeek</title></head><body></body></html>';

    // Dev server active -> untouched
    const devHtml = hook.handler(rawHtml, { server: {} });
    expect(devHtml).not.toContain("connect-src 'none'");

    // Production build -> injected
    const prodHtml = hook.handler(rawHtml, {});
    expect(prodHtml).toContain('http-equiv="Content-Security-Policy"');
    expect(prodHtml).toContain("connect-src 'none'");
    expect(prodHtml).toContain("worker-src 'self'");
  });

  it('configures strict CSP headers in vercel.json', () => {
    const vercel = JSON.parse(vercelRaw) as {
      headers?: Array<{
        source: string;
        headers: Array<{ key: string; value: string }>;
      }>;
    };

    const cspHeader = vercel.headers
      ?.flatMap((h) => h.headers)
      .find((h) => h.key.toLowerCase() === 'content-security-policy');

    expect(cspHeader).toBeDefined();
    expect(cspHeader?.value).toContain("connect-src 'none'");
    expect(cspHeader?.value).toContain("worker-src 'self'");
    expect(cspHeader?.value).toContain("frame-ancestors 'none'");
  });
});
