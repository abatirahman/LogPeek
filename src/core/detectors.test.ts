import { describe, expect, it } from 'vitest';
import type { LogEntry } from '../types/log';
import { detect } from './detectors';

function makeEntry(overrides: Partial<LogEntry> = {}): LogEntry {
  return {
    line: 1,
    ip: '203.0.113.10',
    time: Date.UTC(2025, 9, 10, 12, 0, 0),
    method: 'GET',
    path: '/',
    status: 200,
    bytes: 100,
    referer: '-',
    userAgent: 'Mozilla/5.0',
    raw: 'raw',
    ...overrides,
  };
}

describe('detect - brute-force (T1110)', () => {
  it('triggers on 10 POSTs to a login path within 5 minutes even with status 200', () => {
    const base = Date.UTC(2025, 9, 10, 12, 0, 0);
    const entries: LogEntry[] = Array.from({ length: 10 }, (_, i) =>
      makeEntry({
        line: i + 1,
        time: base + i * 20_000,
        method: 'POST',
        path: '/login',
        status: 200,
      }),
    );

    const findings = detect(entries);
    const bf = findings.find((f) => f.rule === 'brute-force');
    expect(bf).toBeDefined();
    expect(bf?.mitre).toBe('T1110');
    expect(bf?.ip).toBe('203.0.113.10');
    expect(bf?.count).toBe(10);
  });

  it('does not trigger on 9 POSTs to /login or 10 POSTs spread over > 5 minutes', () => {
    const base = Date.UTC(2025, 9, 10, 12, 0, 0);
    const nineEntries = Array.from({ length: 9 }, (_, i) =>
      makeEntry({ line: i + 1, time: base + i * 1000, method: 'POST', path: '/api/auth', status: 200 }),
    );
    expect(detect(nineEntries).some((f) => f.rule === 'brute-force')).toBe(false);

    const spreadEntries = Array.from({ length: 10 }, (_, i) =>
      makeEntry({ line: i + 1, time: base + i * 60_000, method: 'POST', path: '/admin/login', status: 200 }),
    );
    expect(detect(spreadEntries).some((f) => f.rule === 'brute-force')).toBe(false);
  });

  it('triggers on 10 responses of 401/403 within 5 minutes even with out-of-order timestamps', () => {
    const base = Date.UTC(2025, 9, 10, 12, 0, 0);
    const entries = Array.from({ length: 10 }, (_, i) =>
      makeEntry({
        line: i + 1,
        time: base + (9 - i) * 15_000, // reverse order
        method: 'GET',
        path: '/dashboard',
        status: i % 2 === 0 ? 401 : 403,
      }),
    );

    const findings = detect(entries);
    const bf = findings.find((f) => f.rule === 'brute-force');
    expect(bf).toBeDefined();
    expect(bf?.firstSeen).toBe(base);
    expect(bf?.lastSeen).toBe(base + 9 * 15_000);
  });

  it('decodes percent-encoded login paths before matching', () => {
    const base = Date.UTC(2025, 9, 10, 12, 0, 0);
    const entries = Array.from({ length: 10 }, (_, i) =>
      makeEntry({
        line: i + 1,
        time: base + i * 1000,
        method: 'POST',
        path: '/%6cogin?next=/home',
        status: 200,
      }),
    );
    expect(detect(entries).some((f) => f.rule === 'brute-force')).toBe(true);
  });
});

describe('detect - sensitive-path (T1595)', () => {
  it('assigns low severity to a single GET /wp-login.php', () => {
    const entries = [makeEntry({ method: 'GET', path: '/wp-login.php', status: 200 })];
    const findings = detect(entries);
    const sp = findings.find((f) => f.rule === 'sensitive-path');
    expect(sp).toBeDefined();
    expect(sp?.mitre).toBe('T1595');
    expect(sp?.severity).toBe('low');
    expect(sp?.count).toBe(1);
  });

  it('assigns high severity to a 2xx response on /.env or /.git/', () => {
    const envFindings = detect([makeEntry({ path: '/.env', status: 200 })]);
    expect(envFindings.find((f) => f.rule === 'sensitive-path')?.severity).toBe('high');

    const gitFindings = detect([makeEntry({ path: '/.git/config', status: 200 })]);
    expect(gitFindings.find((f) => f.rule === 'sensitive-path')?.severity).toBe('high');
  });

  it('detects /phpmyadmin and URL-encoded path traversal without throwing on invalid encoding', () => {
    const entries = [
      makeEntry({ line: 1, path: '/phpmyadmin/index.php', status: 404 }),
      makeEntry({ line: 2, path: '/static/%2e%2e/%2e%2e/etc/passwd', status: 400 }),
      makeEntry({ line: 3, path: '/%2e%2e%2f%ff', status: 400 }),
    ];
    const findings = detect(entries);
    const sp = findings.find((f) => f.rule === 'sensitive-path');
    expect(sp).toBeDefined();
    expect(sp?.count).toBe(3);
    expect(sp?.severity).toBe('medium');
  });
});

describe('detect - scanner (T1595)', () => {
  it('triggers on scanner User-Agents (case-insensitive)', () => {
    const uas = ['sqlmap/1.7.2', 'Mozilla/5.0 (Nikto)', 'nuclei - Open-source', 'Nmap Scripting Engine', 'masscan/1.3'];
    uas.forEach((ua, idx) => {
      const findings = detect([makeEntry({ ip: `203.0.113.${idx + 1}`, userAgent: ua })]);
      const sc = findings.find((f) => f.rule === 'scanner');
      expect(sc).toBeDefined();
      expect(sc?.mitre).toBe('T1595');
    });
  });

  it('triggers on >= 30 404 responses from one IP within 1 minute (handling out-of-order)', () => {
    const base = Date.UTC(2025, 9, 10, 12, 0, 0);
    const entries = Array.from({ length: 30 }, (_, i) =>
      makeEntry({
        line: i + 1,
        time: base + (29 - i) * 1500,
        path: `/missing-${i}`,
        status: 404,
      }),
    );

    const findings = detect(entries);
    const sc = findings.find((f) => f.rule === 'scanner');
    expect(sc).toBeDefined();
    expect(sc?.count).toBe(30);
  });

  it('does not trigger on 29 404 responses within 1 minute', () => {
    const base = Date.UTC(2025, 9, 10, 12, 0, 0);
    const entries = Array.from({ length: 29 }, (_, i) =>
      makeEntry({ line: i + 1, time: base + i * 1000, path: `/missing-${i}`, status: 404 }),
    );
    expect(detect(entries).some((f) => f.rule === 'scanner')).toBe(false);
  });
});
