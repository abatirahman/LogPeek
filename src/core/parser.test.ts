import { describe, expect, it } from 'vitest';
import { parseLine, safeDecodeURIComponent } from './parser';

describe('safeDecodeURIComponent', () => {
  it('decodes valid percent-encoded strings', () => {
    expect(safeDecodeURIComponent('/%2e%2e/%2e%2e/etc/passwd')).toBe('/../../etc/passwd');
  });

  it('does not throw on invalid percent-encoding and decodes ASCII escapes in failing runs', () => {
    expect(() => safeDecodeURIComponent('/%E0%A4%A')).not.toThrow();
    expect(() => safeDecodeURIComponent('/%ZZ/test%2')).not.toThrow();
    expect(safeDecodeURIComponent('/%ZZ/test%2')).toBe('/%ZZ/test%2');
    expect(safeDecodeURIComponent('/%2e%2e%2f%ff')).toBe('/../%ff');
  });
});

describe('parseLine', () => {
  it('parses a standard Nginx/Apache combined log line (IPv4)', () => {
    const raw =
      '203.0.113.10 - frank [10/Oct/2025:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.1" 200 2326 "http://www.example.com/start.html" "Mozilla/5.0 (X11; Linux x86_64)"';
    const entry = parseLine(raw, 1);
    expect(entry).not.toBeNull();
    expect(entry).toEqual({
      line: 1,
      ip: '203.0.113.10',
      time: Date.UTC(2025, 9, 10, 20, 55, 36),
      method: 'GET',
      path: '/apache_pb.gif',
      status: 200,
      bytes: 2326,
      referer: 'http://www.example.com/start.html',
      userAgent: 'Mozilla/5.0 (X11; Linux x86_64)',
      raw,
    });
  });

  it('parses IPv6 addresses and "-" bytes', () => {
    const raw =
      '2001:db8::42 - - [10/Oct/2025:13:55:36 +0000] "POST /login HTTP/2.0" 401 - "-" "curl/8.5.0"';
    const entry = parseLine(raw, 12);
    expect(entry).not.toBeNull();
    expect(entry?.ip).toBe('2001:db8::42');
    expect(entry?.bytes).toBe(0);
    expect(entry?.method).toBe('POST');
    expect(entry?.path).toBe('/login');
    expect(entry?.status).toBe(401);
    expect(entry?.referer).toBe('-');
    expect(entry?.userAgent).toBe('curl/8.5.0');
  });

  it('normalizes different timezone offsets to UTC epoch ms', () => {
    const utcLine =
      '198.51.100.1 - - [10/Oct/2025:12:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "UA"';
    const plus7Line =
      '198.51.100.1 - - [10/Oct/2025:19:00:00 +0700] "GET / HTTP/1.1" 200 100 "-" "UA"';
    const minus5Line =
      '198.51.100.1 - - [10/Oct/2025:07:00:00 -0500] "GET / HTTP/1.1" 200 100 "-" "UA"';

    const t1 = parseLine(utcLine, 1)?.time;
    const t2 = parseLine(plus7Line, 2)?.time;
    const t3 = parseLine(minus5Line, 3)?.time;

    expect(t1).toBe(Date.UTC(2025, 9, 10, 12, 0, 0));
    expect(t2).toBe(t1);
    expect(t3).toBe(t1);
  });

  it('handles escaped quotes inside userAgent or referer', () => {
    const raw =
      '203.0.113.5 - - [10/Oct/2025:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0 \\"quoted\\""';
    const entry = parseLine(raw, 4);
    expect(entry).not.toBeNull();
    expect(entry?.userAgent).toBe('Mozilla/5.0 \\"quoted\\"');
  });

  it('returns null for malformed lines, empty lines, or invalid IPs', () => {
    expect(parseLine('', 1)).toBeNull();
    expect(parseLine('   ', 2)).toBeNull();
    expect(parseLine('not a log line at all', 3)).toBeNull();
    expect(
      parseLine(
        '999.999.999.999 - - [10/Oct/2025:13:55:36 +0000] "GET / HTTP/1.1" 200 100 "-" "UA"',
        4,
      ),
    ).toBeNull();
    expect(
      parseLine(
        '203.0.113.1 - - [99/Bad/2025:13:55:36 +0000] "GET / HTTP/1.1" 200 100 "-" "UA"',
        5,
      ),
    ).toBeNull();
  });

  it('handles request lines with invalid percent-encoding without throwing', () => {
    const raw =
      '203.0.113.99 - - [10/Oct/2025:13:55:36 +0000] "GET /%E0%A4%A?q=%ZZ HTTP/1.1" 400 0 "-" "sqlmap/1.7"';
    const entry = parseLine(raw, 7);
    expect(entry).not.toBeNull();
    expect(entry?.path).toBe('/%E0%A4%A?q=%ZZ');
  });

  it('accepts a remote_user containing spaces', () => {
    const raw =
      '203.0.113.10 - john doe [10/Oct/2025:13:55:36 +0000] "GET /admin HTTP/1.1" 200 120 "-" "Mozilla/5.0"';
    const entry = parseLine(raw, 8);
    expect(entry).not.toBeNull();
    expect(entry?.ip).toBe('203.0.113.10');
    expect(entry?.method).toBe('GET');
    expect(entry?.path).toBe('/admin');
  });

  it('keeps lines whose request is "-", empty, or a single token', () => {
    const dashReq =
      '203.0.113.10 - - [10/Oct/2025:13:55:36 +0000] "-" 400 0 "-" "-"';
    const emptyReq =
      '203.0.113.10 - - [10/Oct/2025:13:55:36 +0000] "" 400 0 "-" "-"';
    const singleTokenReq =
      '203.0.113.10 - - [10/Oct/2025:13:55:36 +0000] "\\x16\\x03\\x01" 400 0 "-" "-"';

    const e1 = parseLine(dashReq, 9);
    expect(e1).not.toBeNull();
    expect(e1?.method).toBe('-');
    expect(e1?.path).toBe('-');

    const e2 = parseLine(emptyReq, 10);
    expect(e2).not.toBeNull();
    expect(e2?.method).toBe('-');
    expect(e2?.path).toBe('');

    const e3 = parseLine(singleTokenReq, 11);
    expect(e3).not.toBeNull();
    expect(e3?.method).toBe('-');
    expect(e3?.path).toBe('\\x16\\x03\\x01');
  });

  it('preserves unencoded spaces in path and strips trailing HTTP/x.y', () => {
    const raw =
      '203.0.113.10 - - [10/Oct/2025:13:55:36 +0000] "GET /search?q=hello world&x=1 HTTP/1.1" 200 500 "-" "Mozilla/5.0"';
    const entry = parseLine(raw, 12);
    expect(entry).not.toBeNull();
    expect(entry?.method).toBe('GET');
    expect(entry?.path).toBe('/search?q=hello world&x=1');
  });

  it('allows extra fields after userAgent without using them as client IP', () => {
    const raw =
      '203.0.113.10 - - [10/Oct/2025:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0" "198.51.100.77"';
    const entry = parseLine(raw, 13);
    expect(entry).not.toBeNull();
    expect(entry?.ip).toBe('203.0.113.10');
    expect(entry?.userAgent).toBe('Mozilla/5.0');
  });

  it('handles a 100,000-character line quickly without catastrophic backtracking', () => {
    const longPath = '/a'.repeat(50_000);
    const validLong = `203.0.113.10 - - [10/Oct/2025:13:55:36 +0000] "GET ${longPath} HTTP/1.1" 200 100 "-" "UA"`;
    const malformedLong = `203.0.113.10 - ${'user '.repeat(20_000)} no-bracket-here`;

    const start = performance.now();
    const validEntry = parseLine(validLong, 14);
    const malformedEntry = parseLine(malformedLong, 15);
    const elapsedMs = performance.now() - start;

    expect(validEntry).not.toBeNull();
    expect(validEntry?.path).toBe(longPath);
    expect(malformedEntry).toBeNull();
    expect(elapsedMs).toBeLessThan(200);
  });

  it('parses remote_user containing "["', () => {
    const raw =
      '203.0.113.10 - x[y [10/Oct/2025:13:55:36 +0000] "GET /.env HTTP/1.1" 200 42 "-" "curl/8.0"';
    const entry = parseLine(raw, 16);
    expect(entry).not.toBeNull();
    expect(entry?.time).toBe(Date.UTC(2025, 9, 10, 13, 55, 36));
    expect(entry?.method).toBe('GET');
    expect(entry?.path).toBe('/.env');
    expect(entry?.status).toBe(200);
  });

  it('parses remote_user containing a fake "[timestamp] \\"GET /fake"', () => {
    const raw =
      '203.0.113.10 - [01/Jan/2020:00:00:00 +0000] "GET /fake [10/Oct/2025:13:55:36 +0000] "GET /real HTTP/1.1" 401 0 "-" "UA"';
    const entry = parseLine(raw, 17);
    expect(entry).not.toBeNull();
    expect(entry?.time).toBe(Date.UTC(2025, 9, 10, 13, 55, 36));
    expect(entry?.method).toBe('GET');
    expect(entry?.path).toBe('/real');
    expect(entry?.status).toBe(401);
  });

  it('parses remote_user containing Apache-style \\" after a fake timestamp', () => {
    const raw =
      '203.0.113.10 - [01/Jan/2020:00:00:00 +0000] \\"GET /fake [10/Oct/2025:13:55:36 +0000] "POST /login HTTP/1.1" 200 100 "-" "UA"';
    const entry = parseLine(raw, 18);
    expect(entry).not.toBeNull();
    expect(entry?.time).toBe(Date.UTC(2025, 9, 10, 13, 55, 36));
    expect(entry?.method).toBe('POST');
    expect(entry?.path).toBe('/login');
    expect(entry?.status).toBe(200);
  });
});
