import { describe, expect, it } from 'vitest';
import { parseLine, safeDecodeURIComponent } from './parser';

describe('safeDecodeURIComponent', () => {
  it('decodes valid percent-encoded strings', () => {
    expect(safeDecodeURIComponent('/%2e%2e/%2e%2e/etc/passwd')).toBe('/../../etc/passwd');
  });

  it('does not throw on invalid percent-encoding', () => {
    expect(() => safeDecodeURIComponent('/%E0%A4%A')).not.toThrow();
    expect(() => safeDecodeURIComponent('/%ZZ/test%2')).not.toThrow();
    expect(safeDecodeURIComponent('/%ZZ/test%2')).toBe('/%ZZ/test%2');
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
});
