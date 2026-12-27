function formatTime(baseEpochMs: number, offsetSeconds: number): string {
  const d = new Date(baseEpochMs + offsetSeconds * 1000);
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const dd = String(d.getUTCDate()).padStart(2, '0');
  const mon = months[d.getUTCMonth()] ?? 'Jan';
  const yyyy = d.getUTCFullYear();
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  return `${dd}/${mon}/${yyyy}:${hh}:${mm}:${ss} +0000`;
}

function buildSampleLog(): string {
  const base = Date.UTC(2025, 9, 10, 14, 0, 0);
  const lines: string[] = [];

  // Normal baseline traffic (203.0.113.0/24)
  for (let i = 0; i < 8; i++) {
    lines.push(
      `203.0.113.10 - - [${formatTime(base, i * 25)}] "GET /index.html HTTP/1.1" 200 4210 "https://example.com/" "Mozilla/5.0 (X11; Linux x86_64)"`,
    );
    lines.push(
      `203.0.113.11 - - [${formatTime(base, i * 25 + 5)}] "GET /assets/app.css HTTP/1.1" 200 1840 "https://example.com/" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"`,
    );
  }

  // 1. Brute-force attempts (T1110) from 203.0.113.45 (POST /login returning 200 and 401)
  for (let i = 0; i < 12; i++) {
    const status = i % 3 === 0 ? 401 : 200;
    lines.push(
      `203.0.113.45 - - [${formatTime(base, 60 + i * 8)}] "POST /login HTTP/1.1" ${status} 512 "https://example.com/login" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"`,
    );
  }

  // 2. Sensitive-path probing (T1595) from 198.51.100.22 (including 200 on /.env)
  lines.push(
    `198.51.100.22 - - [${formatTime(base, 180)}] "GET /wp-login.php HTTP/1.1" 200 2910 "-" "Mozilla/5.0"`,
  );
  lines.push(
    `198.51.100.22 - - [${formatTime(base, 185)}] "GET /backend/.env HTTP/1.1" 200 384 "-" "curl/8.5.0"`,
  );
  lines.push(
    `198.51.100.22 - - [${formatTime(base, 190)}] "GET /.git/config HTTP/1.1" 403 162 "-" "curl/8.5.0"`,
  );
  lines.push(
    `198.51.100.22 - - [${formatTime(base, 195)}] "GET /static/%2e%2e/%2e%2e/etc/passwd HTTP/1.1" 400 150 "-" "curl/8.5.0"`,
  );

  // 3. Scanner activity (T1595) from 198.51.100.88 (sqlmap UA + 32 x 404s within 1 minute)
  lines.push(
    `198.51.100.88 - - [${formatTime(base, 240)}] "GET /items?id=1 HTTP/1.1" 200 940 "-" "sqlmap/1.7.2#stable"`,
  );
  for (let i = 0; i < 32; i++) {
    lines.push(
      `198.51.100.88 - - [${formatTime(base, 245 + i)}] "GET /probe-${i}.php HTTP/1.1" 404 162 "-" "Mozilla/5.0"`,
    );
  }

  // One malformed line to demonstrate skipped-line reporting
  lines.push('malformed-entry-missing-timestamp-and-status');

  return lines.join('\n') + '\n';
}

export const SAMPLE_LOG = buildSampleLog();
