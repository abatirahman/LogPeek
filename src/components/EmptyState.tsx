import { DETECTION_CONFIG } from '../config/rules';

const EXAMPLE_LOG_LINE =
  '203.0.113.10 - - [10/Oct/2025:14:00:00 +0000] "GET /index.html HTTP/1.1" 200 4210 "https://example.com/" "Mozilla/5.0"';

export function EmptyState() {
  const { bruteForce, sensitivePath, scanner } = DETECTION_CONFIG;
  const bruteWindowMin = Math.round(bruteForce.windowMs / 60_000);
  const scannerWindowSec = Math.round(scanner.notFoundWindowMs / 1000);

  return (
    <section
      aria-label="Detection rules and supported log format"
      className="space-y-4 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4"
    >
      <div className="space-y-3">
        <h2 className="text-sm font-semibold text-[var(--text)]">Detection Rules</h2>
        <dl className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="space-y-1 rounded border border-[var(--border)] bg-[var(--bg)] p-3">
            <dt className="flex items-center justify-between gap-2 text-sm font-semibold text-[var(--text)]">
              <span>Brute-force</span>
              <span className="rounded bg-[var(--surface-muted)] px-1 py-0.5 font-mono text-xs font-normal text-[var(--text-muted)]">
                {bruteForce.mitre}
              </span>
            </dt>
            <dd className="text-sm tabular-nums text-[var(--text-muted)]">
              {bruteForce.postThreshold} POST requests to login paths (
              <span className="font-mono">{bruteForce.loginPaths.join(', ')}</span>) or{' '}
              {bruteForce.authStatusThreshold} HTTP {bruteForce.authStatuses.join('/')} responses
              within {bruteWindowMin} min.
            </dd>
          </div>

          <div className="space-y-1 rounded border border-[var(--border)] bg-[var(--bg)] p-3">
            <dt className="flex items-center justify-between gap-2 text-sm font-semibold text-[var(--text)]">
              <span>Sensitive path</span>
              <span className="rounded bg-[var(--surface-muted)] px-1 py-0.5 font-mono text-xs font-normal text-[var(--text-muted)]">
                {sensitivePath.mitre}
              </span>
            </dt>
            <dd className="text-sm text-[var(--text-muted)]">
              Any request targeting{' '}
              <span className="font-mono">{sensitivePath.envSegment}</span>,{' '}
              <span className="font-mono">{sensitivePath.gitSegment}</span>,{' '}
              <span className="font-mono">{sensitivePath.wpLoginPath}</span>,{' '}
              <span className="font-mono">{sensitivePath.phpMyAdminPath}</span>, or path traversal (
              <span className="font-mono">{sensitivePath.traversalTokens.join(' ')}</span>).
            </dd>
          </div>

          <div className="space-y-1 rounded border border-[var(--border)] bg-[var(--bg)] p-3">
            <dt className="flex items-center justify-between gap-2 text-sm font-semibold text-[var(--text)]">
              <span>Automated scanner</span>
              <span className="rounded bg-[var(--surface-muted)] px-1 py-0.5 font-mono text-xs font-normal text-[var(--text-muted)]">
                {scanner.mitre}
              </span>
            </dt>
            <dd className="text-sm tabular-nums text-[var(--text-muted)]">
              User-Agent matching{' '}
              <span className="font-mono">{scanner.userAgentTokens.join(', ')}</span>, or{' '}
              {scanner.notFoundThreshold} responses with status 404 within {scannerWindowSec} s.
            </dd>
          </div>
        </dl>
      </div>

      <div className="space-y-2 border-t border-[var(--border)] pt-3">
        <h2 className="text-sm font-semibold text-[var(--text)]">Supported Log Format</h2>
        <p className="text-sm text-[var(--text-muted)]">
          Nginx or Apache combined access log format (one event per line). Example:
        </p>
        <pre className="overflow-x-auto rounded border border-[var(--border)] bg-[var(--bg)] p-3 font-mono text-sm text-[var(--text)]">
          <code>{EXAMPLE_LOG_LINE}</code>
        </pre>
      </div>
    </section>
  );
}
