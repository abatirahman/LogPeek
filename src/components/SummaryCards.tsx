import { formatCount } from '../core/format';
import type { AnalysisResult } from '../types/log';
import { SeverityIcon } from './Icons';

function formatUtcRange(firstSeen: number | null, lastSeen: number | null): string {
  if (firstSeen === null || lastSeen === null) return '—';
  const fmt = (ms: number) => new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  if (firstSeen === lastSeen) return fmt(firstSeen);
  return `${fmt(firstSeen)} to ${fmt(lastSeen)}`;
}

export function SummaryCards({ result }: { result: AnalysisResult }) {
  const highCount = result.findings.filter((f) => f.severity === 'high').length;
  const mediumCount = result.findings.filter((f) => f.severity === 'medium').length;
  const lowCount = result.findings.filter((f) => f.severity === 'low').length;

  return (
    <section aria-label="Analysis summary" className="space-y-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs text-[var(--text-muted)]">
        <span>
          File: <strong className="font-mono text-[var(--text)]">{result.fileName}</strong>
        </span>
        <span className="font-mono">{formatUtcRange(result.firstSeen, result.lastSeen)}</span>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3">
          <p className="text-xs text-[var(--text-muted)]">Parsed lines</p>
          <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-[var(--text)]">
            {formatCount(result.parsedLines)}
          </p>
        </div>

        <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3">
          <p className="text-xs text-[var(--text-muted)]">Malformed skipped</p>
          <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-[var(--text)]">
            {formatCount(result.malformedLines)}
          </p>
        </div>

        <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3">
          <p className="text-xs text-[var(--text-muted)]">Unique IPs</p>
          <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-[var(--text)]">
            {formatCount(result.uniqueIps)}
          </p>
        </div>

        <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3">
          <p className="text-xs text-[var(--text-muted)]">Findings</p>
          <div className="mt-1.5 flex flex-wrap items-center gap-2 font-mono text-xs tabular-nums">
            <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 bg-[var(--sev-high-bg)] text-[var(--sev-high-fg)]">
              <SeverityIcon severity="high" className="h-3.5 w-3.5" />
              <span>{formatCount(highCount)} High</span>
            </span>
            <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 bg-[var(--sev-medium-bg)] text-[var(--sev-medium-fg)]">
              <SeverityIcon severity="medium" className="h-3.5 w-3.5" />
              <span>{formatCount(mediumCount)} Med</span>
            </span>
            <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 bg-[var(--sev-low-bg)] text-[var(--sev-low-fg)]">
              <SeverityIcon severity="low" className="h-3.5 w-3.5" />
              <span>{formatCount(lowCount)} Low</span>
            </span>
          </div>
        </div>
      </div>
    </section>
  );
}
