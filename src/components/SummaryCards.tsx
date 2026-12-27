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
  const totalFindings = highCount + mediumCount + lowCount;

  return (
    <section
      aria-label="Analysis summary"
      className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-4 py-3 space-y-2"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs text-[var(--text-muted)]">
        <span>
          File: <strong className="font-mono text-sm font-semibold text-[var(--text)]">{result.fileName}</strong>
        </span>
        <span className="font-mono tabular-nums">{formatUtcRange(result.firstSeen, result.lastSeen)}</span>
      </div>

      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-[var(--border)] pt-2 text-sm">
        <div className="flex items-baseline gap-2">
          <span className="text-[var(--text-muted)]">Parsed</span>
          <span className="font-mono font-semibold tabular-nums text-[var(--text)]">
            {formatCount(result.parsedLines)}
          </span>
        </div>

        <div className="flex items-baseline gap-2">
          <span className="text-[var(--text-muted)]">Skipped</span>
          <span className="font-mono font-semibold tabular-nums text-[var(--text)]">
            {formatCount(result.malformedLines)}
          </span>
        </div>

        <div className="flex items-baseline gap-2">
          <span className="text-[var(--text-muted)]">Unique IPs</span>
          <span className="font-mono font-semibold tabular-nums text-[var(--text)]">
            {formatCount(result.uniqueIps)}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[var(--text-muted)]">Findings</span>
          {totalFindings === 0 ? (
            <span className="font-mono font-semibold tabular-nums text-[var(--text)]">0</span>
          ) : (
            <div className="flex flex-wrap items-center gap-2 font-mono text-sm tabular-nums">
              {highCount > 0 && (
                <span className="inline-flex items-center gap-1 rounded border border-[var(--sev-high-border)] bg-[var(--sev-high-bg)] px-2 py-0.5 font-semibold text-[var(--sev-high-fg)]">
                  <SeverityIcon severity="high" className="h-4 w-4" />
                  <span>{formatCount(highCount)} High</span>
                </span>
              )}
              {mediumCount > 0 && (
                <span className="inline-flex items-center gap-1 rounded border border-[var(--sev-medium-border)] bg-[var(--sev-medium-bg)] px-2 py-0.5 font-semibold text-[var(--sev-medium-fg)]">
                  <SeverityIcon severity="medium" className="h-4 w-4" />
                  <span>{formatCount(mediumCount)} Med</span>
                </span>
              )}
              {lowCount > 0 && (
                <span className="inline-flex items-center gap-1 rounded border border-[var(--sev-low-border)] bg-[var(--sev-low-bg)] px-2 py-0.5 font-semibold text-[var(--sev-low-fg)]">
                  <SeverityIcon severity="low" className="h-4 w-4" />
                  <span>{formatCount(lowCount)} Low</span>
                </span>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
