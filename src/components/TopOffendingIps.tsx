import type { OffendingIpSummary } from '../types/log';
import { SeverityIcon } from './Icons';

const SEVERITY_LABEL = {
  high: 'High',
  medium: 'Medium',
  low: 'Low',
} as const;

const SEVERITY_STYLE = {
  high: 'bg-[var(--sev-high-bg)] text-[var(--sev-high-fg)] border-[var(--sev-high-border)]',
  medium: 'bg-[var(--sev-medium-bg)] text-[var(--sev-medium-fg)] border-[var(--sev-medium-border)]',
  low: 'bg-[var(--sev-low-bg)] text-[var(--sev-low-fg)] border-[var(--sev-low-border)]',
} as const;

export function TopOffendingIps({ ips }: { ips: OffendingIpSummary[] }) {
  if (ips.length === 0) return null;

  return (
    <section aria-label="Top offending IPs" className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4">
      <h2 className="mb-3 text-sm font-semibold text-[var(--text)]">Top Offending IPs</h2>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-[var(--border)] text-[var(--text-muted)]">
              <th className="py-2 pr-3 font-medium">IP Address</th>
              <th className="py-2 pr-3 font-medium">Highest Severity</th>
              <th className="py-2 pr-3 font-medium">Rules</th>
              <th className="py-2 pr-3 text-right font-medium">Findings</th>
              <th className="py-2 text-right font-medium">Total Requests</th>
            </tr>
          </thead>
          <tbody>
            {ips.map((row) => (
              <tr key={row.ip} className="border-b border-[var(--border)] last:border-b-0">
                <td className="py-2 pr-3 font-mono text-[var(--text)]">{row.ip}</td>
                <td className="py-2 pr-3">
                  <span
                    className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-medium ${SEVERITY_STYLE[row.highestSeverity]}`}
                  >
                    <SeverityIcon severity={row.highestSeverity} className="h-3.5 w-3.5" />
                    <span>{SEVERITY_LABEL[row.highestSeverity]}</span>
                  </span>
                </td>
                <td className="py-2 pr-3 text-[var(--text-muted)]">{row.rules.join(', ')}</td>
                <td className="py-2 pr-3 text-right font-mono tabular-nums text-[var(--text)]">
                  {row.findingCount}
                </td>
                <td className="py-2 text-right font-mono tabular-nums text-[var(--text)]">
                  {row.totalRequests.toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
