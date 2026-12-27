import { Fragment, useState } from 'react';
import { formatCount, RULE_LABELS } from '../core/format';
import type { Finding } from '../types/log';
import { CheckCircleIcon, ChevronIcon, SeverityIcon } from './Icons';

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

function formatUtcTimestamp(ms: number): string {
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19);
}

function describeFinding(finding: Finding): { title: string; summary: string } {
  const baseLabel = RULE_LABELS[finding.rule];
  const countText = formatCount(finding.count);

  if (finding.rule === 'brute-force') {
    return {
      title: `${baseLabel} attempts`,
      summary: `${countText} suspected login or auth-failure attempts observed from ${finding.ip}.`,
    };
  }
  if (finding.rule === 'sensitive-path') {
    if (finding.severity === 'high') {
      return {
        title: `${baseLabel} attempts (needs checking)`,
        summary: `${countText} sensitive-path attempts from ${finding.ip}, including a 2xx response on .env or .git that needs checking.`,
      };
    }
    return {
      title: `${baseLabel} attempts`,
      summary: `${countText} sensitive-path or traversal probe attempts observed from ${finding.ip}.`,
    };
  }
  return {
    title: `${baseLabel} attempts`,
    summary: `${countText} scanner-signature or rapid 404 probe attempts observed from ${finding.ip}.`,
  };
}

function FindingCard({ finding }: { finding: Finding }) {
  const [expanded, setExpanded] = useState(false);
  const [expandedRawLines, setExpandedRawLines] = useState<Set<number>>(() => new Set());
  const { title, summary } = describeFinding(finding);
  const isCapped = finding.count > finding.evidence.length;

  const toggleRawLine = (line: number) => {
    setExpandedRawLines((prev) => {
      const next = new Set(prev);
      if (next.has(line)) {
        next.delete(line);
      } else {
        next.add(line);
      }
      return next;
    });
  };

  return (
    <article className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-sm font-semibold ${SEVERITY_STYLE[finding.severity]}`}
            >
              <SeverityIcon severity={finding.severity} className="h-4 w-4" />
              <span>{SEVERITY_LABEL[finding.severity]}</span>
            </span>
            <h3 className="text-sm font-semibold text-[var(--text)]">{title}</h3>
            <span className="rounded bg-[var(--surface-muted)] px-1 py-0.5 font-mono text-xs text-[var(--text-muted)]">
              {finding.mitre}
            </span>
          </div>
          <p className="text-sm text-[var(--text-muted)]">{summary}</p>
        </div>

        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          aria-expanded={expanded}
          className="inline-flex min-h-9 self-start items-center gap-1 rounded-md border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-sm font-medium text-[var(--text)] hover:opacity-90 sm:self-auto"
        >
          <span>{expanded ? 'Hide evidence' : 'Show evidence'}</span>
          <ChevronIcon expanded={expanded} />
        </button>
      </div>

      {expanded && (
        <div className="mt-3 space-y-2 border-t border-[var(--border)] pt-3">
          {isCapped && (
            <p className="text-xs font-medium tabular-nums text-[var(--text-muted)]">
              Showing {formatCount(finding.evidence.length)} of {formatCount(finding.count)} matched lines.
            </p>
          )}
          <div
            tabIndex={0}
            role="region"
            aria-label={`Evidence log lines for ${finding.ip} (${title})`}
            className="max-h-80 overflow-y-auto overflow-x-hidden rounded border border-[var(--border)] bg-[var(--bg)] sm:overflow-auto"
          >
            {/* Stacked rows below 640 px */}
            <ul className="divide-y divide-[var(--border)] sm:hidden">
              {finding.evidence.map((ev) => {
                const isRawOpen = expandedRawLines.has(ev.line);
                return (
                  <li key={ev.line} className="space-y-2 p-3 text-sm">
                    <div className="flex items-center justify-between gap-2 font-mono tabular-nums">
                      <span className="text-[var(--text-muted)]">L{formatCount(ev.line)}</span>
                      <span className="text-[var(--text)]">{formatUtcTimestamp(ev.time)}</span>
                    </div>
                    <div className="flex items-center justify-between gap-2 font-mono">
                      <span className="font-semibold text-[var(--text)]">{ev.method}</span>
                      <span className="tabular-nums text-[var(--text)]">{ev.status}</span>
                    </div>
                    <div className="font-mono break-all [overflow-wrap:anywhere] text-[var(--text)]">
                      {ev.path}
                    </div>
                    <div>
                      <button
                        type="button"
                        onClick={() => toggleRawLine(ev.line)}
                        aria-expanded={isRawOpen}
                        aria-label={isRawOpen ? `Hide raw line ${ev.line}` : `Show raw line ${ev.line}`}
                        className="inline-flex min-h-7 min-w-12 items-center justify-center rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-1 text-sm font-medium text-[var(--text)] hover:bg-[var(--surface-muted)]"
                      >
                        {isRawOpen ? 'Hide' : 'Raw'}
                      </button>
                    </div>
                    {isRawOpen && (
                      <div className="rounded border border-[var(--border)] bg-[var(--surface-muted)] p-2 font-mono text-sm break-all [overflow-wrap:anywhere] text-[var(--text)]">
                        <code>{ev.raw}</code>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>

            {/* Sticky-header table at >= 640 px */}
            <table className="hidden w-full border-collapse text-left text-sm sm:table">
              <thead className="sticky top-0 z-10 bg-[var(--surface-muted)]">
                <tr className="border-b border-[var(--border)] text-[var(--text-muted)]">
                  <th className="px-3 py-2 font-medium whitespace-nowrap">Line</th>
                  <th className="px-3 py-2 font-medium whitespace-nowrap">Time (UTC)</th>
                  <th className="px-3 py-2 font-medium whitespace-nowrap">Method</th>
                  <th className="px-3 py-2 font-medium">Path</th>
                  <th className="px-3 py-2 text-right font-medium whitespace-nowrap">Status</th>
                  <th className="px-3 py-2 text-right font-medium whitespace-nowrap">Raw</th>
                </tr>
              </thead>
              <tbody>
                {finding.evidence.map((ev) => {
                  const isRawOpen = expandedRawLines.has(ev.line);
                  return (
                    <Fragment key={ev.line}>
                      <tr className="border-b border-[var(--border)] align-top last:border-b-0">
                        <td className="px-3 py-2 font-mono tabular-nums whitespace-nowrap text-[var(--text-muted)]">
                          {formatCount(ev.line)}
                        </td>
                        <td className="px-3 py-2 font-mono tabular-nums whitespace-nowrap text-[var(--text)]">
                          {formatUtcTimestamp(ev.time)}
                        </td>
                        <td className="px-3 py-2 font-mono whitespace-nowrap text-[var(--text)]">
                          {ev.method}
                        </td>
                        <td className="min-w-40 px-3 py-2 font-mono break-all [overflow-wrap:anywhere] text-[var(--text)]">
                          {ev.path}
                        </td>
                        <td className="px-3 py-2 text-right font-mono tabular-nums whitespace-nowrap text-[var(--text)]">
                          {ev.status}
                        </td>
                        <td className="px-3 py-2 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => toggleRawLine(ev.line)}
                            aria-expanded={isRawOpen}
                            aria-label={isRawOpen ? `Hide raw line ${ev.line}` : `Show raw line ${ev.line}`}
                            className="inline-flex min-h-7 min-w-12 items-center justify-center rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-1 text-sm font-medium text-[var(--text)] hover:bg-[var(--surface-muted)]"
                          >
                            {isRawOpen ? 'Hide' : 'Raw'}
                          </button>
                        </td>
                      </tr>
                      {isRawOpen && (
                        <tr className="border-b border-[var(--border)] bg-[var(--surface-muted)] last:border-b-0">
                          <td
                            colSpan={6}
                            className="px-3 py-2 font-mono text-sm break-all [overflow-wrap:anywhere] text-[var(--text)]"
                          >
                            <code>{ev.raw}</code>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </article>
  );
}

export function FindingsList({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return (
      <section
        aria-label="Findings"
        className="rounded-lg border border-[var(--ok-border)] bg-[var(--ok-bg)] p-4 text-[var(--ok-fg)]"
      >
        <div className="flex items-start gap-3">
          <CheckCircleIcon className="mt-0.5 h-5 w-5 shrink-0" />
          <div className="space-y-1">
            <h2 className="text-sm font-semibold">No findings detected</h2>
            <p className="text-sm">
              None of the three MVP rules (brute-force, sensitive-path, scanner) triggered on the
              parsed lines. This does not prove the server is safe.
            </p>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section aria-label="Findings" className="space-y-3">
      <h2 className="text-sm font-semibold tabular-nums text-[var(--text)]">
        Findings ({formatCount(findings.length)})
      </h2>
      <div className="space-y-3">
        {findings.map((finding) => (
          <FindingCard key={`${finding.rule}:${finding.ip}`} finding={finding} />
        ))}
      </div>
    </section>
  );
}
