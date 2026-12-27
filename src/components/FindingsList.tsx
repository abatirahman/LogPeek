import { useState } from 'react';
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
  const { title, summary } = describeFinding(finding);
  const isCapped = finding.count > finding.evidence.length;

  return (
    <article className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-semibold ${SEVERITY_STYLE[finding.severity]}`}
            >
              <SeverityIcon severity={finding.severity} className="h-3.5 w-3.5" />
              <span>{SEVERITY_LABEL[finding.severity]}</span>
            </span>
            <h3 className="text-sm font-semibold text-[var(--text)]">{title}</h3>
            <span className="rounded bg-[var(--surface-muted)] px-1.5 py-0.5 font-mono text-xs text-[var(--text-muted)]">
              {finding.mitre}
            </span>
          </div>
          <p className="text-xs text-[var(--text-muted)]">{summary}</p>
        </div>

        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          aria-expanded={expanded}
          className="inline-flex items-center gap-1 rounded-md border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1 text-xs font-medium text-[var(--text)] hover:opacity-90"
        >
          <span>{expanded ? 'Hide evidence' : 'Show evidence'}</span>
          <ChevronIcon expanded={expanded} />
        </button>
      </div>

      {expanded && (
        <div className="mt-3 space-y-2 border-t border-[var(--border)] pt-3">
          {isCapped && (
            <p className="text-xs font-medium text-[var(--text-muted)]">
              Showing {formatCount(finding.evidence.length)} of {formatCount(finding.count)} matched lines.
            </p>
          )}
          <div
            tabIndex={0}
            role="region"
            aria-label={`Evidence log lines for ${finding.ip} (${title})`}
            className="max-h-64 overflow-auto rounded border border-[var(--border)] bg-[var(--bg)] p-2"
          >
            <ul className="space-y-1 font-mono text-xs text-[var(--text)]">
              {finding.evidence.map((ev) => (
                <li key={ev.line} className="break-all">
                  <span className="mr-2 select-none text-[var(--text-muted)]">
                    L{formatCount(ev.line)}:
                  </span>
                  <span>{ev.raw}</span>
                </li>
              ))}
            </ul>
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
        <div className="flex items-start gap-2.5">
          <CheckCircleIcon className="mt-0.5 h-5 w-5 shrink-0" />
          <div className="space-y-1">
            <h2 className="text-sm font-semibold">No findings detected</h2>
            <p className="text-xs">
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
      <h2 className="text-sm font-semibold text-[var(--text)]">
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
