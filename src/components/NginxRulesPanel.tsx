import { useEffect, useState } from 'react';
import { formatCount, RULE_LABELS } from '../core/format';
import type { RuleCandidate } from '../core/rulesExport';

type NginxRulesPanelProps = {
  candidates: RuleCandidate[];
  excludedPrivateCount: number;
  selectedIps: ReadonlySet<string>;
  onToggleIp: (ip: string) => void;
  onSelectAll: () => void;
  onClearAll: () => void;
  rulesText: string;
};

export function NginxRulesPanel({
  candidates,
  excludedPrivateCount,
  selectedIps,
  onToggleIp,
  onSelectAll,
  onClearAll,
  rulesText,
}: NginxRulesPanelProps) {
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'failed'>('idle');

  useEffect(() => {
    setCopyStatus('idle');
  }, [rulesText]);

  const handleCopy = async () => {
    if (!rulesText) return;
    try {
      await navigator.clipboard.writeText(rulesText);
      setCopyStatus('copied');
    } catch {
      setCopyStatus('failed');
    }
  };

  return (
    <section
      aria-label="Nginx deny rules"
      className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-[var(--text)]">Nginx Deny Rules</h2>
        {candidates.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onSelectAll}
              className="rounded border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1 text-xs font-medium text-[var(--text)] hover:opacity-90"
            >
              Select all
            </button>
            <button
              type="button"
              onClick={onClearAll}
              className="rounded border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1 text-xs font-medium text-[var(--text)] hover:opacity-90"
            >
              Clear
            </button>
          </div>
        )}
      </div>

      <div className="rounded-md border border-[var(--sev-medium-border)] bg-[var(--sev-medium-bg)] p-3 text-xs text-[var(--sev-medium-fg)] space-y-1">
        <p className="font-semibold">Review carefully before blocking:</p>
        <p>
          Do not block your own IP, a CDN or reverse-proxy IP, or a shared NAT address without
          checking. Always run <code className="font-mono font-semibold">nginx -t</code> before
          reloading Nginx.
        </p>
      </div>

      {excludedPrivateCount > 0 && (
        <p className="text-xs text-[var(--text-muted)]">
          Excluded {formatCount(excludedPrivateCount)} private, loopback, link-local, or invalid
          address(es).
        </p>
      )}

      {candidates.length === 0 ? (
        <p className="text-xs text-[var(--text-muted)]">
          No eligible public IP addresses found in findings.
        </p>
      ) : (
        <>
          <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {candidates.map((candidate) => {
              const checked = selectedIps.has(candidate.ip);
              return (
                <li key={candidate.ip}>
                  <label className="flex cursor-pointer items-start gap-2 rounded border border-[var(--border)] bg-[var(--bg)] p-2.5 text-xs">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => {
                        setCopyStatus('idle');
                        onToggleIp(candidate.ip);
                      }}
                      className="mt-0.5 h-4 w-4 accent-[var(--accent)]"
                    />
                    <span className="min-w-0">
                      <span className="block font-mono font-semibold text-[var(--text)]">
                        {candidate.ip}
                      </span>
                      <span className="block text-[var(--text-muted)]">
                        {candidate.rules.map((r) => RULE_LABELS[r]).join(', ')}
                      </span>
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>

          <div className="space-y-2">
            <pre className="overflow-x-auto rounded border border-[var(--border)] bg-[var(--bg)] p-3 font-mono text-xs text-[var(--text)]">
              {rulesText || '# Tick one or more IPs above to generate Nginx deny rules.'}
            </pre>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={!rulesText}
                onClick={handleCopy}
                className="rounded-md bg-[var(--accent)] px-3 py-1.5 text-xs font-semibold text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] disabled:cursor-not-allowed disabled:opacity-50"
              >
                Copy rules
              </button>
              <span role="status" aria-live="polite" className="text-xs text-[var(--text-muted)]">
                {copyStatus === 'copied' && 'Copied rules to clipboard.'}
                {copyStatus === 'failed' && 'Copy failed — select and copy the rules manually.'}
              </span>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
