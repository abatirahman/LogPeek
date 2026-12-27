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
      className="space-y-3 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-[var(--text)]">Nginx Deny Rules</h2>
        {candidates.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onSelectAll}
              className="min-h-9 rounded border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-sm font-medium text-[var(--text)] hover:opacity-90"
            >
              Select all
            </button>
            <button
              type="button"
              onClick={onClearAll}
              className="min-h-9 rounded border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-sm font-medium text-[var(--text)] hover:opacity-90"
            >
              Clear
            </button>
          </div>
        )}
      </div>

      <div className="space-y-1 rounded-md border border-[var(--sev-medium-border)] bg-[var(--sev-medium-bg)] p-3 text-sm text-[var(--sev-medium-fg)]">
        <p className="font-semibold">Review carefully before blocking:</p>
        <p>
          Do not block your own IP, a CDN or reverse-proxy IP, or a shared NAT address without
          checking. Always run <code className="font-mono font-semibold">nginx -t</code> before
          reloading Nginx.
        </p>
      </div>

      {excludedPrivateCount > 0 && (
        <p className="text-xs tabular-nums text-[var(--text-muted)]">
          Excluded {formatCount(excludedPrivateCount)} private, loopback, link-local, or invalid
          address(es).
        </p>
      )}

      {candidates.length === 0 ? (
        <p className="text-sm text-[var(--text-muted)]">
          No eligible public IP addresses found in findings.
        </p>
      ) : (
        <>
          <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {candidates.map((candidate) => {
              const checked = selectedIps.has(candidate.ip);
              return (
                <li key={candidate.ip}>
                  <label className="flex min-h-11 cursor-pointer items-center gap-3 rounded border border-[var(--border)] bg-[var(--bg)] p-3 text-sm">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => {
                        setCopyStatus('idle');
                        onToggleIp(candidate.ip);
                      }}
                      className="h-6 w-6 shrink-0 accent-[var(--accent)]"
                    />
                    <span className="min-w-0">
                      <span className="block font-mono font-semibold text-[var(--text)]">
                        {candidate.ip}
                      </span>
                      <span className="block text-xs text-[var(--text-muted)]">
                        {candidate.rules.map((r) => RULE_LABELS[r]).join(', ')}
                      </span>
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>

          <div className="space-y-2">
            <pre className="overflow-x-auto rounded border border-[var(--border)] bg-[var(--bg)] p-3 font-mono text-sm text-[var(--text)]">
              {rulesText || '# Tick one or more IPs above to generate Nginx deny rules.'}
            </pre>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={!rulesText}
                onClick={handleCopy}
                className="min-h-9 rounded-md bg-[var(--accent)] px-4 py-2 text-sm font-semibold text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)] disabled:cursor-not-allowed disabled:opacity-50"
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
