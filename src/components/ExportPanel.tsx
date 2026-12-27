import { useEffect, useState } from 'react';
import { generateMarkdownReport } from '../core/markdownExport';
import type { AnalysisResult } from '../types/log';

type ExportPanelProps = {
  result: AnalysisResult;
  rulesText: string;
};

export function ExportPanel({ result, rulesText }: ExportPanelProps) {
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'failed'>('idle');

  useEffect(() => {
    setCopyStatus('idle');
  }, [result, rulesText]);

  const handleDownload = () => {
    const markdown = generateMarkdownReport(result, rulesText);
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `logpeek-report-${result.fileName.replace(/[^a-zA-Z0-9._-]/g, '_')}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleCopy = async () => {
    try {
      const markdown = generateMarkdownReport(result, rulesText);
      await navigator.clipboard.writeText(markdown);
      setCopyStatus('copied');
    } catch {
      setCopyStatus('failed');
    }
  };

  return (
    <section
      aria-label="Markdown export"
      className="space-y-3 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4"
    >
      <div className="space-y-1">
        <h2 className="text-sm font-semibold text-[var(--text)]">Export Incident Summary</h2>
        <p className="text-sm text-[var(--text-muted)]">
          Downloads a local Markdown report generated in your browser (includes summary, findings,
          top IPs, ticked deny rules, and limitations).
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={handleDownload}
          className="min-h-9 rounded-md bg-[var(--accent)] px-4 py-2 text-sm font-semibold text-[var(--accent-contrast)] hover:bg-[var(--accent-hover)]"
        >
          Download Markdown
        </button>
        <button
          type="button"
          onClick={handleCopy}
          className="min-h-9 rounded-md border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-sm font-medium text-[var(--text)] hover:opacity-90"
        >
          Copy Markdown
        </button>
        <span role="status" aria-live="polite" className="text-xs text-[var(--text-muted)]">
          {copyStatus === 'copied' && 'Copied Markdown report to clipboard.'}
          {copyStatus === 'failed' && 'Copy failed — use Download Markdown instead.'}
        </span>
      </div>
    </section>
  );
}
