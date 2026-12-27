import type { AnalysisResult } from '../types/log';
import { formatCount, RULE_LABELS } from './format';

/**
 * Escapes attacker-controlled log text so it cannot inject Markdown headings,
 * links, images, tables, code spans, or HTML tags.
 */
export function escapeMarkdownText(value: string): string {
  return value
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/([\\`*_{}[\]()#+\-!|~])/g, '\\$1');
}

function formatUtc(ms: number | null): string {
  if (ms === null) return '—';
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function buildDynamicFence(lines: string[]): string {
  let maxBackticks = 2;
  for (const line of lines) {
    const matches = line.match(/`+/g);
    if (matches) {
      for (const m of matches) {
        if (m.length > maxBackticks) maxBackticks = m.length;
      }
    }
  }
  return '`'.repeat(maxBackticks + 1);
}

/**
 * Generates an escaped Markdown incident summary report from analysis results
 * and the user's selected Nginx deny rules.
 */
export function generateMarkdownReport(result: AnalysisResult, rulesText: string): string {
  const highCount = result.findings.filter((f) => f.severity === 'high').length;
  const mediumCount = result.findings.filter((f) => f.severity === 'medium').length;
  const lowCount = result.findings.filter((f) => f.severity === 'low').length;

  const lines: string[] = [
    '# LogPeek Incident Summary',
    '',
    '## Summary',
    `- **File:** ${escapeMarkdownText(result.fileName)}`,
    `- **Time range (UTC):** ${formatUtc(result.firstSeen)} to ${formatUtc(result.lastSeen)}`,
    `- **Parsed lines:** ${formatCount(result.parsedLines)}`,
    `- **Malformed lines skipped:** ${formatCount(result.malformedLines)}`,
    `- **Unique IPs:** ${formatCount(result.uniqueIps)}`,
    `- **Findings:** ${formatCount(highCount)} High, ${formatCount(mediumCount)} Medium, ${formatCount(lowCount)} Low`,
    '',
    '## Findings',
  ];

  if (result.findings.length === 0) {
    lines.push(
      'No findings were detected by the three MVP rules. This does not prove the server is safe.',
    );
  } else {
    for (const finding of result.findings) {
      const label = RULE_LABELS[finding.rule];
      const extraNote =
        finding.rule === 'sensitive-path' && finding.severity === 'high'
          ? ' (2xx on .env/.git — needs checking)'
          : '';
      lines.push(
        `### ${label} attempts — ${escapeMarkdownText(finding.ip)} (${finding.severity.toUpperCase()}, ${finding.mitre})${extraNote}`,
      );
      lines.push(
        `- **Observed attempts:** ${formatCount(finding.count)} (${formatUtc(finding.firstSeen)} to ${formatUtc(finding.lastSeen)})`,
      );
      if (finding.count > finding.evidence.length) {
        lines.push(
          `- **Evidence:** Showing ${formatCount(finding.evidence.length)} of ${formatCount(finding.count)} matched lines.`,
        );
      }

      if (finding.evidence.length > 0) {
        const safeRawLines = finding.evidence.map(
          (ev) => `L${ev.line}: ${ev.raw.replace(/[\r\n\u2028\u2029]+/g, ' ')}`,
        );
        const fence = buildDynamicFence(safeRawLines);
        lines.push(`${fence}text`);
        lines.push(...safeRawLines);
        lines.push(fence);
      }
      lines.push('');
    }
  }

  lines.push('## Top Offending IPs');
  if (result.topOffendingIps.length === 0) {
    lines.push('None.');
  } else {
    lines.push('| IP Address | Highest Severity | Rules | Findings | Total Requests |');
    lines.push('| --- | --- | --- | ---: | ---: |');
    for (const row of result.topOffendingIps) {
      const rulesStr = row.rules.map((r) => RULE_LABELS[r]).join(', ');
      lines.push(
        `| ${escapeMarkdownText(row.ip)} | ${row.highestSeverity} | ${escapeMarkdownText(rulesStr)} | ${formatCount(row.findingCount)} | ${formatCount(row.totalRequests)} |`,
      );
    }
  }
  lines.push('');

  lines.push('## Nginx Deny Rules');
  lines.push(
    '> **Warning:** Do not block your own IP, a CDN or reverse-proxy IP, or a shared NAT address without checking. Always run `nginx -t` before reloading Nginx.',
  );
  lines.push('');
  if (rulesText.trim() === '') {
    lines.push('No IPs were selected for deny rules.');
  } else {
    lines.push('```nginx');
    lines.push(rulesText);
    lines.push('```');
  }
  lines.push('');

  lines.push('## Limitations');
  lines.push(
    '- Only Nginx/Apache "combined" access logs are supported; other formats are skipped as malformed.',
  );
  lines.push(
    '- Detection is limited to three heuristic rules (brute-force, sensitive-path, scanner) and describes observed attempts, not confirmed compromise.',
  );
  lines.push(
    '- If your server sits behind a CDN or reverse proxy without restored client IPs, the logged IP may belong to the proxy rather than the requester.',
  );
  lines.push(
    '- Absence of findings does not prove the server is safe.',
  );
  lines.push('');

  return lines.join('\n');
}
