import { describe, expect, it } from 'vitest';
import type { AnalysisResult } from '../types/log';
import { escapeMarkdownText, generateMarkdownReport } from './markdownExport';

describe('escapeMarkdownText', () => {
  it('neutralizes backtick runs, pipes, HTML, Markdown links, and newlines', () => {
    const hostile =
      '```js\n# Fake Heading\n| col1 | col2 |\n<script>alert(1)</script>\n[x](javascript:alert(1))';
    const escaped = escapeMarkdownText(hostile);

    expect(escaped).not.toContain('\n');
    expect(escaped).not.toContain('<script>');
    expect(escaped).not.toMatch(/(?<!\\)\|/);
    expect(escaped).not.toMatch(/(?<!\\)\[x\]/);
    expect(escaped).not.toMatch(/(?<!\\)`/);
  });
});

describe('generateMarkdownReport', () => {
  it('includes summary, UTC range, findings with "attempts", ticked deny rules, and limitations', () => {
    const evidence = Array.from({ length: 100 }, (_, i) => ({
      line: i + 1,
      ip: '203.0.113.45',
      time: Date.UTC(2025, 9, 10, 12, 0, 0) + i * 1000,
      method: 'POST',
      path: '/login',
      status: 200,
      bytes: 100,
      referer: '-',
      userAgent: 'Mozilla/5.0',
      raw: `203.0.113.45 - - [10/Oct/2025:12:00:00 +0000] "POST /login HTTP/1.1" 200 100 "-" "Mozilla/5.0"`,
    }));

    const result: AnalysisResult = {
      fileName: 'access.log',
      totalLines: 200,
      parsedLines: 198,
      malformedLines: 2,
      uniqueIps: 5,
      firstSeen: Date.UTC(2025, 9, 10, 12, 0, 0),
      lastSeen: Date.UTC(2025, 9, 10, 12, 5, 0),
      findings: [
        {
          rule: 'brute-force',
          ip: '203.0.113.45',
          severity: 'medium',
          firstSeen: evidence[0]!.time,
          lastSeen: evidence[99]!.time,
          count: 140,
          mitre: 'T1110',
          evidence,
        },
      ],
      topOffendingIps: [
        {
          ip: '203.0.113.45',
          totalRequests: 140,
          findingCount: 1,
          highestSeverity: 'medium',
          rules: ['brute-force'],
        },
      ],
      timeline: [],
    };

    const md = generateMarkdownReport(result, 'deny 203.0.113.45; # Suspected brute-force');
    expect(md).toContain('UTC');
    expect(md).toContain('attempts');
    expect(md.toLowerCase()).not.toContain('compromised');
    expect(md).toContain('100 of 140');
    expect(md).toContain('deny 203.0.113.45;');
    expect(md).toContain('nginx -t');
    expect(md).toContain('CDN or reverse-proxy');
    expect(md).toContain('shared NAT');
    expect(md).toContain('own IP');
    expect(md).toContain('Limitations');
  });

  it('keeps raw lines intact inside fenced code blocks without breaking out or injecting HTML outside', () => {
    const hostileRaw =
      '203.0.113.99 - - [10/Oct/2025:12:00:00 +0000] "GET /```\\n<script>alert(1)</script> HTTP/1.1" 404 0 "-" "[x](javascript:alert(1)) | ````"';

    const result: AnalysisResult = {
      fileName: 'hostile|`[x](javascript:alert(1))<script>.log',
      totalLines: 1,
      parsedLines: 1,
      malformedLines: 0,
      uniqueIps: 1,
      firstSeen: Date.UTC(2025, 9, 10, 12, 0, 0),
      lastSeen: Date.UTC(2025, 9, 10, 12, 0, 0),
      findings: [
        {
          rule: 'scanner',
          ip: '203.0.113.99',
          severity: 'high',
          firstSeen: Date.UTC(2025, 9, 10, 12, 0, 0),
          lastSeen: Date.UTC(2025, 9, 10, 12, 0, 0),
          count: 1,
          mitre: 'T1595',
          evidence: [
            {
              line: 1,
              ip: '203.0.113.99',
              time: Date.UTC(2025, 9, 10, 12, 0, 0),
              method: 'GET',
              path: '/```',
              status: 404,
              bytes: 0,
              referer: '-',
              userAgent: '[x](javascript:alert(1)) | ````',
              raw: hostileRaw,
            },
          ],
        },
      ],
      topOffendingIps: [],
      timeline: [],
    };

    const md = generateMarkdownReport(result, '');
    // Outside code blocks, links and HTML are escaped
    expect(md).toContain('\\[x\\]\\(javascript:alert\\(1\\)\\)');
    const parts = md.split('`````');
    expect(parts).toHaveLength(3);
    const [beforeFence, insideFence, afterFence] = parts;
    expect(beforeFence).not.toContain('<script>');
    expect(afterFence).not.toContain('<script>');
    expect(insideFence).toContain('<script>alert(1)</script>');
  });
});
