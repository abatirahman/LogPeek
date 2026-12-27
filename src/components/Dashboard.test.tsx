// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AnalysisResult } from '../types/log';
import { DropZone } from './DropZone';
import { FindingsList } from './FindingsList';
import { SummaryCards } from './SummaryCards';

afterEach(() => {
  cleanup();
});

function makeResult(overrides: Partial<AnalysisResult> = {}): AnalysisResult {
  return {
    fileName: 'access.log',
    totalLines: 10,
    parsedLines: 9,
    malformedLines: 1,
    uniqueIps: 2,
    firstSeen: Date.UTC(2025, 9, 10, 12, 0, 0),
    lastSeen: Date.UTC(2025, 9, 10, 12, 5, 0),
    findings: [],
    topOffendingIps: [],
    timeline: [],
    ...overrides,
  };
}

describe('DropZone states', () => {
  it('renders idle state with file button and sample log button', () => {
    render(
      <DropZone
        status="idle"
        progress={null}
        onFileSelect={vi.fn()}
        onLoadSample={vi.fn()}
        onCancel={vi.fn()}
      />,
    );
    expect(screen.getByRole('button', { name: /select log file/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /load sample log/i })).toBeTruthy();
  });

  it('renders progress state with cancel button that triggers onCancel', () => {
    const onCancel = vi.fn();
    render(
      <DropZone
        status="analyzing"
        progress={{ bytesRead: 512, totalBytes: 1024, linesProcessed: 12 }}
        onFileSelect={vi.fn()}
        onLoadSample={vi.fn()}
        onCancel={onCancel}
      />,
    );
    const cancelBtn = screen.getByRole('button', { name: /cancel/i });
    fireEvent.click(cancelBtn);
    expect(onCancel).toHaveBeenCalledTimes(1);
  });
});

describe('FindingsList & SummaryCards', () => {
  it('shows clear no-findings message stating it does not prove the server is safe', () => {
    const result = makeResult({ findings: [] });
    render(
      <>
        <SummaryCards result={result} />
        <FindingsList findings={result.findings} />
      </>,
    );
    expect(screen.getByText(/no findings/i)).toBeTruthy();
    expect(screen.getByText(/does not prove the server is safe/i)).toBeTruthy();
  });

  it('renders HTML and Markdown payloads in log fields as inert text', () => {
    const xssPayload = '<script>alert(1)</script><img src=x onerror=alert(1)> [evil](https://evil.test)';
    const result = makeResult({
      findings: [
        {
          rule: 'scanner',
          ip: '203.0.113.55',
          severity: 'high',
          firstSeen: Date.UTC(2025, 9, 10, 12, 0, 0),
          lastSeen: Date.UTC(2025, 9, 10, 12, 1, 0),
          count: 1,
          mitre: 'T1595',
          evidence: [
            {
              line: 5,
              ip: '203.0.113.55',
              time: Date.UTC(2025, 9, 10, 12, 0, 0),
              method: 'GET',
              path: '/<img src=x onerror=alert(1)>',
              status: 404,
              bytes: 0,
              referer: '-',
              userAgent: `sqlmap/1.7 ${xssPayload}`,
              raw: `203.0.113.55 - - [10/Oct/2025:12:00:00 +0000] "GET /<img src=x> HTTP/1.1" 404 0 "-" "${xssPayload}"`,
            },
          ],
        },
      ],
    });

    const { container } = render(<FindingsList findings={result.findings} />);
    fireEvent.click(screen.getByRole('button', { name: /show evidence/i }));

    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByText(/<script>alert\(1\)<\/script>/)).toBeTruthy();
  });

  it('shows "needs checking" (never "leaked") for 2xx .env/.git hits and "showing 100 of N" for capped evidence', () => {
    const evidence = Array.from({ length: 100 }, (_, i) => ({
      line: i + 1,
      ip: '198.51.100.22',
      time: Date.UTC(2025, 9, 10, 12, 0, 0) + i * 1000,
      method: 'GET',
      path: '/.env',
      status: 200,
      bytes: 128,
      referer: '-',
      userAgent: 'curl/8.0',
      raw: `198.51.100.22 - - [10/Oct/2025:12:00:00 +0000] "GET /.env HTTP/1.1" 200 128 "-" "curl/8.0"`,
    }));

    render(
      <FindingsList
        findings={[
          {
            rule: 'sensitive-path',
            ip: '198.51.100.22',
            severity: 'high',
            firstSeen: evidence[0]!.time,
            lastSeen: evidence[99]!.time,
            count: 150,
            mitre: 'T1595',
            evidence,
          },
        ]}
      />,
    );

    expect(screen.getAllByText(/needs checking/i).length).toBeGreaterThan(0);
    expect(screen.queryByText(/leaked/i)).toBeNull();
    expect(screen.getByText(/High/i)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /show evidence/i }));
    expect(screen.getByText(/showing 100 of 150/i)).toBeTruthy();
  });
});
