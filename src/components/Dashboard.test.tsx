// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AnalysisResult } from '../types/log';
import { DropZone } from './DropZone';
import { ExportPanel } from './ExportPanel';
import { FindingsList } from './FindingsList';
import { NginxRulesPanel } from './NginxRulesPanel';
import { SummaryCards } from './SummaryCards';
import { TopOffendingIps } from './TopOffendingIps';
import { TrafficTimeline } from './TrafficTimeline';
import App from '../App';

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
  it('renders idle state with file button, sample log button, and single dashed border', () => {
    const { container } = render(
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
    const section = container.querySelector('section[aria-label="Log file input"]');
    expect(section?.className).not.toContain('border');
  });

  it('renders compact bar with file and sample buttons when status is ready', () => {
    render(
      <DropZone
        status="ready"
        progress={null}
        onFileSelect={vi.fn()}
        onLoadSample={vi.fn()}
        onCancel={vi.fn()}
      />,
    );
    expect(screen.getByRole('button', { name: /select log file/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /load sample log/i })).toBeTruthy();
    expect(screen.queryByText(/Drop an Nginx or Apache combined access log here/i)).toBeNull();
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

describe('FindingsList, SummaryCards & TopOffendingIps', () => {
  it('hides severities with count 0 in SummaryCards and shows no-findings message', () => {
    const result = makeResult({ findings: [] });
    render(
      <>
        <SummaryCards result={result} />
        <FindingsList findings={result.findings} />
      </>,
    );
    expect(screen.queryByText(/0 High/i)).toBeNull();
    expect(screen.queryByText(/0 Med/i)).toBeNull();
    expect(screen.queryByText(/0 Low/i)).toBeNull();
    expect(screen.getByText(/no findings/i)).toBeTruthy();
    expect(screen.getByText(/does not prove the server is safe/i)).toBeTruthy();
  });

  it('shows only non-zero severity counts in SummaryCards', () => {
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
          evidence: [],
        },
      ],
    });
    render(<SummaryCards result={result} />);
    expect(screen.getByText(/1 High/i)).toBeTruthy();
    expect(screen.queryByText(/0 Med/i)).toBeNull();
    expect(screen.queryByText(/0 Low/i)).toBeNull();
  });

  it('renders evidence as a table with raw-line toggle and keeps HTML/Markdown payloads as inert text', () => {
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

    expect(screen.getAllByRole('columnheader', { name: /line/i }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole('columnheader', { name: /time \(utc\)/i }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole('columnheader', { name: /method/i }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole('columnheader', { name: /path/i }).length).toBeGreaterThan(0);
    expect(screen.getAllByRole('columnheader', { name: /status/i }).length).toBeGreaterThan(0);
    expect(screen.getAllByText('/<img src=x onerror=alert(1)>').length).toBeGreaterThan(0);

    // Sticky table header on desktop evidence table
    const thead = container.querySelector('thead');
    expect(thead?.className).toContain('sticky');

    // Mobile stacked evidence list exists without horizontal scroll
    const mobileList = container.querySelector('ul.sm\\:hidden');
    expect(mobileList).toBeTruthy();

    fireEvent.click(screen.getAllByRole('button', { name: /raw/i })[0]!);
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getAllByText(/<script>alert\(1\)<\/script>/).length).toBeGreaterThan(0);
  });

  it('shows "needs checking" (never "leaked") for 2xx .env/.git hits, "showing 100 of N", and focusable evidence box', () => {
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

    const evidenceBox = screen.getByRole('region', { name: /evidence log lines/i });
    expect(evidenceBox.getAttribute('tabindex')).toBe('0');
  });

  it('formats counts with en-US grouping and uses shared readable rule labels in TopOffendingIps', () => {
    render(
      <TopOffendingIps
        ips={[
          {
            ip: '203.0.113.45',
            totalRequests: 1250,
            findingCount: 2,
            highestSeverity: 'high',
            rules: ['brute-force', 'scanner'],
          },
        ]}
      />,
    );

    expect(screen.getAllByText('1,250').length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Suspected brute-force/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Automated scanner/i).length).toBeGreaterThan(0);
  });
});

describe('TrafficTimeline', () => {
  it('includes dates in axis labels when log spans multiple days and uses >= 12px text', () => {
    const day1 = Date.UTC(2025, 9, 10, 23, 0, 0);
    const day2 = Date.UTC(2025, 9, 11, 1, 30, 0);
    const { container } = render(
      <TrafficTimeline
        buckets={[
          { startTime: day1, endTime: day1 + 3600_000, totalRequests: 10, error4xx5xx: 2, findingEvents: 3 },
          { startTime: day2, endTime: day2 + 3600_000, totalRequests: 25, error4xx5xx: 5, findingEvents: 0 },
        ]}
      />,
    );

    expect(screen.getByText('10-10 23:00')).toBeTruthy();
    expect(screen.getByText('10-11 02:30')).toBeTruthy();
    // Matched-event count replaces presence-only diamonds
    expect(container.querySelector('polygon')).toBeNull();
    expect(screen.getByText('3')).toBeTruthy();

    const texts = Array.from(container.querySelectorAll('svg text'));
    for (const t of texts) {
      expect(Number(t.getAttribute('font-size'))).toBeGreaterThanOrEqual(12);
    }
  });

  it('shows per-bucket values on hover and keyboard focus', () => {
    const day1 = Date.UTC(2025, 9, 10, 12, 0, 0);
    const { container } = render(
      <TrafficTimeline
        buckets={[
          { startTime: day1, endTime: day1 + 3600_000, totalRequests: 42, error4xx5xx: 7, findingEvents: 3 },
          { startTime: day1 + 3600_000, endTime: day1 + 7200_000, totalRequests: 15, error4xx5xx: 1, findingEvents: 0 },
        ]}
      />,
    );

    const bucketTriggers = screen.getAllByRole('button', { name: /requests/i });
    expect(bucketTriggers.length).toBe(2);

    const readout = container.querySelector('[aria-live="polite"]');
    expect(readout).toBeTruthy();

    fireEvent.focus(bucketTriggers[0]!);
    expect(readout?.textContent).toMatch(/42 requests/i);
    expect(readout?.textContent).toMatch(/7 4xx\/5xx/i);
    expect(readout?.textContent).toMatch(/3 matched/i);

    fireEvent.mouseEnter(bucketTriggers[1]!);
    expect(readout?.textContent).toMatch(/15 requests/i);
  });

  it('hides colliding matched-event count labels at 360px while keeping all buckets focusable', () => {
    const base = Date.UTC(2025, 9, 10, 0, 0, 0);
    const buckets = Array.from({ length: 24 }, (_, i) => ({
      startTime: base + i * 3600_000,
      endTime: base + (i + 1) * 3600_000,
      totalRequests: 20,
      error4xx5xx: 5,
      findingEvents: 12,
    }));

    // Simulate 360px viewport container width (~294px)
    const origClientWidth = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'clientWidth');
    Object.defineProperty(HTMLElement.prototype, 'clientWidth', {
      configurable: true,
      get: () => 294,
    });

    try {
      const { container } = render(<TrafficTimeline buckets={buckets} />);
      const countLabels = Array.from(container.querySelectorAll('svg text')).filter(
        (el) => el.textContent === '12',
      );
      expect(countLabels.length).toBeGreaterThan(0);
      expect(countLabels.length).toBeLessThan(24);

      const bucketTriggers = screen.getAllByRole('button', { name: /requests/i });
      expect(bucketTriggers.length).toBe(24);
      fireEvent.focus(bucketTriggers[1]!);
      const readout = container.querySelector('[aria-live="polite"]');
      expect(readout?.textContent).toMatch(/12 matched/i);
    } finally {
      if (origClientWidth) {
        Object.defineProperty(HTMLElement.prototype, 'clientWidth', origClientWidth);
      } else {
        delete (HTMLElement.prototype as { clientWidth?: number }).clientWidth;
      }
    }
  });
});

describe('NginxRulesPanel, ExportPanel, and Worker onerror', () => {
  it('starts with nothing ticked and shows warnings plus copy feedback', async () => {
    const writeText = vi.fn().mockRejectedValueOnce(new Error('denied')).mockResolvedValueOnce(undefined);
    Object.assign(navigator, { clipboard: { writeText } });

    const onToggle = vi.fn();
    const { rerender } = render(
      <NginxRulesPanel
        candidates={[{ ip: '203.0.113.45', rules: ['brute-force'] }]}
        excludedPrivateCount={1}
        selectedIps={new Set()}
        onToggleIp={onToggle}
        onSelectAll={vi.fn()}
        onClearAll={vi.fn()}
        rulesText=""
      />,
    );

    const checkbox = screen.getByRole('checkbox', { name: /203\.0\.113\.45/i }) as HTMLInputElement;
    expect(checkbox.checked).toBe(false);
    expect(screen.getByText(/nginx -t/i)).toBeTruthy();
    expect(screen.getByText(/CDN or reverse-proxy/i)).toBeTruthy();

    rerender(
      <NginxRulesPanel
        candidates={[{ ip: '203.0.113.45', rules: ['brute-force'] }]}
        excludedPrivateCount={1}
        selectedIps={new Set(['203.0.113.45'])}
        onToggleIp={onToggle}
        onSelectAll={vi.fn()}
        onClearAll={vi.fn()}
        rulesText="deny 203.0.113.45; # Suspected brute-force"
      />,
    );

    const copyBtn = screen.getByRole('button', { name: /copy rules/i });
    fireEvent.click(copyBtn);
    expect(await screen.findByText(/copy failed/i)).toBeTruthy();

    fireEvent.click(copyBtn);
    expect(await screen.findByText(/copied/i)).toBeTruthy();

    // Changing rulesText resets the Copied status
    rerender(
      <NginxRulesPanel
        candidates={[{ ip: '203.0.113.45', rules: ['brute-force'] }]}
        excludedPrivateCount={1}
        selectedIps={new Set()}
        onToggleIp={onToggle}
        onSelectAll={vi.fn()}
        onClearAll={vi.fn()}
        rulesText=""
      />,
    );
    expect(screen.queryByText(/copied rules/i)).toBeNull();
  });

  it('resets ExportPanel Copied status when rulesText or result changes', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });

    const r1 = makeResult({ fileName: 'a.log' });
    const { rerender } = render(<ExportPanel result={r1} rulesText="" />);

    fireEvent.click(screen.getByRole('button', { name: /copy markdown/i }));
    expect(await screen.findByText(/copied markdown/i)).toBeTruthy();

    rerender(<ExportPanel result={r1} rulesText="deny 203.0.113.45;" />);
    expect(screen.queryByText(/copied markdown/i)).toBeNull();
  });

  it('resets ticked IPs when a new sample or file is loaded', async () => {
    const originalWorker = globalThis.Worker;
    const sampleResult = makeResult({
      findings: [
        {
          rule: 'scanner',
          ip: '203.0.113.45',
          severity: 'high',
          firstSeen: Date.UTC(2025, 9, 10, 12, 0, 0),
          lastSeen: Date.UTC(2025, 9, 10, 12, 1, 0),
          count: 1,
          mitre: 'T1595',
          evidence: [],
        },
      ],
    });

    class MockWorker {
      onmessage: ((e: MessageEvent) => void) | null = null;
      onerror: ((e: Event) => void) | null = null;
      onmessageerror: ((e: Event) => void) | null = null;
      postMessage(msg: { jobId: string }) {
        setTimeout(() => {
          this.onmessage?.({
            data: { type: 'complete', jobId: msg.jobId, result: sampleResult },
          } as MessageEvent);
        }, 0);
      }
      terminate() {}
    }
    globalThis.Worker = MockWorker as unknown as typeof Worker;

    try {
      render(<App />);
      fireEvent.click(screen.getByRole('button', { name: /load sample log/i }));
      const checkbox = (await screen.findByRole('checkbox', {
        name: /203\.0\.113\.45/i,
      })) as HTMLInputElement;
      expect(checkbox.checked).toBe(false);
      fireEvent.click(checkbox);
      expect(checkbox.checked).toBe(true);

      fireEvent.click(screen.getByRole('button', { name: /load sample log/i }));
      const checkboxAfter = (await screen.findByRole('checkbox', {
        name: /203\.0\.113\.45/i,
      })) as HTMLInputElement;
      expect(checkboxAfter.checked).toBe(false);
    } finally {
      globalThis.Worker = originalWorker;
    }
  });

  it('shows error state when worker triggers onerror instead of endless progress', async () => {
    const originalWorker = globalThis.Worker;
    class FailingWorker {
      onmessage: ((e: MessageEvent) => void) | null = null;
      onerror: ((e: Event) => void) | null = null;
      onmessageerror: ((e: Event) => void) | null = null;
      postMessage() {
        setTimeout(() => {
          this.onerror?.(new Event('error'));
        }, 0);
      }
      terminate() {}
    }
    globalThis.Worker = FailingWorker as unknown as typeof Worker;

    try {
      render(<App />);
      fireEvent.click(screen.getByRole('button', { name: /load sample log/i }));
      const alert = await screen.findByRole('alert');
      expect(alert.textContent).toMatch(/worker failed/i);
      expect(screen.queryByText(/Analyzing log in browser worker/i)).toBeNull();
    } finally {
      globalThis.Worker = originalWorker;
    }
  });

  it('renders empty state below drop zone with rules from DETECTION_CONFIG and supported log format example', () => {
    render(<App />);
    expect(screen.getByText(/brute-force/i)).toBeTruthy();
    expect(screen.getByText(/sensitive path/i)).toBeTruthy();
    expect(screen.getByText(/automated scanner/i)).toBeTruthy();
    expect(screen.getByText(/10 POST/)).toBeTruthy();
    expect(screen.getByText(/30 responses with status 404/)).toBeTruthy();
    expect(screen.getByText(/combined access log format/i)).toBeTruthy();
    expect(screen.getByText(/203\.0\.113\.10 - -/)).toBeTruthy();
  });

  it('renders results in order: summary, findings, top IPs, timeline, deny rules, export', async () => {
    const originalWorker = globalThis.Worker;
    const sampleResult = makeResult({
      findings: [
        {
          rule: 'scanner',
          ip: '203.0.113.45',
          severity: 'high',
          firstSeen: Date.UTC(2025, 9, 10, 12, 0, 0),
          lastSeen: Date.UTC(2025, 9, 10, 12, 1, 0),
          count: 1,
          mitre: 'T1595',
          evidence: [],
        },
      ],
      topOffendingIps: [
        {
          ip: '203.0.113.45',
          totalRequests: 10,
          findingCount: 1,
          highestSeverity: 'high',
          rules: ['scanner'],
        },
      ],
      timeline: [
        {
          startTime: Date.UTC(2025, 9, 10, 12, 0, 0),
          endTime: Date.UTC(2025, 9, 10, 12, 5, 0),
          totalRequests: 10,
          error4xx5xx: 2,
          findingEvents: 1,
        },
      ],
    });

    class MockWorker {
      onmessage: ((e: MessageEvent) => void) | null = null;
      onerror: ((e: Event) => void) | null = null;
      onmessageerror: ((e: Event) => void) | null = null;
      postMessage(msg: { jobId: string }) {
        setTimeout(() => {
          this.onmessage?.({
            data: { type: 'complete', jobId: msg.jobId, result: sampleResult },
          } as MessageEvent);
        }, 0);
      }
      terminate() {}
    }
    globalThis.Worker = MockWorker as unknown as typeof Worker;

    try {
      const { container } = render(<App />);
      fireEvent.click(screen.getByRole('button', { name: /load sample log/i }));
      await screen.findByRole('region', { name: /analysis summary/i });

      const sections = Array.from(container.querySelectorAll('main section[aria-label]')).map(
        (el) => el.getAttribute('aria-label'),
      );
      expect(sections).toEqual([
        'Log file input',
        'Analysis summary',
        'Findings',
        'Top offending IPs',
        'Traffic timeline',
        'Nginx deny rules',
        'Markdown export',
      ]);
    } finally {
      globalThis.Worker = originalWorker;
    }
  });

  it('renders ExportPanel download button', () => {
    const result = makeResult();
    render(<ExportPanel result={result} rulesText="" />);
    expect(screen.getByRole('button', { name: /download markdown/i })).toBeTruthy();
  });
});
