import { describe, expect, it } from 'vitest';
import { AnalyzeError, analyzeStream, analyzeText } from './analyzer';

function makeCombinedLine(ip: string, timeStr: string, path = '/', status = 200): string {
  return `${ip} - - [${timeStr}] "GET ${path} HTTP/1.1" ${status} 123 "-" "Mozilla/5.0"`;
}

describe('analyzeStream', () => {
  it('decodes lines and multi-byte UTF-8 characters split across chunks, handling CRLF and missing final newline', async () => {
    const line1 = `${makeCombinedLine('203.0.113.10', '10/Oct/2025:12:00:00 +0000', '/café')}\r\n`;
    const line2 = makeCombinedLine('203.0.113.11', '10/Oct/2025:12:01:00 +0000', '/no-newline'); // no trailing newline
    const fullBytes = new TextEncoder().encode(line1 + line2);

    // Split right in the middle of the 2-byte UTF-8 'é' (0xC3 0xA9) and across CRLF
    const caféIndex = fullBytes.indexOf(0xc3);
    const chunk1 = fullBytes.slice(0, caféIndex + 1);
    const chunk2 = fullBytes.slice(caféIndex + 1, line1.length - 1); // splits \r\n
    const chunk3 = fullBytes.slice(line1.length - 1);

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(chunk1);
        controller.enqueue(chunk2);
        controller.enqueue(chunk3);
        controller.close();
      },
    });

    const result = await analyzeStream(stream, 'split.log', fullBytes.byteLength);
    expect(result.parsedLines).toBe(2);
    expect(result.malformedLines).toBe(0);
    expect(result.uniqueIps).toBe(2);
  });

  it('rejects files over 50 MB with FILE_TOO_LARGE', async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.close();
      },
    });
    await expect(
      analyzeStream(stream, 'huge.log', 50 * 1024 * 1024 + 1),
    ).rejects.toMatchObject({
      name: 'AnalyzeError',
      code: 'FILE_TOO_LARGE',
    });
  });

  it('rejects empty files with EMPTY_FILE', async () => {
    await expect(analyzeText('', 'empty.log')).rejects.toBeInstanceOf(AnalyzeError);
    await expect(analyzeText('   \r\n  \n', 'whitespace.log')).rejects.toMatchObject({
      code: 'EMPTY_FILE',
    });
  });

  it('rejects wrong-format files with WRONG_FORMAT', async () => {
    await expect(
      analyzeText('{"json": true}\nnot an access log\n', 'wrong.log'),
    ).rejects.toMatchObject({
      code: 'WRONG_FORMAT',
    });
  });

  it('skips and counts malformed lines while reporting progress', async () => {
    const text = [
      makeCombinedLine('203.0.113.10', '10/Oct/2025:12:00:00 +0000'),
      'malformed line 1',
      makeCombinedLine('203.0.113.11', '10/Oct/2025:12:01:00 +0000'),
      'malformed line 2',
    ].join('\n');

    let progressCalls = 0;
    const result = await analyzeText(text, 'mixed.log', {
      onProgress: () => {
        progressCalls++;
      },
    });

    expect(result.parsedLines).toBe(2);
    expect(result.malformedLines).toBe(2);
    expect(result.totalLines).toBe(4);
    expect(progressCalls).toBeGreaterThan(0);
  });

  it('stops reading when cancelled via AbortSignal', async () => {
    const controller = new AbortController();
    let chunksPulled = 0;
    let cancelled = false;

    const lineBytes = new TextEncoder().encode(
      `${makeCombinedLine('203.0.113.10', '10/Oct/2025:12:00:00 +0000')}\n`,
    );

    const stream = new ReadableStream<Uint8Array>({
      pull(ctrl) {
        chunksPulled++;
        if (chunksPulled === 2) {
          controller.abort();
        }
        ctrl.enqueue(lineBytes);
      },
      cancel() {
        cancelled = true;
      },
    });

    await expect(
      analyzeStream(stream, 'cancel.log', 10_000, { signal: controller.signal }),
    ).rejects.toMatchObject({
      code: 'CANCELLED',
    });

    expect(cancelled).toBe(true);
    expect(chunksPulled).toBeLessThanOrEqual(3);
  });

  it('aggregates timeline totalRequests and findingEvents from all entries rather than capped evidence', async () => {
    // 150 requests across 3 minutes: all 150 should appear in timeline totalRequests and findingEvents
    const lines: string[] = [];
    for (let i = 0; i < 150; i++) {
      const min = String(Math.floor(i / 50)).padStart(2, '0');
      const sec = String(i % 50).padStart(2, '0');
      lines.push(makeCombinedLine('203.0.113.10', `10/Oct/2025:12:${min}:${sec} +0000`, '/.env', 404));
    }

    const result = await analyzeText(lines.join('\n'), 'timeline.log');
    expect(result.findings[0]?.evidence).toHaveLength(100); // evidence capped at 100
    const timelineTotal = result.timeline.reduce((sum, b) => sum + b.totalRequests, 0);
    const timelineFindings = result.timeline.reduce((sum, b) => sum + b.findingEvents, 0);
    expect(timelineTotal).toBe(150); // timeline has all 150
    expect(timelineFindings).toBe(150); // findingEvents also has all 150
  });

  it('caps line length at 64 KB, counts oversized line as malformed once, and parses following lines', async () => {
    const hugeLine = `203.0.113.10 - - [10/Oct/2025:12:00:00 +0000] "GET /${'a'.repeat(150_000)} HTTP/1.1" 200 10 "-" "UA"`;
    const validLine = makeCombinedLine('203.0.113.11', '10/Oct/2025:12:01:00 +0000', '/ok', 200);
    const bytes = new TextEncoder().encode(`${hugeLine}\n${validLine}\n`);

    // Stream in 16 KB chunks so the oversized line spans ~10 chunks
    const CHUNK = 16 * 1024;
    let offset = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (offset >= bytes.byteLength) {
          controller.close();
          return;
        }
        controller.enqueue(bytes.subarray(offset, offset + CHUNK));
        offset += CHUNK;
      },
    });

    const result = await analyzeStream(stream, 'oversized.log', bytes.byteLength);
    expect(result.malformedLines).toBe(1);
    expect(result.parsedLines).toBe(1);
    expect(result.totalLines).toBe(2);
  });

  it('processes a 50,000-line log quickly', async () => {
    const sample = makeCombinedLine('203.0.113.10', '10/Oct/2025:12:00:00 +0000', '/index.html', 200);
    const bigText = new Array(50_000).fill(sample).join('\n');

    const start = performance.now();
    const result = await analyzeText(bigText, '50k.log');
    const elapsedMs = performance.now() - start;

    expect(result.parsedLines).toBe(50_000);
    expect(elapsedMs).toBeLessThan(3000);
  });
});
