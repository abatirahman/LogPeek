import { MAX_FILE_SIZE_BYTES } from '../config/rules';
import type {
  AnalysisResult,
  Finding,
  FindingRule,
  LogEntry,
  OffendingIpSummary,
  Severity,
  WorkerErrorCode,
} from '../types/log';
import { detect } from './detectors';
import { parseLine } from './parser';
import { buildTimeline } from './timeline';

export class AnalyzeError extends Error {
  readonly code: WorkerErrorCode;

  constructor(code: WorkerErrorCode, message: string) {
    super(message);
    this.name = 'AnalyzeError';
    this.code = code;
  }
}

export type AnalyzeCallbacks = {
  onProgress?: (progress: {
    bytesRead: number;
    totalBytes: number;
    linesProcessed: number;
  }) => void;
  signal?: AbortSignal;
};

const SEVERITY_RANK: Record<Severity, number> = {
  high: 3,
  medium: 2,
  low: 1,
};

function buildTopOffendingIps(
  ipCounts: Map<string, number>,
  findings: Finding[],
  limit = 10,
): OffendingIpSummary[] {
  const byIp = new Map<
    string,
    { findingCount: number; highestSeverity: Severity; rules: Set<FindingRule> }
  >();

  for (const finding of findings) {
    const existing = byIp.get(finding.ip);
    if (!existing) {
      byIp.set(finding.ip, {
        findingCount: 1,
        highestSeverity: finding.severity,
        rules: new Set([finding.rule]),
      });
    } else {
      existing.findingCount++;
      existing.rules.add(finding.rule);
      if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.highestSeverity]) {
        existing.highestSeverity = finding.severity;
      }
    }
  }

  const summaries: OffendingIpSummary[] = [];
  for (const [ip, info] of byIp.entries()) {
    summaries.push({
      ip,
      totalRequests: ipCounts.get(ip) ?? 0,
      findingCount: info.findingCount,
      highestSeverity: info.highestSeverity,
      rules: Array.from(info.rules),
    });
  }

  summaries.sort(
    (a, b) =>
      SEVERITY_RANK[b.highestSeverity] - SEVERITY_RANK[a.highestSeverity] ||
      b.findingCount - a.findingCount ||
      b.totalRequests - a.totalRequests,
  );

  return summaries.slice(0, limit);
}

/**
 * Incrementally decodes and analyzes a UTF-8 log stream with progress and cancellation.
 */
export async function analyzeStream(
  stream: ReadableStream<Uint8Array>,
  fileName: string,
  totalBytes: number,
  callbacks: AnalyzeCallbacks = {},
): Promise<AnalysisResult> {
  if (totalBytes > MAX_FILE_SIZE_BYTES) {
    const sizeMb = (totalBytes / (1024 * 1024)).toFixed(1);
    throw new AnalyzeError(
      'FILE_TOO_LARGE',
      `File is ${sizeMb} MB, which exceeds the 50 MB browser processing limit.`,
    );
  }

  if (totalBytes === 0) {
    throw new AnalyzeError('EMPTY_FILE', 'The selected file is empty.');
  }

  const { onProgress, signal } = callbacks;
  if (signal?.aborted) {
    await stream.cancel().catch(() => {});
    throw new AnalyzeError('CANCELLED', 'Analysis was cancelled.');
  }

  const reader = stream.getReader();
  const onAbort = () => {
    void reader.cancel().catch(() => {});
  };
  signal?.addEventListener('abort', onAbort, { once: true });

  const decoder = new TextDecoder('utf-8');
  const entries: LogEntry[] = [];
  const ipCounts = new Map<string, number>();

  let remainder = '';
  let bytesRead = 0;
  let totalLines = 0;
  let malformedLines = 0;
  let firstSeen: number | null = null;
  let lastSeen: number | null = null;
  let lineNumber = 0;

  const processLine = (rawLine: string) => {
    const cleanLine = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    if (cleanLine.trim() === '') return;

    lineNumber++;
    totalLines++;
    const entry = parseLine(cleanLine, lineNumber);
    if (entry) {
      entries.push(entry);
      ipCounts.set(entry.ip, (ipCounts.get(entry.ip) ?? 0) + 1);
      if (firstSeen === null || entry.time < firstSeen) firstSeen = entry.time;
      if (lastSeen === null || entry.time > lastSeen) lastSeen = entry.time;
    } else {
      malformedLines++;
    }
  };

  try {
    while (true) {
      if (signal?.aborted) {
        await reader.cancel().catch(() => {});
        throw new AnalyzeError('CANCELLED', 'Analysis was cancelled.');
      }

      const { done, value } = await reader.read();

      if (signal?.aborted) {
        await reader.cancel().catch(() => {});
        throw new AnalyzeError('CANCELLED', 'Analysis was cancelled.');
      }

      if (done) break;

      bytesRead += value.byteLength;
      const chunkText = decoder.decode(value, { stream: true });
      const combined = remainder + chunkText;
      const lines = combined.split('\n');
      remainder = lines.pop() ?? '';

      for (const line of lines) {
        processLine(line);
      }

      onProgress?.({
        bytesRead,
        totalBytes,
        linesProcessed: totalLines,
      });
    }

    const tail = decoder.decode();
    const finalLine = remainder + tail;
    if (finalLine !== '') {
      processLine(finalLine);
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    reader.releaseLock();
  }

  if (totalLines === 0) {
    throw new AnalyzeError('EMPTY_FILE', 'The selected file contains no log entries.');
  }

  if (entries.length === 0) {
    throw new AnalyzeError(
      'WRONG_FORMAT',
      'No valid Nginx or Apache combined access log lines were found.',
    );
  }

  const findings = detect(entries);
  const topOffendingIps = buildTopOffendingIps(ipCounts, findings);
  const timeline = buildTimeline(entries, findings);

  return {
    fileName,
    totalLines,
    parsedLines: entries.length,
    malformedLines,
    uniqueIps: ipCounts.size,
    firstSeen,
    lastSeen,
    findings,
    topOffendingIps,
    timeline,
  };
}

/**
 * Convenience helper to analyze an in-memory log string using the same streaming pipeline.
 */
export async function analyzeText(
  text: string,
  fileName: string,
  callbacks: AnalyzeCallbacks = {},
): Promise<AnalysisResult> {
  const bytes = new TextEncoder().encode(text);
  const CHUNK_SIZE = 64 * 1024;
  let offset = 0;

  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= bytes.byteLength) {
        controller.close();
        return;
      }
      const next = bytes.subarray(offset, offset + CHUNK_SIZE);
      offset += next.byteLength;
      controller.enqueue(next);
    },
  });

  return analyzeStream(stream, fileName, bytes.byteLength, callbacks);
}
