import { DETECTION_CONFIG } from '../config/rules';
import type { Finding, LogEntry, Severity } from '../types/log';
import { safeDecodeURIComponent } from './parser';

const MAX_EVIDENCE_PER_FINDING = 100;

const SEVERITY_RANK: Record<Severity, number> = {
  high: 3,
  medium: 2,
  low: 1,
};

type DecodedEntry = {
  entry: LogEntry;
  decodedPath: string;
  decodedPathname: string;
};

function getPathname(decodedPath: string): string {
  const qIdx = decodedPath.indexOf('?');
  return qIdx === -1 ? decodedPath : decodedPath.slice(0, qIdx);
}

/**
 * Returns all events that participate in at least one sliding window of size
 * `windowMs` containing at least `threshold` events. Input must be sorted by time.
 */
function collectWindowEvents(
  events: LogEntry[],
  windowMs: number,
  threshold: number,
): LogEntry[] {
  if (events.length < threshold) return [];

  const included = new Uint8Array(events.length);
  let left = 0;
  let lastMarked = -1;

  for (let right = 0; right < events.length; right++) {
    const rightEvent = events[right]!;
    while (rightEvent.time - events[left]!.time > windowMs) {
      left++;
    }
    if (right - left + 1 >= threshold) {
      const startMark = Math.max(left, lastMarked + 1);
      for (let i = startMark; i <= right; i++) {
        included[i] = 1;
      }
      lastMarked = Math.max(lastMarked, right);
    }
  }

  const result: LogEntry[] = [];
  for (let i = 0; i < events.length; i++) {
    if (included[i] === 1) {
      result.push(events[i]!);
    }
  }
  return result;
}

function deduplicateSorted(entries: LogEntry[]): LogEntry[] {
  const seen = new Set<number>();
  const unique: LogEntry[] = [];
  for (const e of entries) {
    if (!seen.has(e.line)) {
      seen.add(e.line);
      unique.push(e);
    }
  }
  unique.sort((a, b) => a.time - b.time || a.line - b.line);
  return unique;
}

function buildFinding(
  rule: Finding['rule'],
  ip: string,
  severity: Severity,
  evidenceAll: LogEntry[],
  mitre: string,
  priorityEvidence: LogEntry[] = [],
): Finding {
  const firstSeen = evidenceAll[0]!.time;
  const lastSeen = evidenceAll[evidenceAll.length - 1]!.time;

  let evidence: LogEntry[];
  if (priorityEvidence.length > 0 && evidenceAll.length > MAX_EVIDENCE_PER_FINDING) {
    const priorityLines = new Set(priorityEvidence.map((e) => e.line));
    const selected = priorityEvidence.slice(0, MAX_EVIDENCE_PER_FINDING);
    for (const entry of evidenceAll) {
      if (selected.length >= MAX_EVIDENCE_PER_FINDING) break;
      if (!priorityLines.has(entry.line)) {
        selected.push(entry);
      }
    }
    selected.sort((a, b) => a.time - b.time || a.line - b.line);
    evidence = selected;
  } else {
    evidence = evidenceAll.slice(0, MAX_EVIDENCE_PER_FINDING);
  }

  return {
    rule,
    ip,
    severity,
    firstSeen,
    lastSeen,
    count: evidenceAll.length,
    evidence,
    mitre,
  };
}

function isLoginPath(pathname: string): boolean {
  const loginPaths: readonly string[] = DETECTION_CONFIG.bruteForce.loginPaths;
  return loginPaths.includes(pathname);
}

function isEnvOrGitPath(pathname: string): boolean {
  const { envSegment, gitSegment } = DETECTION_CONFIG.sensitivePath;
  const segments = pathname.split('/').filter(Boolean);
  return segments.some(
    (seg) => seg === envSegment || seg.startsWith(`${envSegment}.`) || seg === gitSegment,
  );
}

function isSensitiveTarget(decodedPath: string, pathname: string): boolean {
  const { wpLoginPath, phpMyAdminPath, traversalTokens } = DETECTION_CONFIG.sensitivePath;
  if (isEnvOrGitPath(pathname)) return true;
  if (pathname === wpLoginPath) return true;
  if (pathname === phpMyAdminPath || pathname.startsWith(`${phpMyAdminPath}/`)) return true;
  if (traversalTokens.some((token) => decodedPath.includes(token))) return true;
  return false;
}

function detectBruteForceForIp(ip: string, items: DecodedEntry[]): Finding | null {
  const { windowMs, postThreshold, authStatusThreshold, authStatuses, mitre } =
    DETECTION_CONFIG.bruteForce;

  const loginPosts: LogEntry[] = [];
  const authFailures: LogEntry[] = [];

  for (const { entry, decodedPathname } of items) {
    if (entry.method === 'POST' && isLoginPath(decodedPathname)) {
      loginPosts.push(entry);
    }
    if ((authStatuses as readonly number[]).includes(entry.status)) {
      authFailures.push(entry);
    }
  }

  const triggeredPosts = collectWindowEvents(loginPosts, windowMs, postThreshold);
  const triggeredAuth = collectWindowEvents(authFailures, windowMs, authStatusThreshold);

  if (triggeredPosts.length === 0 && triggeredAuth.length === 0) {
    return null;
  }

  const combined = deduplicateSorted([...triggeredPosts, ...triggeredAuth]);
  const severity: Severity = combined.length >= 50 ? 'high' : 'medium';
  return buildFinding('brute-force', ip, severity, combined, mitre);
}

function detectSensitivePathForIp(ip: string, items: DecodedEntry[]): Finding | null {
  const matched: DecodedEntry[] = [];
  const highExposureEntries: LogEntry[] = [];

  for (const item of items) {
    if (isSensitiveTarget(item.decodedPath, item.decodedPathname)) {
      matched.push(item);
      if (
        item.entry.status >= 200 &&
        item.entry.status < 300 &&
        isEnvOrGitPath(item.decodedPathname)
      ) {
        highExposureEntries.push(item.entry);
      }
    }
  }

  if (matched.length === 0) return null;

  let severity: Severity = 'medium';
  if (highExposureEntries.length > 0) {
    severity = 'high';
  } else if (
    matched.length === 1 &&
    matched[0]!.entry.method === 'GET' &&
    matched[0]!.decodedPathname === DETECTION_CONFIG.sensitivePath.wpLoginPath
  ) {
    severity = 'low';
  }

  return buildFinding(
    'sensitive-path',
    ip,
    severity,
    matched.map((m) => m.entry),
    DETECTION_CONFIG.sensitivePath.mitre,
    highExposureEntries,
  );
}

function detectScannerForIp(ip: string, items: DecodedEntry[]): Finding | null {
  const { userAgentTokens, notFoundWindowMs, notFoundThreshold, mitre } =
    DETECTION_CONFIG.scanner;

  const uaMatches: LogEntry[] = [];
  const notFoundEntries: LogEntry[] = [];

  for (const { entry } of items) {
    const uaLower = entry.userAgent.toLowerCase();
    if (userAgentTokens.some((token) => uaLower.includes(token))) {
      uaMatches.push(entry);
    }
    if (entry.status === 404) {
      notFoundEntries.push(entry);
    }
  }

  const floodMatches = collectWindowEvents(notFoundEntries, notFoundWindowMs, notFoundThreshold);

  if (uaMatches.length === 0 && floodMatches.length === 0) {
    return null;
  }

  const combined = deduplicateSorted([...uaMatches, ...floodMatches]);
  const severity: Severity = uaMatches.length > 0 || floodMatches.length >= 100 ? 'high' : 'medium';
  return buildFinding('scanner', ip, severity, combined, mitre);
}

/**
 * Runs all detection rules against parsed log entries.
 * Decodes paths safely and sorts entries by timestamp before evaluation.
 */
export function detect(entries: LogEntry[]): Finding[] {
  if (entries.length === 0) return [];

  const sorted = [...entries].sort((a, b) => a.time - b.time || a.line - b.line);
  const byIp = new Map<string, DecodedEntry[]>();

  for (const entry of sorted) {
    const decodedPath = safeDecodeURIComponent(entry.path);
    const decodedPathname = getPathname(decodedPath);
    const list = byIp.get(entry.ip);
    const item: DecodedEntry = { entry, decodedPath, decodedPathname };
    if (list) {
      list.push(item);
    } else {
      byIp.set(entry.ip, [item]);
    }
  }

  const findings: Finding[] = [];
  for (const [ip, items] of byIp.entries()) {
    const bf = detectBruteForceForIp(ip, items);
    if (bf) findings.push(bf);

    const sp = detectSensitivePathForIp(ip, items);
    if (sp) findings.push(sp);

    const sc = detectScannerForIp(ip, items);
    if (sc) findings.push(sc);
  }

  findings.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      b.count - a.count ||
      a.firstSeen - b.firstSeen,
  );

  return findings;
}
