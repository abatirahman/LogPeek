import type { LogEntry } from '../types/log';
import { isValidIp } from './ip';

const MONTHS: Record<string, number> = {
  Jan: 0,
  Feb: 1,
  Mar: 2,
  Apr: 3,
  May: 4,
  Jun: 5,
  Jul: 6,
  Aug: 7,
  Sep: 8,
  Oct: 9,
  Nov: 10,
  Dec: 11,
};

const TIMESTAMP_RE =
  /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-])(\d{2})(\d{2})$/;

const TIMESTAMP_ANCHOR_RE =
  /\[(\d{2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "/g;

/**
 * Decodes valid percent-encoded sequences without throwing on malformed '%' sequences.
 * When a run fails UTF-8 decoding, ASCII escapes (%00-%7F) in that run are still decoded.
 */
export function safeDecodeURIComponent(value: string): string {
  return value.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      return seq.replace(/%([0-7][0-9a-fA-F])/g, (_, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
      );
    }
  });
}

function parseCombinedTimestamp(rawTime: string): number | null {
  const match = TIMESTAMP_RE.exec(rawTime);
  if (!match) return null;

  const [, dayStr, monthStr, yearStr, hourStr, minStr, secStr, signStr, tzHourStr, tzMinStr] =
    match;

  const month = monthStr ? MONTHS[monthStr] : undefined;
  if (month === undefined) return null;

  const day = Number(dayStr);
  const year = Number(yearStr);
  const hour = Number(hourStr);
  const minute = Number(minStr);
  const second = Number(secStr);
  const tzHour = Number(tzHourStr);
  const tzMinute = Number(tzMinStr);

  if (
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 59 ||
    tzHour > 23 ||
    tzMinute > 59
  ) {
    return null;
  }

  const utcBase = Date.UTC(year, month, day, hour, minute, second);
  const check = new Date(utcBase);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month ||
    check.getUTCDate() !== day
  ) {
    return null;
  }

  const offsetMs = (tzHour * 60 + tzMinute) * 60 * 1000;
  return signStr === '+' ? utcBase - offsetMs : utcBase + offsetMs;
}

function isSpace(ch: string | undefined): boolean {
  return ch === ' ' || ch === '\t';
}

function skipSpaces(str: string, start: number): number {
  let i = start;
  while (i < str.length && isSpace(str[i])) {
    i++;
  }
  return i;
}

function readToken(str: string, start: number): [string, number] | null {
  let i = start;
  while (i < str.length && !isSpace(str[i])) {
    i++;
  }
  if (i === start) return null;
  return [str.slice(start, i), i];
}

function readQuoted(str: string, start: number): [string, number] | null {
  if (str[start] !== '"') return null;
  let i = start + 1;
  while (i < str.length) {
    const ch = str[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === '"') {
      return [str.slice(start + 1, i), i + 1];
    }
    i++;
  }
  return null;
}

function parseRequestField(requestStr: string): { method: string; path: string } {
  const trimmed = requestStr.trimStart();
  if (trimmed === '') {
    return { method: '-', path: requestStr };
  }

  const spaceIdx = trimmed.search(/\s/);
  if (spaceIdx === -1) {
    return { method: '-', path: requestStr };
  }

  const method = trimmed.slice(0, spaceIdx);
  const afterMethod = trimmed.slice(spaceIdx + 1);
  const path = afterMethod.replace(/ HTTP\/\d+(?:\.\d+)?$/, '');
  return { method, path };
}

function parseRemainderAfterTimestamp(
  raw: string,
  quoteStart: number,
  ip: string,
  time: number,
  line: number,
): LogEntry | null {
  const reqQuoted = readQuoted(raw, quoteStart);
  if (!reqQuoted) return null;
  const [requestStr, afterReq] = reqQuoted;

  let pos = skipSpaces(raw, afterReq);
  if (pos === afterReq) return null;

  const statusTok = readToken(raw, pos);
  if (!statusTok) return null;
  const [statusStr, afterStatus] = statusTok;
  if (!/^\d{3}$/.test(statusStr)) return null;
  const status = Number(statusStr);
  if (status < 100 || status > 599) return null;

  pos = skipSpaces(raw, afterStatus);
  if (pos === afterStatus) return null;

  const bytesTok = readToken(raw, pos);
  if (!bytesTok) return null;
  const [bytesStr, afterBytes] = bytesTok;
  let bytes = 0;
  if (bytesStr !== '-') {
    if (!/^\d+$/.test(bytesStr)) return null;
    bytes = Number(bytesStr);
  }

  pos = skipSpaces(raw, afterBytes);
  if (pos === afterBytes) return null;

  const refererQuoted = readQuoted(raw, pos);
  if (!refererQuoted) return null;
  const [referer, afterReferer] = refererQuoted;

  pos = skipSpaces(raw, afterReferer);
  if (pos === afterReferer) return null;

  const uaQuoted = readQuoted(raw, pos);
  if (!uaQuoted) return null;
  const [userAgent, afterUa] = uaQuoted;

  if (afterUa < raw.length && !isSpace(raw[afterUa]) && raw[afterUa] !== '\r') {
    return null;
  }

  const { method, path } = parseRequestField(requestStr);

  return {
    line,
    ip,
    time,
    method,
    path,
    status,
    bytes,
    referer,
    userAgent,
    raw,
  };
}

/**
 * Parses a single Nginx/Apache "combined" access log line in O(N) time.
 * Returns null if the line is empty or malformed.
 */
export function parseLine(raw: string, line: number): LogEntry | null {
  if (!raw || raw.trim() === '') return null;

  let pos = skipSpaces(raw, 0);

  const ipTok = readToken(raw, pos);
  if (!ipTok) return null;
  const [ip, afterIp] = ipTok;
  if (!isValidIp(ip)) return null;

  pos = skipSpaces(raw, afterIp);
  if (pos === afterIp) return null;

  const identTok = readToken(raw, pos);
  if (!identTok) return null;
  pos = skipSpaces(raw, identTok[1]);
  if (pos === identTok[1]) return null;

  const anchorRe = new RegExp(TIMESTAMP_ANCHOR_RE.source, 'g');
  anchorRe.lastIndex = pos;

  let match: RegExpExecArray | null;
  while ((match = anchorRe.exec(raw)) !== null) {
    const matchStart = match.index;
    const remoteUser = raw.slice(pos, matchStart).trim();
    if (remoteUser === '') continue;

    const time = parseCombinedTimestamp(match[1] ?? '');
    if (time === null) continue;

    // The opening '"' of the request is the last character of the anchor match
    const quoteStart = matchStart + match[0].length - 1;
    const entry = parseRemainderAfterTimestamp(raw, quoteStart, ip, time, line);
    if (entry) return entry;
  }

  return null;
}
