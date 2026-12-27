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

const COMBINED_LOG_RE =
  /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"((?:\\.|[^"\\])*)"\s+(\d{3})\s+(\S+)\s+"((?:\\.|[^"\\])*)"\s+"((?:\\.|[^"\\])*)"\s*$/;

const TIMESTAMP_RE =
  /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-])(\d{2})(\d{2})$/;

/**
 * Decodes valid percent-encoded sequences without throwing on malformed '%' sequences.
 */
export function safeDecodeURIComponent(value: string): string {
  return value.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      return seq;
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

/**
 * Parses a single Nginx/Apache "combined" access log line.
 * Returns null if the line is empty or malformed.
 */
export function parseLine(raw: string, line: number): LogEntry | null {
  if (!raw || raw.trim() === '') return null;

  const match = COMBINED_LOG_RE.exec(raw);
  if (!match) return null;

  const [, ip, timeStr, requestStr, statusStr, bytesStr, referer, userAgent] = match;
  if (!ip || !timeStr || requestStr === undefined || !statusStr || !bytesStr) {
    return null;
  }

  if (!isValidIp(ip)) return null;

  const time = parseCombinedTimestamp(timeStr);
  if (time === null) return null;

  const reqParts = requestStr.trim().split(/\s+/);
  const method = reqParts[0];
  const path = reqParts[1];
  if (!method || !path) return null;

  const status = Number(statusStr);
  if (!Number.isInteger(status) || status < 100 || status > 599) return null;

  let bytes = 0;
  if (bytesStr !== '-') {
    if (!/^\d+$/.test(bytesStr)) return null;
    bytes = Number(bytesStr);
  }

  return {
    line,
    ip,
    time,
    method,
    path,
    status,
    bytes,
    referer: referer ?? '-',
    userAgent: userAgent ?? '-',
    raw,
  };
}
