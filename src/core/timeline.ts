import type { LogEntry, TrafficBucket } from '../types/log';

export type MatchedTimelineEvent = {
  line: number;
  time: number;
};

/**
 * Aggregates all parsed log entries and all matched finding events into fixed-width time buckets.
 */
export function buildTimeline(
  entries: LogEntry[],
  matchedEvents: MatchedTimelineEvent[],
  maxBuckets = 24,
): TrafficBucket[] {
  if (entries.length === 0) return [];

  let minTime = entries[0]!.time;
  let maxTime = entries[0]!.time;
  for (let i = 1; i < entries.length; i++) {
    const t = entries[i]!.time;
    if (t < minTime) minTime = t;
    if (t > maxTime) maxTime = t;
  }

  const spanMs = maxTime - minTime;
  const bucketCount =
    spanMs === 0 ? 1 : Math.min(maxBuckets, Math.max(6, Math.ceil(spanMs / 60_000)));
  const bucketSize = spanMs === 0 ? 60_000 : Math.max(1000, Math.ceil((spanMs + 1) / bucketCount));

  const buckets: TrafficBucket[] = Array.from({ length: bucketCount }, (_, i) => ({
    startTime: minTime + i * bucketSize,
    endTime: minTime + (i + 1) * bucketSize,
    totalRequests: 0,
    error4xx5xx: 0,
    findingEvents: 0,
  }));

  for (const entry of entries) {
    const idx = Math.min(bucketCount - 1, Math.floor((entry.time - minTime) / bucketSize));
    const bucket = buckets[idx]!;
    bucket.totalRequests++;
    if (entry.status >= 400) {
      bucket.error4xx5xx++;
    }
  }

  const seenFindingLines = new Set<number>();
  for (const ev of matchedEvents) {
    if (seenFindingLines.has(ev.line)) continue;
    seenFindingLines.add(ev.line);
    const idx = Math.min(bucketCount - 1, Math.floor((ev.time - minTime) / bucketSize));
    buckets[idx]!.findingEvents++;
  }

  return buckets;
}
