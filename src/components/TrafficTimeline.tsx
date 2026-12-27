import type { TrafficBucket } from '../types/log';

function formatShortUtc(ms: number): string {
  return new Date(ms).toISOString().slice(11, 16);
}

export function TrafficTimeline({ buckets }: { buckets: TrafficBucket[] }) {
  if (buckets.length === 0) return null;

  const width = 680;
  const height = 180;
  const padLeft = 40;
  const padRight = 12;
  const padTop = 20;
  const padBottom = 26;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const maxTotal = Math.max(1, ...buckets.map((b) => b.totalRequests));
  const step = plotW / buckets.length;
  const barW = Math.max(4, Math.min(24, step * 0.7));

  return (
    <section aria-label="Traffic timeline" className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-[var(--text)]">Traffic Timeline (UTC)</h2>
        <div className="flex flex-wrap items-center gap-4 text-xs text-[var(--text-muted)]">
          <span className="inline-flex items-center gap-1.5">
            <svg width="12" height="12" aria-hidden="true">
              <rect width="12" height="12" rx="2" fill="var(--chart-total)" />
            </svg>
            Total requests
          </span>
          <span className="inline-flex items-center gap-1.5">
            <svg width="12" height="12" aria-hidden="true">
              <defs>
                <pattern id="legend-hatch" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
                  <rect width="4" height="4" fill="var(--chart-error)" fillOpacity="0.25" />
                  <line x1="0" y1="0" x2="0" y2="4" stroke="var(--chart-error)" strokeWidth="2" />
                </pattern>
              </defs>
              <rect width="12" height="12" rx="2" fill="url(#legend-hatch)" stroke="var(--chart-error)" strokeWidth="1" />
            </svg>
            4xx/5xx responses
          </span>
          <span className="inline-flex items-center gap-1.5">
            <svg width="12" height="12" aria-hidden="true">
              <polygon points="6,1 11,6 6,11 1,6" fill="var(--chart-finding)" />
            </svg>
            Matched finding events
          </span>
        </div>
      </div>

      <div className="w-full overflow-x-auto">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="h-44 w-full min-w-[320px]"
          role="img"
          aria-label={`Traffic timeline across ${buckets.length} time buckets, peak ${maxTotal} requests`}
        >
          <defs>
            <pattern id="error-hatch" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
              <rect width="5" height="5" fill="var(--chart-error)" fillOpacity="0.25" />
              <line x1="0" y1="0" x2="0" y2="5" stroke="var(--chart-error)" strokeWidth="2" />
            </pattern>
          </defs>

          {/* Baseline and max guide */}
          <line x1={padLeft} y1={padTop} x2={width - padRight} y2={padTop} stroke="var(--border)" strokeDasharray="3 3" />
          <line x1={padLeft} y1={padTop + plotH} x2={width - padRight} y2={padTop + plotH} stroke="var(--border)" />

          <text x={padLeft - 6} y={padTop + 4} textAnchor="end" fontSize="10" fill="var(--text-muted)">
            {maxTotal}
          </text>
          <text x={padLeft - 6} y={padTop + plotH} textAnchor="end" fontSize="10" fill="var(--text-muted)">
            0
          </text>

          {buckets.map((bucket, i) => {
            const xCenter = padLeft + i * step + step / 2;
            const x = xCenter - barW / 2;
            const totalH = (bucket.totalRequests / maxTotal) * plotH;
            const errH = (bucket.error4xx5xx / maxTotal) * plotH;

            return (
              <g key={bucket.startTime}>
                <title>
                  {`${formatShortUtc(bucket.startTime)}–${formatShortUtc(bucket.endTime)} UTC: ${bucket.totalRequests} requests, ${bucket.error4xx5xx} 4xx/5xx, ${bucket.findingEvents} finding events`}
                </title>
                <rect
                  x={x}
                  y={padTop + plotH - totalH}
                  width={barW}
                  height={totalH}
                  rx="2"
                  fill="var(--chart-total)"
                  fillOpacity="0.85"
                />
                {errH > 0 && (
                  <rect
                    x={x}
                    y={padTop + plotH - errH}
                    width={barW}
                    height={errH}
                    rx="1"
                    fill="url(#error-hatch)"
                    stroke="var(--chart-error)"
                    strokeWidth="0.75"
                  />
                )}
                {bucket.findingEvents > 0 && (
                  <polygon
                    points={`${xCenter},${padTop - 12} ${xCenter + 4.5},${padTop - 7.5} ${xCenter},${padTop - 3} ${xCenter - 4.5},${padTop - 7.5}`}
                    fill="var(--chart-finding)"
                  />
                )}
              </g>
            );
          })}

          <text x={padLeft} y={height - 6} textAnchor="start" fontSize="10" fill="var(--text-muted)">
            {formatShortUtc(buckets[0]!.startTime)}
          </text>
          <text x={width - padRight} y={height - 6} textAnchor="end" fontSize="10" fill="var(--text-muted)">
            {formatShortUtc(buckets[buckets.length - 1]!.endTime)}
          </text>
        </svg>
      </div>
    </section>
  );
}
