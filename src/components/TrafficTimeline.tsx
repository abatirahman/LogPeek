import { useEffect, useRef, useState } from 'react';
import { formatCount } from '../core/format';
import type { TrafficBucket } from '../types/log';

function formatAxisLabel(ms: number, includeDate: boolean): string {
  const iso = new Date(ms).toISOString();
  return includeDate ? `${iso.slice(5, 10)} ${iso.slice(11, 16)}` : iso.slice(11, 16);
}

export function TrafficTimeline({ buckets }: { buckets: TrafficBucket[] }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [containerWidth, setContainerWidth] = useState(640);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const updateWidth = () => {
      if (el.clientWidth > 0) {
        setContainerWidth(el.clientWidth);
      }
    };
    updateWidth();

    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver((entries) => {
      const width = entries[0]?.contentRect.width;
      if (width && width > 0) {
        setContainerWidth(Math.floor(width));
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  if (buckets.length === 0) return null;

  const svgWidth = Math.max(280, containerWidth);
  const height = 188;
  const maxTotal = Math.max(1, ...buckets.map((b) => b.totalRequests));
  const maxLabel = formatCount(maxTotal);
  const padLeft = Math.max(40, maxLabel.length * 8 + 12);
  const padRight = 10;
  const padTop = 22;
  const padBottom = 28;
  const plotW = Math.max(100, svgWidth - padLeft - padRight);
  const plotH = height - padTop - padBottom;

  const step = plotW / buckets.length;
  const barW = Math.max(3, Math.min(26, step * 0.7));

  const firstStart = buckets[0]!.startTime;
  const lastEnd = buckets[buckets.length - 1]!.endTime;
  const spansMultipleDays =
    new Date(firstStart).toISOString().slice(0, 10) !==
    new Date(lastEnd).toISOString().slice(0, 10);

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

      <div ref={containerRef} className="w-full">
        <svg
          width={svgWidth}
          height={height}
          viewBox={`0 0 ${svgWidth} ${height}`}
          className="block w-full"
          role="img"
          aria-label={`Traffic timeline across ${buckets.length} time buckets, peak ${maxLabel} requests`}
        >
          <defs>
            <pattern id="error-hatch" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
              <rect width="5" height="5" fill="var(--chart-error)" fillOpacity="0.25" />
              <line x1="0" y1="0" x2="0" y2="5" stroke="var(--chart-error)" strokeWidth="2" />
            </pattern>
          </defs>

          <line x1={padLeft} y1={padTop} x2={svgWidth - padRight} y2={padTop} stroke="var(--border)" strokeDasharray="3 3" />
          <line x1={padLeft} y1={padTop + plotH} x2={svgWidth - padRight} y2={padTop + plotH} stroke="var(--border)" />

          <text x={padLeft - 6} y={padTop + 4} textAnchor="end" fontSize="12" fill="var(--text-muted)">
            {maxLabel}
          </text>
          <text x={padLeft - 6} y={padTop + plotH} textAnchor="end" fontSize="12" fill="var(--text-muted)">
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
                  {`${formatAxisLabel(bucket.startTime, spansMultipleDays)}–${formatAxisLabel(bucket.endTime, spansMultipleDays)} UTC: ${formatCount(bucket.totalRequests)} requests, ${formatCount(bucket.error4xx5xx)} 4xx/5xx, ${formatCount(bucket.findingEvents)} finding events`}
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
                    points={`${xCenter},${padTop - 13} ${xCenter + 4.5},${padTop - 8.5} ${xCenter},${padTop - 4} ${xCenter - 4.5},${padTop - 8.5}`}
                    fill="var(--chart-finding)"
                  />
                )}
              </g>
            );
          })}

          <text x={padLeft} y={height - 6} textAnchor="start" fontSize="12" fill="var(--text-muted)">
            {formatAxisLabel(firstStart, spansMultipleDays)}
          </text>
          <text x={svgWidth - padRight} y={height - 6} textAnchor="end" fontSize="12" fill="var(--text-muted)">
            {formatAxisLabel(lastEnd, spansMultipleDays)}
          </text>
        </svg>
      </div>
    </section>
  );
}
