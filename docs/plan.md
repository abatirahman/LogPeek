# LogPeek — Implementation Plan

LogPeek is a client-side, zero-backend web application that turns an Nginx/Apache "combined" access log into a readable incident summary. All parsing, detection, rule generation, and export happen strictly in the browser.

---

## 1. Architecture & File Map

```text
LogPeek/
├── docs/
│   └── plan.md                     # This implementation plan
├── index.html                      # Entry HTML, theme init, production CSP meta/headers
├── package.json                    # Minimal dependencies (Vite, React, TS, Tailwind, Vitest)
├── tsconfig.json                   # Strict TypeScript config
├── vite.config.ts                  # Vite + Tailwind + Vitest config
├── vercel.json                     # Static deploy config + production CSP HTTP headers
├── LICENSE                         # MIT License
├── README.md                       # Usage, architecture, security model, and limitations
└── src/
    ├── main.tsx                    # React entrypoint
    ├── App.tsx                     # Single-page layout, theme toggle, worker orchestration
    ├── index.css                   # Tailwind CSS + semantic color tokens (light/dark) + reduced-motion
    ├── types/
    │   └── log.ts                  # Core types: LogEntry, Finding, ParseResult, AnalysisSummary, WorkerMessages
    ├── config/
    │   └── rules.ts                # Centralized detection thresholds, paths, scanner signatures, limits (50 MB)
    ├── core/
    │   ├── ip.ts                   # IPv4/IPv6 validation, normalization, private/loopback/reserved checks
    │   ├── parser.ts               # Combined log format parser (`parseLine`), safe percent-decoding, timestamp/TZ
    │   ├── detectors.ts            # `detect(entries)` + brute-force, sensitive-path, scanner rules
    │   ├── timeline.ts             # Buckets LogEntry timestamps into traffic + finding intervals for SVG chart
    │   ├── rulesExport.ts          # Nginx `deny` rule generator (validated public IPs only + CDN/proxy warning)
    │   └── markdownExport.ts       # Escaped Markdown incident report generator
    ├── data/
    │   └── sampleLog.ts            # Synthetic sample log using 203.0.113.0/24 & 198.51.100.0/24
    ├── worker/
    │   └── analyze.worker.ts       # Streaming FileReader/ReadableStream parser, progress, cancel, 50 MB guard
    └── components/
        ├── Icons.tsx               # Inline SVG icons (no emoji)
        ├── Header.tsx              # App title, privacy statement ("Your log never leaves this device."), theme toggle
        ├── DropZone.tsx            # Drag-and-drop + keyboard-accessible file button + Sample Log button + progress/cancel
        ├── SummaryCards.tsx        # Total lines, parsed, malformed count, unique IPs, findings by severity
        ├── TrafficTimeline.tsx     # Plain SVG timeline with legend + non-color visual encoding (markers/patterns)
        ├── TopOffendingIps.tsx     # Ranked table of offending IPs with request/finding counts
        ├── FindingsList.tsx        # Findings list with severity badges, MITRE IDs, and expandable evidence
        ├── NginxRulesPanel.tsx     # Generated `deny` rules, copy button, CDN/reverse-proxy warning
        └── ExportPanel.tsx         # Download/copy Markdown report
```

Test files will live alongside source modules (`*.test.ts` / `*.test.tsx`) and run via Vitest.

---

## 2. Core Interfaces & Contracts

### Core Domain Types (`src/types/log.ts`)
```ts
export type LogEntry = {
  line: number;
  ip: string;
  time: number;       // Unix epoch ms (UTC-normalized from log offset)
  method: string;
  path: string;
  status: number;
  bytes: number;
  referer: string;
  userAgent: string;
  raw: string;
};

export type FindingRule = 'brute-force' | 'sensitive-path' | 'scanner';
export type Severity = 'low' | 'medium' | 'high';

export type Finding = {
  rule: FindingRule;
  ip: string;
  severity: Severity;
  firstSeen: number;
  lastSeen: number;
  count: number;
  evidence: LogEntry[];
  mitre: string;
};
```

### Key Functions
- `parseLine(raw: string, line: number): LogEntry | null` (`src/core/parser.ts`)
  - Parses Nginx/Apache combined format: `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`.
  - Handles IPv4/IPv6, `-` bytes, missing/empty referer or UA, HTTP/1.0–HTTP/2/HTTP/3, and timezone offsets (`+0000`, `-0700`, etc.) into UTC epoch ms.
  - Safely decodes percent-encoded paths without throwing on malformed `%` sequences.
  - Returns `null` for malformed lines.
- `detect(entries: LogEntry[]): Finding[]` (`src/core/detectors.ts`)
  - Sorts or handles out-of-order timestamps accurately per-IP sliding window.
  - Applies thresholds from `src/config/rules.ts`.
  - Describes all findings as "attempts" / "suspected" (never claims compromise).
- `generateNginxDenyRules(findings: Finding[]): { rules: string; excludedPrivateCount: number; includedIps: string[] }` (`src/core/rulesExport.ts`)
  - Validates IPv4/IPv6 syntax strictly and excludes loopback, private (RFC 1918, RFC 4193 ULA), link-local, and unspecified addresses.
- `generateMarkdownReport(summary: AnalysisResult): string` (`src/core/markdownExport.ts`)
  - Escapes all attacker-controlled strings (paths, user-agents, referers, raw lines) for backticks, pipes, Markdown links, and HTML characters (`<`, `>`, `&`).

### Worker Protocol (`src/worker/analyze.worker.ts`)
- Main -> Worker:
  - `{ type: 'analyze-file'; file: File }`
  - `{ type: 'analyze-text'; text: string; name: string }` (used for sample log)
  - `{ type: 'cancel' }`
- Worker -> Main:
  - `{ type: 'progress'; bytesRead: number; totalBytes: number; linesProcessed: number }`
  - `{ type: 'complete'; result: AnalysisResult }`
  - `{ type: 'error'; code: 'FILE_TOO_LARGE' | 'EMPTY_FILE' | 'WRONG_FORMAT' | 'CANCELLED' | 'UNKNOWN'; message: string }`

---

## 3. Dependencies

To keep tooling light for low-spec hardware and maintain zero runtime third-party requests:
- **Runtime:** `react`, `react-dom`
- **Dev/Build:** `vite`, `@vitejs/plugin-react`, `typescript`, `tailwindcss`, `@tailwindcss/vite`, `vitest`
- **Testing (lightweight):** `@testing-library/react` + `jsdom` (only if approved for UI component tests; core logic tests run in Node with zero DOM overhead).

---

## 4. Ordered Tasks (TDD Workflow)

Each task follows: **failing test -> implementation -> passing test -> git commit**.

### Task 1: Scaffold and Parser
- Initialize Vite + React + TypeScript (`strict: true`) + Tailwind CSS + Vitest.
- Create `src/types/log.ts`, `src/config/rules.ts`, `src/core/ip.ts`, and `src/core/parser.ts`.
- Tests:
  - Valid Nginx/Apache combined lines (IPv4, IPv6, `-` bytes, empty referer/UA, HTTP/2).
  - Malformed lines return `null`.
  - Invalid percent-encoding (e.g. `/%E0%A4%A`, `/%ZZ`) does not throw.
  - Different timezone offsets (`+0000`, `-0500`, `+0700`) normalize to accurate UTC epoch ms.

### Task 2: Three Detectors
- Implement `src/core/detectors.ts` using thresholds from `src/config/rules.ts`:
  - **Brute-force (T1110):** >= 10 POSTs to `/login`, `/wp-login.php`, `/admin/login`, `/api/auth` (any status, including 200) OR >= 10 `401`/`403` responses from one IP within 5 minutes. Labeled "suspected".
  - **Sensitive-path (T1595):** requests for `/.env`, `/.git/`, `/wp-login.php`, `/phpmyadmin`, or path traversal (`../`, `%2e%2e%2f`, `%2e%2e/`, `..%2f`, etc., safely decoded). Single `GET /wp-login.php` = `low`; 2xx to `/.env` or `/.git/` = `high`; other sensitive-path attempts = `medium`.
  - **Scanner (T1595):** User-Agent containing `sqlmap`, `nikto`, `nuclei`, `nmap`, or `masscan` (case-insensitive), OR >= 30 `404` responses from one IP within 1 minute.
- Tests:
  - Each rule triggers at exact threshold and does not trigger below threshold.
  - Brute-force counts 200 POSTs; labels as suspected.
  - Sensitive-path severity tiers (`low` for single `GET /wp-login.php`, `high` for 2xx on `/.env` or `/.git/`).
  - Out-of-order timestamps are handled properly in sliding-window checks.
  - Invalid percent-encoding in traversal checks does not throw.

### Task 3: Worker and File Streaming
- Implement `src/worker/analyze.worker.ts` using `file.stream()` (`ReadableStream` + `TextDecoder` with `stream: true` and chunked line splitting).
- Reject files > 50 MB immediately with a clear message.
- Reject empty files (0 bytes or whitespace only) and wrong-format files (0 valid lines parsed out of non-empty input) with clear messages.
- Track and report malformed line counts and progress (`bytesRead`, `totalBytes`, `linesProcessed`), and support cooperative cancellation.
- Create `src/data/sampleLog.ts` using documentation IPs (`203.0.113.0/24`, `198.51.100.0/24`) triggering all three rules.
- Tests:
  - Streaming line splitter / analyzer logic: > 50 MB rejection, empty file, wrong format, malformed line counting, cancellation, out-of-order timestamps, and 50,000-line performance/responsiveness test.
  - Sample log triggers all three rules.

### Task 4: Dashboard UI
- Implement semantic light/dark theme tokens in `src/index.css` (contrast >= 4.5:1, visible focus rings, `prefers-reduced-motion` support, system font + monospace for log lines, no horizontal scroll from 360 px).
- Implement `Icons.tsx`, `Header.tsx` ("Your log never leaves this device."), `DropZone.tsx` (drag/drop + file button + sample log button + progress bar + cancel), `SummaryCards.tsx`, `TrafficTimeline.tsx` (plain SVG with legend and shape/pattern differentiation beyond color), `TopOffendingIps.tsx`, and `FindingsList.tsx` (text-only rendering, expandable evidence, "attempts" phrasing).
- Wire `App.tsx` to the Web Worker.
- Tests:
  - Timeline bucketing unit tests.
  - UI rendering & security tests verifying a User-Agent or path containing HTML or Markdown (`<script>`, `<img onerror=...>`, `[link](url)`, etc.) is rendered as inert text (no `dangerouslySetInnerHTML`).

### Task 5: Rules and Markdown Export
- Implement `src/core/rulesExport.ts` and `NginxRulesPanel.tsx`:
  - Strict IPv4/IPv6 validation; excludes private, loopback, link-local, and invalid IPs.
  - Displays prominent warning that CDN or reverse-proxy IPs must not be blocked.
- Implement `src/core/markdownExport.ts` and `ExportPanel.tsx`:
  - Escapes backticks, pipes, Markdown links, and HTML in all attacker-controlled fields.
- Tests:
  - IP validation & private/loopback exclusion tests: documentation IPs (`203.0.113.0/24`, `198.51.100.0/24`) still produce `deny` rules so the sample log shows output, while private and loopback IPv4 (`10.x`, `172.16-31.x`, `192.168.x`, `127.x`, `169.254.x`) and IPv6 (`::1`, `fe80::`, `fc00::`/`fd00::`) do not.
  - Markdown escaping tests verifying a User-Agent or path containing HTML or Markdown (backticks, pipes, `[text](url)`, `<script>` / HTML tags) is exported as inert text.

### Task 6: CSP, Accessibility Pass, README, and MIT License
- Configure strict Content-Security-Policy (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; worker-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'`) for production in `vercel.json` and production `index.html` build (ensuring Vite dev server still works).
- Accessibility pass: keyboard navigation, ARIA labels/live regions for progress and errors, contrast check (>= 4.5:1), 360 px responsive check.
- Write `README.md` (overview, privacy guarantees, detection rules, limitations such as reverse-proxy/CDN IP caveats and combined-format-only scope, local dev/build commands) and `LICENSE` (MIT).
- Tests & Verification:
  - Verify the CSP applies to the production build only (not dev mode) and includes `worker-src 'self'` so the same-origin worker still loads, alongside `connect-src 'none'`.
  - Final verification: `npm test`, `npm run build`, 50,000-line file responsiveness check, and zero runtime network requests check.
