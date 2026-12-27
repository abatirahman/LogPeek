# LogPeek

**LogPeek** is an open-source, client-side web application that turns an Nginx or Apache "combined" access log into a readable incident summary.

**Live demo:** [https://logpeek.vercel.app](https://logpeek.vercel.app)

**Your log never leaves this device.** All parsing, detection, rule generation, and Markdown export happen strictly in your browser inside a Web Worker. There is no backend, database, analytics, or runtime network request (`connect-src 'none'` in production).

![LogPeek sample incident summary](docs/screenshot.png)

---

## Usage

1. Open LogPeek in a modern browser.
2. Drop an Nginx/Apache combined access log (`.log` / `.txt`, up to 50 MB) onto the drop zone, click **Select log file**, or click **Load sample log** to inspect a synthetic example using documentation IPs (`203.0.113.0/24` and `198.51.100.0/24`).
3. Review the compact summary strip, expandable findings with per-row evidence and raw log toggles, top offending IPs, and the interactive UTC traffic timeline (hover or focus any bar to inspect per-bucket counts).
4. Optionally tick public IPs in **Nginx Deny Rules** to generate `deny <ip>;` directives, or click **Download Markdown** / **Copy Markdown** to export an escaped incident report.

### Local Development & Build

```bash
npm install
npm run dev      # Start local Vite dev server
npm test         # Run Vitest unit & component tests
npm run build    # Type-check and build static production bundle in dist/
```

---

## Detection Rules & Thresholds

All thresholds are centralized in [`src/config/rules.ts`](src/config/rules.ts). Findings describe observed **attempts** and never claim a confirmed compromise.

| Rule | MITRE ATT&CK | Threshold / Condition | Severity |
| --- | --- | --- | --- |
| **Brute-force** | `T1110` | `>= 10` `POST` requests to `/login`, `/wp-login.php`, `/admin/login`, or `/api/auth` (any HTTP status, including `200`) **or** `>= 10` `401`/`403` responses from one IP within **5 minutes**. Labeled as *suspected*. | `medium` (`high` at `>= 50` events) |
| **Sensitive-path** | `T1595` | Requests targeting `.env` / `.env.<suffix>` / `.git` path segments, `/wp-login.php`, `/phpmyadmin`, or path traversal (`../`, including URL-encoded forms). | `low` (single `GET /wp-login.php`), `high` (`2xx` on `.env` or `.git` — *needs checking*), `medium` (all others) |
| **Scanner** | `T1595` | User-Agent containing `sqlmap`, `nikto`, `nuclei`, `nmap`, or `masscan` (case-insensitive) **or** `>= 30` responses with status `404` from one IP within **1 minute**. | `high` (scanner UA or `>= 100` `404`s), `medium` (`30–99` `404`s) |

---

## Limitations

- **Combined format only**: Only standard Nginx/Apache "combined" access logs are parsed. `auth.log`, JSON Lines, or custom log formats are skipped as malformed.
- **File & line caps**: Files over **50 MB** are rejected; individual lines over **64 KB** are counted as malformed once and discarded without buffering.
- **Evidence cap**: Each finding retains up to **100** evidence lines in memory (prioritizing `2xx` `.env`/`.git` hits). Total counts and the traffic timeline still reflect all parsed entries.
- **Timeline label density**: Matched-event count labels above timeline bars automatically hide when adjacent labels would collide on narrow viewports; hovering or focusing any bar still displays every bucket's exact counts in the readout.
- **Reverse proxies, CDNs, and shared NAT**: If your web server logs a CDN, load balancer, or reverse-proxy IP instead of the client IP, generated `deny` rules would target the proxy. Always verify IPs before blocking and run `nginx -t` before reloading Nginx.
- **Not a guarantee of safety**: Finding zero matches means none of the three MVP rules triggered on the parsed lines; **this does not prove the server is safe**.

---

## License

MIT — see [LICENSE](LICENSE).
