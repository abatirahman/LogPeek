# LogPeek

**Find suspicious requests in your Nginx or Apache access log, without uploading it anywhere.**

Drop a log file into your browser. LogPeek shows which IP addresses look like they are guessing passwords, probing for secret files or scanning your site, with the log lines that show it.

**[Try the live demo](https://logpeek.vercel.app)** and click **Load sample log**. No file or account needed.

<img width="1027" height="538" alt="logpeek_readme" src="https://github.com/user-attachments/assets/bf0d7125-57f6-42eb-a2ca-6ee949001ff3" />


## When to use it

Your server is slow or behaving oddly, and you have thousands of log lines to read. LogPeek helps you answer:

- **Who is hitting my server suspiciously?** Offending IPs, ranked by severity.
- **What did they try?** The matching requests, with time, path and status code.
- **When did it happen?** A traffic timeline in UTC.
- **What can I do next?** Nginx `deny` rules for the IPs you choose, and a Markdown report.

LogPeek is a quick triage tool. It is not a firewall, live monitoring or a SIEM.

## How to use it

1. Get your access log. Common locations:
   - Nginx: `/var/log/nginx/access.log`
   - Apache (Debian, Ubuntu): `/var/log/apache2/access.log`
   - Apache (RHEL, Fedora): `/var/log/httpd/access_log`
2. Open [LogPeek](https://logpeek.vercel.app) and drop the file in (up to 50 MB).
3. Read the findings and check the evidence before acting on them.

The log must use the **combined** format:

```text
203.0.113.10 - - [10/Oct/2025:14:00:00 +0000] "GET /index.html HTTP/1.1" 200 4210 "https://example.com/" "Mozilla/5.0"
```

## Privacy

Your log is processed in your browser, in a Web Worker. There is no backend, database or analytics, and the production Content Security Policy sets `connect-src 'none'`.

To check this yourself, open your browser's Network tab and analyze the sample. You may see the worker script load from the same site, but nothing is sent out.

## What it detects

| Finding | What triggers it | Severity |
| --- | --- | --- |
| **Suspected brute-force** ([T1110](https://attack.mitre.org/techniques/T1110/)) | From one IP within 5 minutes: 10 or more `POST` requests to `/login`, `/wp-login.php`, `/admin/login` or `/api/auth`, or 10 or more `401`/`403` responses | Medium. High from 50 events |
| **Sensitive path probe** ([T1595](https://attack.mitre.org/techniques/T1595/)) | Requests for `.env`, `.git`, `/wp-login.php`, `/phpmyadmin` or path traversal (`../`, also URL-encoded) | High for a `2xx` response on `.env` or `.git`. Low for a single `GET /wp-login.php`. Otherwise medium |
| **Automated scanner** ([T1595](https://attack.mitre.org/techniques/T1595/)) | A User-Agent naming `sqlmap`, `nikto`, `nuclei`, `nmap` or `masscan`, or 30 or more `404` responses from one IP within 1 minute | High for a scanner User-Agent or 100 or more `404`s. Otherwise medium |

Thresholds are defined in [`src/config/rules.ts`](src/config/rules.ts).

## Before you act on a result

- **A finding is an attempt, not proof of a breach.** A `200` on `/.env` may be your app's fallback page. Open the URL and check what it returns.
- **No findings does not mean you are safe.** Only the three rules above are checked.
- **Legitimate traffic can match.** For example, an API client with an expired token can produce many `401` responses.
- **Check every IP before blocking it.** It may be yours, a shared NAT address, or your CDN or reverse proxy. Run `nginx -t` before reloading.

## Limitations

- Only combined access logs. `auth.log`, JSON Lines and custom formats are not supported.
- Files over 50 MB are rejected. Lines over 64 KB are skipped.
- Each finding shows up to 100 evidence lines. Totals still count every matching line.
- Request bodies are not in access logs, so attacks sent in a `POST` body are not visible.

## Run it locally

Requires Node.js 20 or newer.

```bash
git clone https://github.com/abatirahman/LogPeek.git
cd LogPeek
npm install
npm run dev      # development server
npm test         # tests
npm run build    # type-check and build to dist/
```

Built with React, TypeScript, Vite and Tailwind CSS.

## Contributing

Found a false positive or a missed attack? [Open an issue](https://github.com/abatirahman/LogPeek/issues) with a made-up or anonymized log line. Please do not post real logs.

## License

[MIT](LICENSE)
