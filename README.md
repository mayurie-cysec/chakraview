<p align="center">
  <img src="chakraview-dashboard.png" alt="ChakraView dashboard: tool selection, risk summary and a finding with location, evidence and steps to reproduce" width="900">
</p>

<h1 align="center">ChakraView</h1>

<p align="center">
  <b>Open-source reconnaissance framework for security researchers.</b><br>
  One command, ten modules, a severity-ranked report.
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#the-ten-chakras">Chakras</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#web-dashboard">Dashboard</a> ·
  <a href="#reports">Reports</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

ChakraView is a reconnaissance framework for security researchers and
bug-bounty hunters. Point it at a domain and ten modules run in order, each
feeding the next: subdomain enumeration, HTTP fingerprinting, takeover
detection, DNS and mail-posture auditing, JavaScript secret mining and port
scanning. Every finding comes back ranked by severity, with the evidence
behind it and a remediation line.

> **Authorised testing only.** Six of the ten chakras send traffic to the
> target: DNS queries, HTTP requests and TCP connections. Run this against
> infrastructure you own or have written permission to test. Use
> `--passive-only` for reconnaissance that touches third-party sources
> exclusively.

---

## Install

Python 3.10 or newer, on Linux, macOS or Windows.

```bash
git clone https://github.com/mayurie-cysec/chakraview
cd chakraview
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Use the virtual environment. On Kali, Ubuntu and Debian a bare
`pip install` stops with `externally-managed-environment`; inside `.venv` it
works. Activate it again (`source .venv/bin/activate`) in every new terminal
before running ChakraView.

Six dependencies. Two of them only matter for reports:

| Report | Needs | If it is missing |
|---|---|---|
| PDF | WeasyPrint, which uses the Pango system library. Linux: usually already present (`sudo apt install libpango-1.0-0 libpangoft2-1.0-0` if not). macOS: `brew install pango`. Windows: see the [WeasyPrint install guide](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html). | ChakraView tries a local Chrome/Chromium instead; if there is none, the PDF is skipped with a message and the other formats are still written. |
| Excel | openpyxl (pure Python) | The Excel file is skipped with a message. |

External tools (nmap, nuclei, …) are optional and installed separately — see
[External tools](#external-tools).

A GitHub token is needed for one thing only: GitHub code search, which is
the check that finds committed credentials. GitHub does not allow code search
without authentication. Every other chakra runs fine without a token, and
ChakraView tells you in the output when the missing token has cost you
something.

```bash
export GITHUB_TOKEN=ghp_your_readonly_token
```

A read-only token is enough. No scopes need to be granted.

## Run it

ChakraView has two front ends over the same engine. Use whichever suits the
job.

**Terminal**

```bash
python3 chakraview.py -d example.com
```

**Dashboard**

```bash
python3 chakraview.py --create-user yourname --admin   # once: sets a password, shows a 2FA QR code
python3 chakraview.py --serve
```

Opens on `http://127.0.0.1:8787/`. There is no sign-up page: the account you
create on the command line is the one you sign in with. Pick a target and the chakras you want,
watch the scan run live, and download the report when it finishes.

<p align="center">
  <img src="chakraview-demo.gif" alt="ChakraView dashboard: configuring a scan, choosing tools, findings with steps to reproduce, and the PDF report" width="900">
</p>

---

## The ten chakras

| # | Chakra | Key | What it does |
|---|---|---|---|
| I | **Shakuni** | `github` | Org repositories, public members, commit-author emails, and authenticated code search for committed credentials |
| II | **Sanjaya** | `infra` | Every address the apex answers with, enriched with ASN and org, classified as origin / CDN edge / hyperscaler |
| III | **Drona** | `dns` | Full record sweep, SPF and DMARC audit, DKIM selector probing, SaaS tenants in TXT, zone-transfer attempt per nameserver |
| IV | **Ashwatthama** | `archive` | Wayback index sorted into sensitive extensions, admin paths, and query parameters that map to a vulnerability class |
| V | **Karna** | `subs` | Eleven passive sources (eight need no API key) merged with a resolved bruteforce, behind wildcard-DNS detection |
| VI | **Arjuna** | `http` | Status, title, server, tech fingerprint per host, plus exposed `.git`/`.env`, reflected CORS, directory listings, missing security headers |
| VII | **Ekalavya** | `takeover` | 60+ provider fingerprints for dangling CNAMEs, confirmed by two signals rather than one |
| VIII | **Abhimanyu** | `ports` | TCP connect scan with banner grabbing, severity-rated against services that should not face the internet |
| IX | **Sahadeva** | `js` | First-party JavaScript only: API routes the app actually calls, and 21 credential patterns with placeholder filtering |
| X | **Brahmastra** | `dorks` | Dorks built from what the scan found, emitted as live links for Google, GitHub, Shodan, Censys and the CT logs |

Each chakra feeds the next. The archive hands hostnames to enumeration,
enumeration hands live hosts to the prober, the prober hands fingerprints to
the dork generator.

```bash
python3 chakraview.py --list-chakras
```

---

## Usage

```
-d, --domain DOMAIN      Target. A bare domain or a full URL.
-f, --format LIST        html, json, pdf, xlsx (excel), or all (default: html)
-o, --output DIR         Report directory                      (default: reports)

--only LIST              Run only these chakras
--skip LIST              Skip these chakras
--passive-only           Third-party sources only — nothing reaches the target
--deep                   Raise every cap: 100 ports, more hosts, more scripts

-c, --concurrency N      Concurrent requests                   (default: 50)
-t, --timeout SEC        Per-request timeout                   (default: 10)
-w, --wordlist FILE      Your own subdomain wordlist
--ports PROFILE          top10 | top25 | top100 | top1000 | all (1-65535)
                         or your own list and ranges: 22,80,8000-8100  (default: top25)
--protocol PROTO         tcp | udp | both                      (default: tcp)
--tools LIST             Also run installed external tools: nmap, nuclei, nikto,
                         ffuf, httpx, whatweb, wafw00f, sslscan, subfinder,
                         theharvester, dnsrecon, or all
--list-tools             Show the supported tools and which are installed
--max-probe-hosts N      Cap on hosts probed over HTTP         (default: 400)
--verify-tls             Verify TLS certificates (off by default)

--plain                  No colour, no animation — for CI logs and pipes
--quiet                  Summary only
--no-report              Terminal only, write nothing to disk

--serve                  Start the web dashboard
--host ADDR              Bind address                     (default: 127.0.0.1)
--port PORT              Port                             (default: 8787)
```

### Examples

```bash
# everything, every report format
python3 chakraview.py -d target.com --deep -f all

# nothing reaches the target — third-party sources only
python3 chakraview.py -d target.com --passive-only

# just the subdomain work
python3 chakraview.py -d target.com --only subs,http,takeover

# skip the slow parts
python3 chakraview.py -d target.com --skip ports,js --plain

# your own wordlist, wider port sweep
python3 chakraview.py -d target.com -w lists/subs.txt --ports top100
```

### Environment

Every key is optional. ChakraView runs without any of them and reports which
capability each missing key costs.

| Variable | Unlocks |
|---|---|
| `GITHUB_TOKEN` | GitHub code search — the chakra that finds committed credentials |
| `SECURITYTRAILS_API_KEY` | Extra passive subdomain source |
| `VT_API_KEY` | Extra passive subdomain source (VirusTotal) |
| `LEAKIX_API_KEY` | Extra passive subdomain source |
| `OTX_API_KEY` | Richer AlienVault OTX passive DNS |
| `URLSCAN_API_KEY` | Higher urlscan.io rate limit |

---

## Web dashboard

### First run

The dashboard requires an account. Create one before starting the server:

```bash
python3 chakraview.py --create-user yourname --admin
```

It asks for a password twice, then prints a QR code. Scan it with an
authenticator app (Aegis, 1Password, Authy, Google Authenticator). The same
code is shown on the login page until that account's first successful
sign-in and never again, so a new user can enrol from the browser without
typing a key.

```bash
python3 chakraview.py --serve
```

Then sign in at `http://127.0.0.1:8787/login.html`.

### Accounts

| Command | Does |
|---|---|
| `--create-user NAME [--admin]` | Create an account and enrol it in 2FA |
| `--list-users` | Show accounts, roles and 2FA state |
| `--reset-password NAME` | Set a new password, sign out every session |
| `--reset-2fa NAME` | Issue a new TOTP key and QR code, sign out every session |
| `--disable-user NAME` | Disable an account immediately |
| `--enable-user NAME` | Re-enable it |

There is no self-registration. Anyone with an account can scan arbitrary
hosts through your server, so accounts are created deliberately from the
command line.

### Scans outlive the page

A scan runs on the server, not in your browser. Every progress event is
stored with a sequence number, so you can reload the page, open another one,
or close the tab entirely and the scan carries on. When you come back, the
dashboard reattaches and replays everything you missed from the last event
you saw.

`/history.html` lists every scan this account has run:

| Status | Means |
|---|---|
| **Pending** | Accepted, not started yet |
| **Running** | In progress |
| **Completed** | Finished normally |
| **Stopped** | Cancelled from the dashboard |
| **Failed** | Ended on an error, which is recorded against the scan |
| **Interrupted** | The server restarted mid-scan. A scan runs in a thread, so nothing survives a restart; these are closed out honestly rather than left showing as running forever. |

### Database

SQLite, at `chakraview.db` beside the script, created `0600`. Override with
`--db /path/to/file`. It holds accounts, sessions and scan history.

Back it up by copying the file while the server is stopped, or with:

```bash
sqlite3 chakraview.db ".backup 'chakraview-backup.db'"
```

Do not put it on a synced cloud drive. Sync clients do not honour SQLite's
file locking, so two writers corrupt the file rather than queueing, and the
file contains session material and TOTP secrets.

### Security

The server is standard library only — no extra install — and binds to
loopback.

- Passwords are hashed with **scrypt** (N=32768, r=8, p=1), cost parameters
  stored per row so the defaults can be raised without locking anyone out.
- **TOTP** is required, verified against RFC 6238, with a one-step drift
  window. An accepted code is recorded and refused a second time, so
  observing a code does not let you reuse it.
- Session cookies are 256-bit random values, `HttpOnly`, `SameSite=Strict`.
  Only their SHA-256 is stored, so a dump of the database yields no usable
  cookie.
- Every state-changing request needs a **CSRF token** the server issued, and
  the `Origin` is checked independently.
- Failed logins back off per account and per address. An unknown username
  costs the same time as a known one, so the endpoint cannot be used to
  enumerate accounts.
- **Nothing from the client is trusted.** Identity comes from the session,
  never from a request body. Scan ownership is filtered in SQL on every read:
  another account gets a 404 for your scan, your events and your reports.
- Scan options are re-validated server-side regardless of what the form sent,
  and loopback, `.internal` and `.local` targets are refused.

**Whoever can reach this port and has an account can scan arbitrary hosts
through it.** Put TLS and a reverse proxy in front before binding it wider.
It warns you when you do.

---

## Reports

Four formats, written to `reports/` by default.

| Format | Use |
|---|---|
| `html` | Self-contained page, severity filtering, clickable dork links. One file, no external requests — survives being emailed or archived. |
| `json` | Everything, machine-readable. Pipe it into your own tooling. |
| `pdf` | The deliverable: cover page with logo, contents, executive summary, page numbers and a confidentiality footer. Needs WeasyPrint (or a Chromium binary as fallback). |
| `xlsx` | Excel workbook for tracking: Summary, Findings (with Status / Owner / Notes columns), Hosts, Open ports, Tools, Scan details. Needs openpyxl. |

Every finding has a reference (`CV-001`), a severity, and the same fields in
every format:

| Field | What it answers |
|---|---|
| Location | Exactly where it was observed — a URL, `host:port/proto`, a DNS record, a commit. |
| Description / Impact | What it is and why it matters. |
| Evidence | What the scanner saw. |
| Affected | Every item, when one finding covers many (each email with the commit it came from, each host). |
| Steps to reproduce | Numbered manual steps with the exact command to run. |
| Remediation | What to change. |
| Found by | The chakra, and the external tool if one produced it. |

Findings roll up into a 0–100 risk score.

### Ports and protocols

`--ports` takes `top10`, `top25`, `top100`, `top1000`, `all` (1–65535) or your
own list; `--protocol` takes `tcp`, `udp` or `both`. Large sweeps are limited
to fewer hosts (top 1000: 20 hosts, all ports: 3, more with `--deep`), the
target itself first. UDP is probed with protocol-specific payloads and a port
is reported open only when the service answers; the built-in UDP sweep stops
at the top 1000 ports.

### External tools

`--tools` (or the **Tools** section of the dashboard) runs installed tools
against the target and merges what they find into the same findings list,
with the exact command recorded in the report.

| Tool | Runs with | Sends traffic to target |
|---|---|---|
| subfinder, theHarvester, dnsrecon | Karna (subdomains) | no |
| httpx, WhatWeb, wafw00f, sslscan, nuclei, nikto, ffuf | Arjuna (HTTP) | yes |
| nmap | Abhimanyu (ports) | yes |

A tool that is not installed is listed but cannot be selected; active tools
are not run with `--passive-only`.

ChakraView does not install these for you. `python3 chakraview.py --list-tools`
shows which ones it can find on your `PATH`.

| Tool | Kali / Debian / Ubuntu | Elsewhere |
|---|---|---|
| nmap | `sudo apt install nmap` | [nmap.org/download](https://nmap.org/download.html) |
| nuclei | `sudo apt install nuclei` | [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei#install-nuclei) |
| subfinder | `sudo apt install subfinder` | [projectdiscovery/subfinder](https://github.com/projectdiscovery/subfinder#installation) |
| httpx | `sudo apt install httpx-toolkit` | [projectdiscovery/httpx](https://github.com/projectdiscovery/httpx#installation-instructions) |
| ffuf | `sudo apt install ffuf` | [ffuf/ffuf](https://github.com/ffuf/ffuf#installation) |
| nikto | `sudo apt install nikto` | [sullo/nikto](https://github.com/sullo/nikto) |
| sslscan | `sudo apt install sslscan` | [rbsec/sslscan](https://github.com/rbsec/sslscan) |
| WhatWeb | `sudo apt install whatweb` | [urbanadventurer/WhatWeb](https://github.com/urbanadventurer/WhatWeb) |
| wafw00f | `sudo apt install wafw00f` | `pip install wafw00f` |
| theHarvester | `sudo apt install theharvester` | [laramies/theHarvester](https://github.com/laramies/theHarvester) |
| dnsrecon | `sudo apt install dnsrecon` | `pip install dnsrecon` |

Things worth knowing:

- **httpx name clash.** The Python package `httpx` installs a command with the
  same name as ProjectDiscovery's httpx. ChakraView looks for `httpx-toolkit`
  first and ignores the Python one.
- **nmap and UDP.** nmap's UDP scan (`-sU`) needs root. Without it ChakraView
  runs nmap for TCP only and says so; its own built-in UDP scan needs no
  privileges. Use `sudo` only if you want nmap's UDP results.
- **nuclei takes time.** A run is stopped after 15 minutes (45 with `--deep`);
  what it found up to then is kept and the tool is marked `partial`.

> Everything ChakraView produces is **reconnaissance output**, not a confirmed
> vulnerability. Archive and search-engine results show what was once
> reachable, not necessarily what is reachable now. Confirm each item against
> the live target before you report it.

---

## Project layout

```
chakraview.py          CLI entry point
core/
  models.py            Finding, Subdomain, ScanResult — the shared data model
  context.py           Config, the chakra registry, the progress interface
  engine.py            Orchestrator: runs the chakras, isolates their failures
  net.py               Rate-limited async HTTP client, cached DNS resolver
  qr.py                QR codes for 2FA enrolment, standard library only
  ui.py                Terminal front end (rich)
  report.py            html / json / pdf / xlsx writers
  ports.py             port profiles (top 10 … all), TCP and UDP
  tools.py             external tool registry and runners
  theme.py             The palette, shared with the web UI
modules/
  shuddhi.py           Sanitizes untrusted text before it is displayed
  shakuni.py  sanjaya.py  drona.py     ashwatthama.py  karna.py
  arjuna.py   ekalavya.py abhimanyu.py sahadeva.py     brahmastra.py
server/app.py          Standard-library web server, SSE scan streaming
web/                   Landing page, dashboard, 404
tools/check_links.py   Link, metadata and accessibility checker for web/
```

### A note on `shuddhi`

Every string ChakraView displays that came from a third party — GitHub logins,
PTR records, page titles, service banners, hostnames from passive sources — is
attacker-influenced. Raw ANSI escapes in that data let a target repaint your
terminal: clear reported findings with `\x1b[2K`, move the cursor with
`\x1b[H`, retitle the window with an OSC sequence. HTML in it would do the
equivalent to the report. Everything externally sourced goes through
`shuddhi.sanitize()` before display and `shuddhi.escape_html()` before it
reaches a report.

---

## References

The checks are drawn from these. Useful whether or not you use ChakraView.

**Methodology**

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [NIST SP 800-115 — Technical Guide to Information Security Testing](https://csrc.nist.gov/pubs/sp/800/115/final)
- [PTES — Intelligence Gathering](https://pentest-standard.readthedocs.io/en/latest/intelligence_gathering.html)
- [MITRE ATT&CK — Reconnaissance (TA0043)](https://attack.mitre.org/tactics/TA0043/)

**What specific chakras test**

- [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) — the subdomain-takeover fingerprint reference
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [PortSwigger — CORS misconfiguration](https://portswigger.net/web-security/cors)
- [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) — SPF
- [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489) — DMARC
- [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) — DKIM
- [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) — Certificate Transparency
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html) — Exposure of sensitive information

**Related tools worth knowing**

- [OWASP Amass](https://owasp.org/www-project-amass/) — attack-surface mapping
- [ProjectDiscovery](https://github.com/projectdiscovery) — subfinder, httpx, nuclei
- [crt.sh](https://crt.sh/) — certificate transparency search

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Adding a chakra is three steps: write
`async def run(ctx)` in `modules/`, add an entry to `CHAKRAS` in
`core/context.py`, and map the key in `RUNNERS` in `core/engine.py`.

Before opening a PR that touches `web/`:

```bash
python3 tools/check_links.py --external
```

## Licence

[MIT](LICENSE) — Copyright © 2026 Mayuri Patwardhan.

You may use, modify and redistribute ChakraView, including commercially, as
long as the copyright notice and licence text stay with it. It comes with no
warranty, and the licence does not authorise you to scan anything: only test
systems you own or have written permission to test.

Artwork on the project site is public domain, sourced from Wikimedia Commons
and credited in [CREDITS.md](CREDITS.md).
