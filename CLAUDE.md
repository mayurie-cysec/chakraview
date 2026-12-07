# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

ChakraView is a Python 3.10+ reconnaissance framework: ten modules ("chakras") run in a fixed order against one domain and produce a severity-ranked report. It has two front ends over one engine — a `rich` terminal UI and a standard-library web dashboard with accounts, 2FA and SQLite-backed scan history.

Several chakras send live traffic (DNS, HTTP, TCP connects) to the target. When you need to exercise a scan, use a domain the user owns or has named, or `--passive-only`; do not pick an arbitrary third-party target.

## Commands

```bash
pip install -r requirements.txt

python3 chakraview.py --list-chakras                    # cheap sanity check that imports and the registry load
python3 chakraview.py -d example.com                    # full scan, html report into reports/
python3 chakraview.py -d example.com --only dns --plain --no-report   # run one chakra, no animation, nothing written
python3 chakraview.py -d example.com --passive-only     # third-party sources only
python3 chakraview.py --list-tools                      # external tools and whether each is installed
python3 chakraview.py -d example.com --ports top1000 --protocol both --tools nmap -f all

python3 chakraview.py --create-user NAME --admin        # required before --serve; prompts for password, prints TOTP key
python3 chakraview.py --serve                           # dashboard on http://127.0.0.1:8787/login.html
python3 chakraview.py --serve --db /tmp/x.db            # use a throwaway database

python3 tools/check_links.py                            # web/ hygiene: links, anchors, titles, alt text, image budgets
python3 tools/check_links.py --external                 # also resolve external URLs — must pass before a PR touching web/
```

There is no test suite, linter config, or build step. `--only <key> --plain --no-report` is the closest thing to running a single test for a module. `tools/check_links.py` is the only automated gate and it covers `web/` only.

## Architecture

### Scan pipeline

`chakraview.py` (CLI) and `server/app.py` (dashboard) each build a `Config` and a `ProgressSink`, then call `core.engine.run_scan(cfg, progress, cancelled)`. Neither front end knows what a module does.

- `core/context.py` — `CHAKRAS` is the canonical ordered registry (key, numeral, icon, name, description). The CLI help, `--only`/`--skip` validation and the dashboard's `/api/chakras` all read it. `Config` holds every resolved operator option; `--deep` rewrites limits in `__post_init__`. `ACTIVE_CHAKRAS` is the set `--passive-only` drops.
- `core/engine.py` — `RUNNERS` maps chakra key → `modules/<name>.run`. `run_scan` owns the `HttpClient`/`Resolver` lifecycle, iterates `CHAKRA_KEYS` in order, and catches any exception from a module so one failing chakra is recorded in `result.errors` instead of ending the scan.
- `core/models.py` — `ScanResult` is the single shared state. Modules write findings via `result.report(severity, title, asset=, detail=, evidence=, remediation=, chakra=)` (de-duplicated on `(chakra, title, asset)`) and hosts via `result.add_subdomain()`. Order matters because later chakras read what earlier ones wrote: archive feeds hostnames to `subs`, `subs` feeds `http`, `http` fingerprints feed `dorks`.
- `core/net.py` — shared rate-limited async `HttpClient` (returns `None` on failure, never raises) and cached `Resolver` (returns `[]`).
- `core/report.py` — html/json/pdf/xlsx writers over a finished `ScanResult` (`FORMATS` is the only list of formats; PDF is the print layout of `build_html` rendered by WeasyPrint, Excel needs openpyxl; a missing library becomes a message in `problems`, not an exception).
- `core/ports.py` — port profiles (`top10`…`top1000`, `all`) for TCP and UDP and `parse_ports()` for custom lists. `Config.protocol` is `tcp`/`udp`/`both`.
- `core/tools.py` — registry and runners for external tools (nmap, nuclei, nikto, ffuf, httpx, …). `engine.run_scan` calls `tools.run_phase(ctx, key)` inside the slot of the chakra each tool belongs to. Tools run via `create_subprocess_exec` (never a shell); the dashboard may only name a tool key from the registry, never supply a command.
- A finding must say where and how to verify: `result.report(..., location=, steps=[...], impact=, affected=[...])`. All front ends and report formats render these fields.
- `core/ui.py` — the `rich` `ProgressSink` for the terminal.

### Adding or changing a chakra

Three places, all required: `async def run(ctx)` in `modules/`, an entry in `CHAKRAS` (`core/context.py`), and a mapping in `RUNNERS` (`core/engine.py`). If it touches the target directly, add its key to `ACTIVE_CHAKRAS` — and to the hardcoded chakra-key lists in `web/assets/js/dashboard.js` (`PASSIVE_SET`, `FAST_SET`, the `active` array), which mirror it by hand.

Module rules (from CONTRIBUTING.md — these are what keep both front ends working):

- Never `print()`. Use `ctx.progress.task()/.advance()/.hit()/.note()/.chakra_done()`; the terminal UI and the SSE stream are both driven by these calls.
- Never raise for a network failure; a dead third-party source yields nothing.
- Every string originating from the target or a third-party API goes through `modules/shuddhi.py` — `sanitize()` before it enters the result or the terminal, `escape_html()` in reports. This is the defence against ANSI-escape and HTML injection from attacker-controlled data (titles, banners, PTR records, GitHub logins).
- Check `ctx.cancelled()` in long loops; honour `ctx.cfg` limits (`concurrency`, `timeout`, `max_probe_hosts`, `deep`).
- Findings need `evidence` and `remediation`. Do not inflate severity (scale is defined in CONTRIBUTING.md). A noisy check must require a second confirming signal — see wildcard-DNS detection in `karna.py` and two-signal takeover confirmation in `ekalavya.py`.

### Web dashboard

`server/app.py` is a single `ThreadingHTTPServer` handler, standard library only (do not add a web framework). It serves static files from `web/` and a JSON API under `/api/`.

- **Scans belong to the server, not the tab.** `_start_scan` spawns a thread running `asyncio.run(run_scan(...))` with an `SSESink`. Every progress event goes through `Scan.emit` → `ScanStore.append_event` (SQLite, monotonic `seq`) and is then fanned out to in-memory subscriber queues. `/api/events/<id>?after=<seq>` replays from the database before attaching to the live stream, which is how reload/reattach works. Scans do not survive a process restart; `Database.mark_interrupted_scans()` closes stranded ones at startup.
- **Nothing from the client is trusted.** Identity comes only from the session cookie. `ScanStore` reads filter by `user_id` in SQL (another user's scan is a 404). `parse_scan_request` re-validates every option and refuses loopback / `.internal` / `.local` targets regardless of what the form sent. State-changing requests need a CSRF token plus an `Origin` check (`_require_write`). Keep all of this intact when adding endpoints; anything not in `PUBLIC_PATHS`/`PUBLIC_PREFIXES` requires a session.
- `core/auth.py` — scrypt password hashing (cost params stored per row), RFC 6238 TOTP with replay rejection, sessions stored as SHA-256 of the cookie, per-account and per-IP backoff. No self-registration by design: accounts are created only via the CLI flags in `chakraview.py`. Enrolment shows the otpauth URI as a QR code drawn by `core/qr.py` (pure standard library, byte mode, level M, versions 1–10) — in the terminal on `--create-user`/`--reset-2fa`, and on the login page as a `data:` SVG until the first successful sign-in. Never generate it with an external service or a client-side library; it is the account's second factor.
- `core/db.py` — SQLite in WAL mode with per-thread connections (a scan thread writes events while request threads read). Schema is an inline `SCHEMA` string with `SCHEMA_VERSION`. Default file is `chakraview.db` in the repo root, created `0600`.
- `web/assets/js/` — plain scripts, no bundler. Never put a scan-derived value into `innerHTML`; use `textContent` or build nodes.

### Theme

Palette hex values live in `core/theme.py` and are duplicated as CSS custom properties in `web/assets/css/chakraview.css` (and referenced by the HTML report in `core/report.py`). Change one, change the other. The `--dump-theme` flag mentioned in `core/theme.py`'s docstring does not exist.

## Repository conventions

- `reports/` and `*.db` are gitignored because they contain target data, session material and TOTP secrets — never commit or paste their contents into commits, issues or external services.
- New modules are named after a Mahabharata figure whose role matches what the module does.
- `wordlists/` is empty; the default subdomain wordlist is the curated list embedded in `modules/karna.py`.
