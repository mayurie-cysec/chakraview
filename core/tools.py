"""External tools — the established scanners, run for real and read back in.

ChakraView's own chakras are fast and dependency-free, but some jobs already
have a better tool: nmap for service and version detection, nuclei for known
vulnerabilities, sslscan for TLS configuration. The operator ticks the ones
they want; each selected tool is executed as a subprocess, its machine-readable
output is parsed, and what it found is merged into the same ScanResult the
chakras write to — hosts, ports and findings, in the same shape, in the same
report.

Each tool belongs to a phase, named after the chakra it follows. It runs
inside that chakra's slot in the formation, after the chakra itself, so it
has the hosts and ports the scan has discovered so far and the chakras after
it see what the tool added.

Three rules hold for every integration:

* **No shell.** A command is an argument list handed to exec. Hostnames and
  URLs are validated before they are placed in one, so nothing a target or a
  third-party source returned can become an option or a second command.
* **Bounded.** Every run has a time limit, is stopped when the operator stops
  the scan, and is killed as a process group so no child outlives it.
* **Untrusted output.** Everything read back is sanitized exactly like any
  other third-party data before it reaches the result.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shlex
import shutil
import signal
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

from core.context import CHAKRA_BY_KEY, Context
from core.models import Severity
from core.net import apex_domain
from modules import shuddhi

# httpx probes these on every host. Overridable so a test can point it at a
# local fixture.
HTTPX_PORTS = "80,443,8080,8443,8000,8888,3000,5000,9000"

_NETLOC_RE = re.compile(r"^[A-Za-z0-9.\-]+(:\d{1,5})?$")
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# Used by ffuf when no system wordlist is installed.
_BUILTIN_PATHS = """
.env .git/config .htaccess .htpasswd .svn/entries .well-known/security.txt
admin administrator api api/v1 api/v2 app assets backup backups bak cgi-bin
config config.php console dashboard db debug dev docs dump.sql graphql health
info.php internal login logs manage metrics old panel phpinfo.php phpmyadmin
private robots.txt server-status sitemap.xml staging static status swagger
swagger-ui test tmp upload uploads user users v1 v2 wp-admin wp-login.php
actuator actuator/health actuator/env .DS_Store web.config crossdomain.xml
""".split()

_WORDLISTS = (
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
)

_SENSITIVE_PATH = re.compile(
    r"(^|/)(\.git|\.svn|\.env|\.ht|\.DS_Store|backup|backups|bak|dump|db|sql|"
    r"config|conf|admin|administrator|phpmyadmin|phpinfo|info\.php|console|"
    r"debug|actuator|server-status|private|internal|staging|logs?|swagger|"
    r"graphql|web\.config)", re.I)


class ToolError(Exception):
    """A tool could not produce a usable result. The message is shown as-is."""


@dataclass
class Exec:
    code: int | None
    out: str
    err: str
    timed_out: bool
    cancelled: bool


@dataclass
class Tool:
    key: str
    name: str
    binaries: tuple[str, ...]
    phase: str                  # chakra key this tool runs after
    active: bool                # sends traffic to the target
    category: str
    summary: str
    install: str
    runner: Callable[["Run"], Awaitable[str]]

    def path(self) -> str:
        """The executable to run, or '' when the tool is not installed."""
        for name in self.binaries:
            found = shutil.which(name)
            if found and _usable(self.key, found):
                return found
        return ""


def _usable(key: str, path: str) -> bool:
    # Kali ships two programs called httpx: ProjectDiscovery's prober, and the
    # command-line client of the Python HTTP library. Only the first is the
    # tool; the second is a script.
    if key == "httpx":
        try:
            with open(path, "rb") as handle:
                return handle.read(2) != b"#!"
        except OSError:
            return False
    return True


class Run:
    """One execution of one tool: its context, scratch space and record."""

    def __init__(self, ctx: Context, tool: Tool, binary: str, work: str) -> None:
        self.ctx = ctx
        self.tool = tool
        self.bin = binary
        self.work = work
        self.key = tool.phase
        self.chakra = CHAKRA_BY_KEY[tool.phase]["name"]
        self.commands: list[str] = []
        self.partial = False

    @property
    def deep(self) -> bool:
        return self.ctx.cfg.deep

    def file(self, name: str) -> str:
        return os.path.join(self.work, name)

    def write(self, name: str, lines: list[str]) -> str:
        path = self.file(name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        return path

    def note(self, text: str) -> None:
        self.ctx.progress.note(self.key, f"{self.tool.name}: {text}")

    def hit(self, text: str) -> None:
        self.ctx.progress.hit(self.key, f"{self.tool.name}: {text}")

    def report(self, severity: Any, title: str, **fields: Any) -> None:
        fields.setdefault("chakra", self.chakra)
        fields.setdefault("tool", self.tool.name)
        self.ctx.result.report(severity, title, **fields)

    async def sh(self, argv: list[str], timeout: float) -> Exec:
        """Execute argv. Never raises for a failing tool — callers read files."""
        self.commands.append(_display(argv, self.work))
        result = await execute(argv, timeout, self.work, self.ctx.cancelled)
        if result.timed_out or result.cancelled:
            self.partial = True
        return result


def _display(argv: list[str], work: str) -> str:
    """The command as an operator would type it, without our temp paths."""
    shown = [arg.replace(work + os.sep, "") for arg in argv]
    shown[0] = os.path.basename(shown[0])
    return shlex.join(shown)


async def execute(argv: list[str], timeout: float, cwd: str,
                  cancelled: Callable[[], bool]) -> Exec:
    env = dict(os.environ, NO_COLOR="1", TERM="dumb")
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, cwd=cwd, env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,           # its own process group
        )
    except OSError as exc:
        raise ToolError(f"could not start: {exc}") from exc

    reader = asyncio.ensure_future(proc.communicate())
    deadline = time.monotonic() + timeout
    timed_out = was_cancelled = False
    try:
        while True:
            done, _ = await asyncio.wait({reader}, timeout=0.5)
            if done:
                break
            if cancelled():
                was_cancelled = True
            elif time.monotonic() > deadline:
                timed_out = True
            if was_cancelled or timed_out:
                await _stop(proc)
                break
        out, err = await reader
    except asyncio.CancelledError:
        await _stop(proc)
        reader.cancel()
        raise
    return Exec(proc.returncode, out.decode("utf-8", "replace"),
                err.decode("utf-8", "replace"), timed_out, was_cancelled)


async def _stop(proc) -> None:
    """Terminate the whole process group, then make sure of it."""
    for sig, grace in ((signal.SIGTERM, 4.0), (signal.SIGKILL, 2.0)):
        if proc.returncode is not None:
            return
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            await asyncio.wait_for(proc.wait(), timeout=grace)
        except asyncio.TimeoutError:
            continue


# ── Shared helpers ────────────────────────────────────────────────────────

def _safe_host(host: str) -> bool:
    return bool(host) and not host.startswith("-") and (
        shuddhi.valid_hostname(host) or bool(_IP_RE.match(host)))


def _base_url(url: str) -> str:
    """scheme://host[:port] if the URL is safe to hand to a tool, else ''."""
    parsed = urlparse(url or "")
    if parsed.scheme not in ("http", "https") or not _NETLOC_RE.match(parsed.netloc):
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def web_targets(ctx: Context, limit: int) -> list[str]:
    """Base URLs of the hosts that answered HTTP, the target's own first."""
    alive = sorted(ctx.result.hosts_alive(),
                   key=lambda e: (e.host != ctx.target, e.status or 999, e.host))
    urls: list[str] = []
    for entry in alive:
        base = _base_url(entry.url)
        if base and base not in urls:
            urls.append(base)
    if not urls and _safe_host(ctx.target):
        # The HTTP chakra did not run; fall back to the target itself.
        urls = [f"https://{ctx.target}"]
    return urls[:limit]


def _entry_for(ctx: Context, host: str):
    return ctx.result.subdomains.get((host or "").lower().rstrip("."))


def _load_json(path: str) -> Any:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _clean(value: Any, max_len: int = 300) -> str:
    return shuddhi.sanitize(value, max_len=max_len)


async def add_hosts(run: Run, names: set[str], source: str) -> int:
    """Add in-scope hostnames a tool discovered, resolving the new ones."""
    ctx = run.ctx
    apex = apex_domain(ctx.target)
    fresh = []
    for raw in names:
        host = shuddhi.normalise_host(str(raw).strip().lower().lstrip("*."))
        if not host or not shuddhi.valid_hostname(host):
            continue
        if host != apex and not host.endswith("." + apex):
            continue
        known = host in ctx.result.subdomains
        entry = ctx.result.add_subdomain(host, source)
        if not known:
            fresh.append(entry)

    if not fresh:
        return 0

    wildcard = set(ctx.result.dns.get("wildcard_ips") or [])
    sem = asyncio.Semaphore(max(10, ctx.cfg.concurrency * 2))

    async def resolve(entry) -> None:
        if ctx.cancelled():
            return
        async with sem:
            ips = await ctx.resolver.resolve_a(entry.host)
            cname = await ctx.resolver.cname(entry.host)
        if wildcard and ips and set(ips).issubset(wildcard):
            return
        entry.ips = ips
        entry.cname = cname

    await asyncio.gather(*(resolve(e) for e in fresh))
    return len(fresh)


# ══════════════════════════════════════════════════════════════════════════
# Subdomain phase
# ══════════════════════════════════════════════════════════════════════════

async def run_subfinder(run: Run) -> str:
    result = await run.sh([run.bin, "-d", run.ctx.target, "-silent", "-all"],
                          timeout=600 if run.deep else 300)
    names = {line.strip() for line in result.out.splitlines() if line.strip()}
    added = await add_hosts(run, names, "subfinder")
    return f"{len(names)} names, {added} new"


async def run_dnsrecon(run: Run) -> str:
    out = run.file("dnsrecon.json")
    await run.sh([run.bin, "-d", run.ctx.target, "-t", "std", "-j", out], timeout=300)
    records = _load_json(out)
    if not isinstance(records, list):
        raise ToolError("produced no readable output")

    names: set[str] = set()
    kinds: dict[str, int] = {}
    for record in records:
        if not isinstance(record, dict) or record.get("type") == "ScanInfo":
            continue
        kinds[str(record.get("type"))] = kinds.get(str(record.get("type")), 0) + 1
        for field in ("name", "target", "exchange", "mname"):
            value = record.get(field)
            if isinstance(value, str):
                names.add(value)
    added = await add_hosts(run, names, "dnsrecon")
    breakdown = ", ".join(f"{count} {kind}" for kind, count in sorted(kinds.items()))
    return f"{sum(kinds.values())} records ({_clean(breakdown, 120)}), {added} new host(s)"


async def run_theharvester(run: Run) -> str:
    base = run.file("harvest")
    await run.sh([run.bin, "-d", run.ctx.target, "-b", "crtsh,hackertarget,rapiddns",
                  "-f", base], timeout=600 if run.deep else 300)
    data = _load_json(base + ".json")
    if not isinstance(data, dict):
        raise ToolError("produced no readable output")

    names = {str(h).split(":")[0] for h in data.get("hosts") or []}
    added = await add_hosts(run, names, "theHarvester")

    apex = apex_domain(run.ctx.target)
    emails = sorted({
        _clean(e, 120).lower() for e in data.get("emails") or []
        if isinstance(e, str) and e.lower().endswith("@" + apex)
    })
    if emails:
        run.ctx.result.github.setdefault("emails", [])
        run.report(
            Severity.LOW,
            f"{len(emails)} email addresses listed in public sources",
            asset=run.ctx.target,
            location="Public OSINT sources queried by theHarvester "
                     "(crt.sh, HackerTarget, RapidDNS)",
            detail="Staff email addresses for this domain are published in "
                   "sources anyone can query without authentication.",
            impact="A list of real addresses, and the format they follow, is the "
                   "starting material for phishing and for credential stuffing "
                   "against the organisation's login portals.",
            evidence=f"{len(emails)} addresses ending in @{apex}",
            affected=emails[:100],
            steps=[f"Run: theHarvester -d {run.ctx.target} -b crtsh,hackertarget,rapiddns",
                   "Compare the Emails section of the output with the list above."],
            remediation="Treat the addresses as known to attackers: enforce MFA "
                        "on every account and include them in phishing training.",
        )
    return f"{len(names)} hosts ({added} new), {len(emails)} email(s)"


# ══════════════════════════════════════════════════════════════════════════
# HTTP phase
# ══════════════════════════════════════════════════════════════════════════

async def run_httpx(run: Run) -> str:
    ctx = run.ctx
    hosts = [e.host for e in ctx.result.hosts_resolved() if _safe_host(e.host)]
    hosts.sort(key=lambda h: (h != ctx.target, h))
    hosts = hosts[:ctx.cfg.max_probe_hosts]
    if not hosts:
        return "no resolved hosts to probe"

    listing = run.write("hosts.txt", hosts)
    result = await run.sh(
        [run.bin, "-l", listing, "-silent", "-json", "-status-code", "-title",
         "-tech-detect", "-web-server", "-ip", "-cdn", "-no-color",
         "-ports", HTTPX_PORTS,
         "-timeout", str(int(max(3, min(ctx.cfg.timeout, 15)))),
         "-threads", str(max(10, min(ctx.cfg.concurrency, 100)))],
        timeout=1800 if run.deep else 600)

    services = 0
    newly_alive = 0
    alternates: list[str] = []
    for line in result.out.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict) or row.get("failed"):
            continue
        url = _base_url(str(row.get("url", "")))
        status = row.get("status_code")
        if not url or not isinstance(status, int):
            continue
        services += 1
        host = str(row.get("input", "")).split(":")[0].lower()
        entry = _entry_for(ctx, host)
        title = _clean(row.get("title"), 160)
        tech = [_clean(t, 60).replace(":", " ") for t in row.get("tech") or []]
        port = str(row.get("port", ""))

        if entry is not None:
            if not entry.alive:
                entry.url, entry.status, entry.title = url, status, title
                entry.server = _clean(row.get("webserver"), 120)
                entry.scheme = urlparse(url).scheme
                newly_alive += 1
            for name in tech:
                if name and name not in entry.tech:
                    entry.tech.append(name)
        if port not in ("80", "443"):
            alternates.append(f"{url} — HTTP {status}" + (f" — {title}" if title else ""))

    if alternates:
        run.report(
            Severity.INFO,
            f"{len(alternates)} web services on non-standard ports",
            asset=ctx.target,
            location=alternates[0].split(" — ")[0],
            detail="These hosts serve HTTP on a port other than 80 or 443. "
                   "Services on alternate ports are usually admin consoles, "
                   "staging copies and developer tooling.",
            impact="Alternate-port services are routinely left out of WAF rules, "
                   "monitoring and patching, so they are weaker than the main site.",
            evidence=f"httpx received an HTTP response from {len(alternates)} "
                     "non-standard port(s)",
            affected=alternates[:100],
            steps=[f"Request the service: curl -skI {alternates[0].split(' — ')[0]}",
                   "Open it in a browser and identify the application."],
            remediation="Confirm each service is meant to be public. Move "
                        "internal tools behind a VPN or an authenticating proxy.",
        )
    return (f"{services} web service(s) on {len(hosts)} host(s), "
            f"{newly_alive} not seen by the HTTP chakra, {len(alternates)} on alternate ports")


_WHATWEB_NOISE = {
    "Country", "IP", "Title", "HTTPServer", "Script", "HTML5", "Cookies",
    "UncommonHeaders", "Email", "Meta-Author", "MetaGenerator", "RedirectLocation",
    "X-Frame-Options", "X-XSS-Protection", "Strict-Transport-Security",
    "X-UA-Compatible", "PasswordField", "Frame", "Open-Graph-Protocol", "Via-Proxy",
    "Content-Language", "HttpOnly", "X-Powered-By", "Meta-Refresh-Redirect",
}


async def run_whatweb(run: Run) -> str:
    ctx = run.ctx
    urls = web_targets(ctx, 100 if run.deep else 25)
    if not urls:
        return "no web targets"
    out = run.file("whatweb.json")
    await run.sh([run.bin, "--no-errors", "--color=never", "-a", "1",
                  f"--log-json={out}", *urls],
                 timeout=900 if run.deep else 420)

    try:
        with open(out, encoding="utf-8", errors="replace") as handle:
            raw = handle.read().strip()
    except OSError:
        raise ToolError("produced no output")
    if raw and not raw.endswith("]"):         # stopped mid-write
        raw = raw.rstrip(",\n ") + "]"
    try:
        rows = json.loads(raw or "[]")
    except ValueError:
        raise ToolError("produced unreadable output")

    versioned: list[str] = []
    identified = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        target = _base_url(str(row.get("target", "")))
        plugins = row.get("plugins") or {}
        if not target or not isinstance(plugins, dict):
            continue
        entry = _entry_for(ctx, urlparse(target).hostname or "")
        with_version = []
        for name, info in plugins.items():
            if name in _WHATWEB_NOISE or not isinstance(info, dict):
                continue
            label = _clean(name, 50)
            versions = [_clean(v, 30) for v in info.get("version") or [] if v]
            if versions:
                label = f"{label} {versions[0]}"
                with_version.append(label)
            identified += 1
            if entry is not None and label not in entry.tech:
                entry.tech.append(label)
        if with_version:
            versioned.append(f"{target} — {', '.join(with_version[:8])}")

    if versioned:
        first = versioned[0].split(" — ")[0]
        run.report(
            Severity.LOW,
            f"Software versions disclosed on {len(versioned)} host(s)",
            asset=ctx.target,
            location=first,
            detail="The application or its web server states the exact version "
                   "of the software it runs, in headers, page markup or default "
                   "files.",
            impact="An exact version number lets an attacker look up the known "
                   "vulnerabilities for that release and skip straight to a "
                   "working exploit instead of probing.",
            evidence=versioned[0],
            affected=versioned[:100],
            steps=[f"Run: whatweb -a 1 {first}",
                   f"Or read the headers directly: curl -skI {first}"],
            remediation="Remove version strings from server headers and error "
                        "pages, and keep the listed components patched.",
        )
    return f"{identified} technologies on {len(rows)} URL(s), {len(versioned)} with a version"


async def run_wafw00f(run: Run) -> str:
    ctx = run.ctx
    urls = web_targets(ctx, 30 if run.deep else 10)
    if not urls:
        return "no web targets"
    out = run.file("wafw00f.json")
    await run.sh([run.bin, "-o", out, "-f", "json", *urls],
                 timeout=900 if run.deep else 420)
    rows = _load_json(out)
    if not isinstance(rows, list):
        raise ToolError("produced no readable output")

    protected: dict[str, list[str]] = {}
    bare: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = _base_url(str(row.get("url", "")))
        if not url:
            continue
        if row.get("detected"):
            name = _clean(row.get("firewall"), 80) or "unidentified WAF"
            protected.setdefault(name, []).append(url)
        else:
            bare.append(url)
    ctx.result.infra["waf"] = {"detected": protected, "none": bare}

    for name, hosts in sorted(protected.items()):
        run.report(
            Severity.INFO,
            f"Web application firewall identified: {name}",
            asset=ctx.target,
            location=hosts[0],
            detail=f"Responses from these hosts carry the signature of {name}. "
                   "Requests are being inspected before they reach the application.",
            impact="Scan results against these hosts describe the firewall as "
                   "much as the application: payloads may be blocked or altered, "
                   "so a clean automated result is weaker evidence than usual.",
            evidence=f"wafw00f matched {name} on {len(hosts)} URL(s)",
            affected=hosts,
            steps=[f"Run: wafw00f {hosts[0]}"],
        )
    if bare:
        run.report(
            Severity.INFO,
            f"No web application firewall detected on {len(bare)} host(s)",
            asset=ctx.target,
            location=bare[0],
            detail="wafw00f sent its fingerprinting requests and the responses "
                   "matched no known firewall product.",
            impact="Requests reach the application unfiltered, so injection and "
                   "traversal payloads are not being screened at the edge.",
            evidence=f"No WAF signature on {len(bare)} URL(s)",
            affected=bare,
            steps=[f"Run: wafw00f {bare[0]}"],
            remediation="Consider placing internet-facing applications behind a "
                        "WAF or a filtering reverse proxy.",
        )
    return f"{sum(len(v) for v in protected.values())} behind a WAF, {len(bare)} without"


def _tls_steps(target: str, extra: str = "") -> list[str]:
    steps = [f"Run: sslscan {target}"]
    if extra:
        steps.append(extra)
    return steps


async def run_sslscan(run: Run) -> str:
    ctx = run.ctx
    targets: list[str] = []
    for url in web_targets(ctx, 400):
        parsed = urlparse(url)
        if parsed.scheme == "https":
            target = f"{parsed.hostname}:{parsed.port or 443}"
            if target not in targets:
                targets.append(target)
    targets = targets[:40 if run.deep else 10]
    if not targets:
        return "no HTTPS services to test"

    issues = 0
    ctx.progress.task(run.key, f"sslscan: testing {len(targets)} TLS service(s)",
                      total=len(targets))
    for index, target in enumerate(targets):
        if ctx.cancelled():
            break
        out = run.file(f"sslscan-{index}.xml")
        await run.sh([run.bin, "--no-colour", f"--xml={out}", target], timeout=180)
        ctx.progress.advance(run.key)
        try:
            test = ET.parse(out).getroot().find("ssltest")
        except (ET.ParseError, OSError):
            continue
        if test is None:
            continue
        issues += _tls_findings(run, target, test)
    return f"{len(targets)} TLS service(s) tested, {issues} issue(s)"


def _tls_findings(run: Run, target: str, test) -> int:
    host = target.rsplit(":", 1)[0]
    location = f"{target} (TLS)"
    before = len(run.ctx.result.findings)

    enabled = [(p.get("type", ""), p.get("version", ""))
               for p in test.findall("protocol") if p.get("enabled") == "1"]
    ssl_old = [f"SSLv{v}" for t, v in enabled if t == "ssl"]
    tls_old = [f"TLS {v}" for t, v in enabled if t == "tls" and v in ("1.0", "1.1")]
    if ssl_old:
        run.report(
            Severity.HIGH, "Broken SSL protocol versions enabled", asset=host,
            location=location,
            detail=f"The server accepts {', '.join(ssl_old)}. Both SSL versions "
                   "are cryptographically broken and were withdrawn years ago.",
            impact="An attacker positioned on the network path can downgrade a "
                   "session and decrypt it (POODLE, DROWN).",
            evidence=f"sslscan: {', '.join(ssl_old)} enabled on {target}",
            steps=_tls_steps(target, f"openssl s_client -connect {target} -ssl3"),
            remediation="Disable SSLv2 and SSLv3. Offer TLS 1.2 and 1.3 only.",
            references=["https://www.rfc-editor.org/rfc/rfc7568"])
    if tls_old:
        flag = "-tls1" if "TLS 1.0" in tls_old else "-tls1_1"
        run.report(
            Severity.MEDIUM, "Deprecated TLS protocol versions enabled", asset=host,
            location=location,
            detail=f"The server still negotiates {' and '.join(tls_old)}. Both "
                   "were formally deprecated in 2021 and are refused by current "
                   "browsers.",
            impact="Older protocol versions permit weaker cipher constructions "
                   "and fail PCI DSS and most compliance baselines.",
            evidence=f"sslscan: {', '.join(tls_old)} enabled on {target}",
            steps=_tls_steps(target, f"openssl s_client -connect {target} {flag}  "
                                     "— a completed handshake confirms it"),
            remediation="Disable TLS 1.0 and 1.1. Offer TLS 1.2 and 1.3 only.",
            references=["https://www.rfc-editor.org/rfc/rfc8996"])

    bleeding = [h.get("sslversion", "") for h in test.findall("heartbleed")
                if h.get("vulnerable") == "1"]
    if bleeding:
        run.report(
            Severity.CRITICAL, "Heartbleed (CVE-2014-0160)", asset=host,
            location=location,
            detail="The server's OpenSSL answers a malformed heartbeat request "
                   "with the contents of its own memory.",
            impact="Anyone can read server memory remotely and without "
                   "authentication: private keys, session cookies, passwords.",
            evidence=f"sslscan: vulnerable over {', '.join(bleeding)}",
            steps=_tls_steps(target, f"nmap -Pn -p {target.rsplit(':', 1)[1]} "
                                     f"--script ssl-heartbleed {host}"),
            remediation="Upgrade OpenSSL, then reissue the certificate with a "
                        "new private key and revoke the old one.",
            references=["https://heartbleed.com/"])

    weak = sorted({
        f"{c.get('cipher')} ({c.get('sslversion')}, {c.get('bits')} bits)"
        for c in test.findall("cipher")
        if c.get("strength") in ("weak", "insecure", "null", "anonymous", "medium")
        and c.get("strength") != "medium"
    })
    if weak:
        run.report(
            Severity.MEDIUM, f"{len(weak)} weak TLS cipher suites accepted", asset=host,
            location=location,
            detail="The server accepts cipher suites that provide little or no "
                   "confidentiality: export-grade, NULL, anonymous, RC4 or DES.",
            impact="A session negotiated with one of these suites can be "
                   "decrypted by an attacker who records it.",
            evidence=_clean(weak[0], 120),
            affected=[_clean(w, 120) for w in weak[:40]],
            steps=_tls_steps(target),
            remediation="Restrict the server to AEAD suites (AES-GCM, "
                        "ChaCha20-Poly1305) with forward secrecy.")

    compression = test.find("compression")
    if compression is not None and compression.get("supported") == "1":
        run.report(
            Severity.LOW, "TLS compression enabled", asset=host, location=location,
            detail="The server offers TLS-level compression.",
            impact="Compression before encryption leaks plaintext length and "
                   "enables the CRIME attack against session cookies.",
            evidence=f"sslscan: compression supported on {target}",
            steps=_tls_steps(target), remediation="Disable TLS compression.")

    renegotiation = test.find("renegotiation")
    if (renegotiation is not None and renegotiation.get("supported") == "1"
            and renegotiation.get("secure") == "0"):
        run.report(
            Severity.MEDIUM, "Insecure TLS renegotiation supported", asset=host,
            location=location,
            detail="The server allows renegotiation without the RFC 5746 "
                   "secure-renegotiation extension.",
            impact="An attacker on the network path can inject data at the "
                   "start of a victim's encrypted session.",
            evidence=f"sslscan: insecure renegotiation on {target}",
            steps=_tls_steps(target),
            remediation="Enable secure renegotiation or disable renegotiation.")

    certificate = test.find("certificates/certificate")
    if certificate is not None:
        def text(tag: str) -> str:
            node = certificate.find(tag)
            return _clean(node.text if node is not None else "", 200)

        subject, issuer = text("subject"), text("issuer")
        if text("expired") == "true":
            run.report(
                Severity.MEDIUM, "TLS certificate has expired", asset=host,
                location=location,
                detail=f"The certificate for {subject or host} expired on "
                       f"{text('not-valid-after')}.",
                impact="Browsers refuse the connection. Users who are taught to "
                       "click through the warning cannot tell this site from an "
                       "interception.",
                evidence=f"Not valid after: {text('not-valid-after')}",
                steps=_tls_steps(target, f"openssl s_client -connect {target} </dev/null "
                                         "2>/dev/null | openssl x509 -noout -dates"),
                remediation="Renew the certificate and automate renewal.")
        if text("self-signed") == "true":
            run.report(
                Severity.LOW, "Self-signed TLS certificate", asset=host,
                location=location,
                detail=f"The certificate (subject {subject or 'unknown'}) is "
                       "signed by itself rather than by a trusted authority.",
                impact="Clients cannot verify they are talking to the real "
                       "server, so a network attacker can substitute their own "
                       "certificate without it looking any different.",
                evidence=f"Subject: {subject} · Issuer: {issuer}",
                steps=_tls_steps(target, f"openssl s_client -connect {target} </dev/null "
                                         "2>/dev/null | openssl x509 -noout -subject -issuer"),
                remediation="Install a certificate from a publicly trusted CA.")
        algorithm = text("signature-algorithm").lower()
        if "sha1" in algorithm or "md5" in algorithm:
            run.report(
                Severity.MEDIUM, "TLS certificate signed with a broken hash", asset=host,
                location=location,
                detail=f"The certificate signature uses {algorithm}.",
                impact="Collisions are practical for MD5 and SHA-1, which makes "
                       "forged certificates feasible.",
                evidence=f"Signature algorithm: {algorithm}",
                steps=_tls_steps(target),
                remediation="Reissue the certificate with SHA-256 or better.")
        key = certificate.find("pk")
        if key is not None and key.get("type") == "RSA":
            try:
                bits = int(key.get("bits", "0"))
            except ValueError:
                bits = 0
            if 0 < bits < 2048:
                run.report(
                    Severity.MEDIUM, f"TLS certificate uses a {bits}-bit RSA key",
                    asset=host, location=location,
                    detail="RSA keys shorter than 2048 bits are below the "
                           "minimum every current standard accepts.",
                    impact="A short key can be factored, which exposes every "
                           "session it protected.",
                    evidence=f"Public key: RSA {bits} bits",
                    steps=_tls_steps(target),
                    remediation="Reissue with RSA 2048+ or an ECDSA P-256 key.")

    return len(run.ctx.result.findings) - before


_NUCLEI_SEVERITY = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
                    "medium": Severity.MEDIUM, "low": Severity.LOW,
                    "info": Severity.INFO, "unknown": Severity.INFO}


async def run_nuclei(run: Run) -> str:
    ctx = run.ctx
    urls = web_targets(ctx, 50 if run.deep else 10)
    if not urls:
        return "no web targets"
    listing = run.write("urls.txt", urls)
    out = run.file("nuclei.jsonl")
    ctx.progress.task(run.key, f"nuclei: testing {len(urls)} URL(s) against the "
                               "template library")
    await run.sh(
        [run.bin, "-l", listing, "-jsonl", "-silent", "-no-color", "-omit-raw",
         "-severity", "low,medium,high,critical",
         "-exclude-tags", "dos,fuzz,intrusive",
         "-rate-limit", str(max(20, min(ctx.cfg.concurrency * 3, 300))),
         "-timeout", str(int(max(3, min(ctx.cfg.timeout, 15)))),
         "-disable-update-check", "-o", out],
        timeout=2700 if run.deep else 900)

    matches = 0
    try:
        with open(out, encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        lines = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        info = row.get("info") or {}
        template = _clean(row.get("template-id"), 80)
        matched = _clean(row.get("matched-at") or row.get("url") or row.get("host"), 500)
        if not template or not matched:
            continue
        matches += 1
        severity = _NUCLEI_SEVERITY.get(str(info.get("severity", "")).lower(), Severity.INFO)
        name = _clean(info.get("name"), 160) or template
        description = _clean(" ".join(str(info.get("description") or "").split()), 900)
        classification = info.get("classification") or {}

        impact_parts = []
        score = classification.get("cvss-score")
        if score:
            impact_parts.append(f"CVSS {score}"
                                + (f" ({_clean(classification.get('cvss-metrics'), 80)})"
                                   if classification.get("cvss-metrics") else ""))
        for label, field in (("CVE", "cve-id"), ("CWE", "cwe-id")):
            values = classification.get(field) or []
            if isinstance(values, str):
                values = [values]
            if values:
                impact_parts.append(", ".join(_clean(v, 30).upper() for v in values[:4]))

        extracted = [_clean(v, 200) for v in row.get("extracted-results") or []]
        evidence = f"nuclei template '{template}' matched at {matched}"
        if row.get("matcher-name"):
            evidence += f" (matcher: {_clean(row.get('matcher-name'), 80)})"
        if extracted:
            evidence += " — extracted: " + "; ".join(extracted[:5])

        steps = [f"Re-run the exact check: nuclei -id {template} -u "
                 f"{_clean(row.get('url') or matched, 300)}"]
        curl = _clean(row.get("curl-command"), 900)
        if curl:
            steps.append("Send the same request by hand and inspect the response: " + curl)
        steps.append("Confirm the response contains the condition the template "
                     "describes before reporting it.")

        references = info.get("reference") or []
        if isinstance(references, str):
            references = [references]
        references = [_clean(r, 300) for r in references[:4]]
        if row.get("template-url"):
            references.append(_clean(row.get("template-url"), 300))

        host = urlparse(matched).hostname or _clean(row.get("host"), 253)
        run.report(
            severity, name, asset=host or ctx.target, location=matched,
            detail=description or f"The nuclei template '{template}' matched.",
            impact=" · ".join(impact_parts),
            evidence=evidence, steps=steps,
            remediation=_clean(" ".join(str(info.get("remediation") or "").split()), 600),
            references=references)
        run.hit(f"{severity.label} {name} → {matched}")
    return f"{matches} match(es) across {len(urls)} URL(s)"


async def run_nikto(run: Run) -> str:
    ctx = run.ctx
    urls = web_targets(ctx, 10 if run.deep else 3)
    if not urls:
        return "no web targets"
    ctx.progress.task(run.key, f"nikto: scanning {len(urls)} URL(s)", total=len(urls))
    total = 0
    for index, url in enumerate(urls):
        if ctx.cancelled():
            break
        out = run.file(f"nikto-{index}.json")
        await run.sh([run.bin, "-h", url, "-Format", "json", "-output", out,
                      "-maxtime", "600s" if run.deep else "300s", "-nointeractive"],
                     timeout=660 if run.deep else 360)
        ctx.progress.advance(run.key)
        data = _load_json(out)
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            continue
        for block in data:
            if not isinstance(block, dict):
                continue
            for item in (block.get("vulnerabilities") or [])[:60]:
                if not isinstance(item, dict):
                    continue
                message = _clean(item.get("msg"), 400)
                if not message:
                    continue
                path = _clean(item.get("url"), 300) or "/"
                if not path.startswith("/"):
                    path = "/" + path
                method = _clean(item.get("method"), 10).upper() or "GET"
                if not re.fullmatch(r"[A-Z]{3,10}", method):
                    method = "GET"
                full = url + path
                hardening = "header" in message.lower()
                total += 1
                reference = _clean(item.get("references"), 300)
                run.report(
                    Severity.INFO if hardening else Severity.LOW,
                    message[:150],
                    asset=full, location=f"{method} {full}",
                    detail=message,
                    impact="" if hardening else
                           "Default files, outdated software and misconfiguration "
                           "found by nikto are the common entry points used by "
                           "opportunistic attackers.",
                    evidence=f"nikto test {_clean(item.get('id'), 20)} matched on "
                             f"{method} {path}",
                    steps=[f"Request it: curl -sk -i -X {method} {shlex.quote(full)}",
                           f"Re-run the scanner: nikto -h {url}"],
                    references=[reference] if reference.startswith("http") else [])
    return f"{total} item(s) across {len(urls)} URL(s)"


async def run_ffuf(run: Run) -> str:
    ctx = run.ctx
    urls = web_targets(ctx, 10 if run.deep else 3)
    if not urls:
        return "no web targets"
    wordlist = next((w for w in _WORDLISTS if os.path.isfile(w)), "")
    if not wordlist:
        wordlist = run.write("paths.txt", _BUILTIN_PATHS)
    ctx.progress.task(run.key, f"ffuf: content discovery on {len(urls)} URL(s)",
                      total=len(urls))

    found_total = 0
    for index, url in enumerate(urls):
        if ctx.cancelled():
            break
        out = run.file(f"ffuf-{index}.json")
        await run.sh(
            [run.bin, "-u", url + "/FUZZ", "-w", wordlist, "-of", "json", "-o", out,
             "-mc", "200,204,301,302,307,401,403,405", "-ac",
             "-t", str(max(5, min(ctx.cfg.concurrency, 40))),
             "-timeout", str(int(max(3, min(ctx.cfg.timeout, 15)))),
             "-maxtime", "300" if run.deep else "180", "-s"],
            timeout=360 if run.deep else 240)
        ctx.progress.advance(run.key)
        data = _load_json(out)
        if not isinstance(data, dict):
            continue

        paths: list[tuple[str, int, int]] = []
        for row in data.get("results") or []:
            if not isinstance(row, dict):
                continue
            word = str((row.get("input") or {}).get("FUZZ", ""))
            hit = str(row.get("url", ""))
            # Calibration requests leak into the results with a random suffix.
            if not word or not hit.endswith("/" + word):
                continue
            status = row.get("status")
            if isinstance(status, int):
                paths.append((_clean(word, 200), status, int(row.get("length") or 0)))
        if not paths:
            continue
        found_total += len(paths)
        paths.sort()
        listing = [f"{url}/{word} — HTTP {status}, {length} bytes"
                   for word, status, length in paths]
        sensitive = [(word, status) for word, status, _ in paths
                     if _SENSITIVE_PATH.search("/" + word)]
        host = urlparse(url).hostname or ctx.target

        if sensitive:
            word, status = sensitive[0]
            run.report(
                Severity.LOW,
                f"{len(sensitive)} potentially sensitive paths respond",
                asset=host, location=f"{url}/{word}",
                detail="Content discovery found paths whose names indicate "
                       "administration, configuration, backups or version-control "
                       "data, and the server answered each of them.",
                impact="These are the locations where credentials, source code "
                       "and admin functions are usually found. A 200 means the "
                       "content is served; a 401 or 403 confirms the path exists "
                       "and is worth testing for access-control bypass.",
                evidence=f"GET {url}/{word} returned HTTP {status}",
                affected=[f"{url}/{w} — HTTP {s}" for w, s in sensitive[:60]],
                steps=[f"Request the path: curl -sk -i {shlex.quote(url + '/' + word)}",
                       "Review the response body for credentials, source code "
                       "or an administrative interface.",
                       f"Repeat the discovery: ffuf -u {url}/FUZZ -w "
                       f"{wordlist if wordlist.startswith('/usr') else '<wordlist>'} -ac"],
                remediation="Remove files that should not be deployed and "
                            "require authentication on administrative paths.")
        run.report(
            Severity.INFO,
            f"{len(paths)} paths found by content discovery",
            asset=host, location=url + "/",
            detail="These paths are not necessarily linked from the site but "
                   "the server answers them.",
            impact="Unlinked content is the part of an application that "
                   "receives the least review.",
            evidence=listing[0],
            affected=listing[:150],
            steps=[f"Request any entry: curl -sk -i {shlex.quote(url + '/' + paths[0][0])}"])
    return f"{found_total} path(s) across {len(urls)} URL(s)"


# ══════════════════════════════════════════════════════════════════════════
# Port phase
# ══════════════════════════════════════════════════════════════════════════

_NMAP_TOP = {"top10": "10", "top25": "25", "top100": "100", "top1000": "1000"}


async def run_nmap(run: Run) -> str:
    from modules import abhimanyu

    ctx = run.ctx
    cfg = ctx.cfg
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    open_map: dict[str, list[dict]] = ctx.result.infra.setdefault("open_ports", {})

    known = {h: v for h, v in open_map.items() if v and _safe_host(h)}
    argv = [run.bin, "-Pn", "-sV", "--script", "default and safe", "-T4",
            "--host-timeout", "30m" if run.deep else "12m"]
    want_udp = cfg.scan_udp

    if known:
        # The port chakra already swept. Ask nmap only about what is open —
        # what the service is, its version, and what its scripts report.
        tcp = sorted({r["port"] for v in known.values() for r in v
                      if r.get("proto", "tcp") == "tcp"})
        udp = sorted({r["port"] for v in known.values() for r in v
                      if r.get("proto") == "udp"})
        hosts = sorted(known)
        spec = []
        if tcp:
            spec.append("T:" + ",".join(map(str, tcp)))
        if udp and root:
            spec.append("U:" + ",".join(map(str, udp)))
        if not spec:
            return "nothing open to fingerprint"
        argv += ["-sS" if root else "-sT"] if tcp else []
        argv += ["-sU"] if (udp and root) else []
        argv += ["-p", ",".join(spec)]
        scope = f"{len(tcp)} TCP / {len(udp) if root else 0} UDP open port(s)"
    else:
        # No sweep to build on (the port chakra was not selected, or found
        # nothing): nmap does the scan itself, with the chosen profile.
        hosts = [e.host for e in abhimanyu.select_targets(
            ctx, len(cfg.ports), run.key) if _safe_host(e.host)]
        if not hosts:
            return "no resolved hosts to scan"
        if cfg.scan_tcp:
            argv.append("-sS" if root else "-sT")
        if want_udp and root:
            argv.append("-sU")
        if cfg.custom_ports:
            argv += ["-p", ",".join(map(str, cfg.ports))]
        elif cfg.ports_profile == "all":
            argv.append("-p-")
        else:
            argv += ["--top-ports", _NMAP_TOP.get(cfg.ports_profile, "25")]
        scope = f"profile {cfg.ports_profile}/{cfg.protocol}"
    if want_udp and not root:
        run.note("UDP scanning with nmap needs root — TCP only")

    out = run.file("nmap.xml")
    argv += ["-oX", out, *hosts]
    ctx.progress.task(run.key, f"nmap: service detection on {len(hosts)} host(s) — {scope}")
    await run.sh(argv, timeout=3600 if run.deep else 1500)

    try:
        root_node = ET.parse(out).getroot()
    except (ET.ParseError, OSError):
        raise ToolError("produced no readable XML (stopped before it finished?)")

    identified: list[str] = []
    new_ports: dict[str, list[dict]] = {}
    script_notes: list[str] = []
    for host_node in root_node.findall("host"):
        names = [n.get("name", "").lower() for n in host_node.findall("hostnames/hostname")
                 if n.get("type") == "user"]
        address = next((a.get("addr", "") for a in host_node.findall("address")
                        if a.get("addrtype") in ("ipv4", "ipv6")), "")
        host = next((n for n in names if n in hosts), "") or (
            address if address in hosts else "")
        if not host:
            host = next((h for h in hosts
                         if (e := _entry_for(ctx, h)) is not None and address in e.ips), "")
        if not host:
            continue
        entry = _entry_for(ctx, host)

        for port_node in host_node.findall("ports/port"):
            state = port_node.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                port = int(port_node.get("portid", "0"))
            except ValueError:
                continue
            proto = port_node.get("protocol", "tcp")
            service = port_node.find("service")
            name = product = ""
            if service is not None:
                name = _clean(service.get("name"), 40)
                product = _clean(" ".join(filter(None, (
                    service.get("product"), service.get("version"),
                    f"({service.get('extrainfo')})" if service.get("extrainfo") else "",
                ))), 160)
                if service.get("tunnel") == "ssl" and name and "ssl" not in name:
                    name = f"ssl/{name}"

            records = open_map.setdefault(host, [])
            record = next((r for r in records
                           if r["port"] == port and r.get("proto", "tcp") == proto), None)
            if record is None:
                record = {"port": port, "proto": proto,
                          "service": abhimanyu.label(port, proto), "banner": "",
                          "version": ""}
                records.append(record)
                new_ports.setdefault(host, []).append(record)
                if entry is not None:
                    target_list = entry.ports if proto == "tcp" else entry.udp_ports
                    if port not in target_list:
                        target_list.append(port)
                        target_list.sort()
                run.hit(f"{host}:{port}/{proto} open")
            if record["service"] in ("unknown", "") and name and name != "unknown":
                record["service"] = name
            if product:
                record["version"] = product
                identified.append(f"{host}:{port}/{proto} — {name or record['service']} "
                                  f"— {product}")
            scripts = []
            for script in port_node.findall("script"):
                output = _clean(" ".join((script.get("output") or "").split()), 240)
                if output:
                    scripts.append(f"{_clean(script.get('id'), 40)}: {output}")
            if scripts:
                record["scripts"] = scripts[:8]
                script_notes.append(f"{host}:{port}/{proto} — {scripts[0]}")
        records = open_map.get(host)
        if records:
            records.sort(key=lambda r: (r.get("proto", "tcp"), r["port"]))

    if new_ports:
        abhimanyu.report_exposures(ctx, new_ports, tool="nmap")

    if identified:
        first = identified[0].split(" — ")[0]
        host_part, port_part = first.rsplit(":", 1)
        run.report(
            Severity.INFO,
            f"{len(identified)} service versions identified",
            asset=ctx.target, location=first,
            detail="nmap completed protocol-level probes against each open port "
                   "and identified the software answering and its version.",
            impact="A product name and version is what turns an open port into "
                   "a list of applicable CVEs. Every entry below should be "
                   "checked against its vendor's advisories.",
            evidence=identified[0],
            affected=identified[:150] + [f"script — {s}" for s in script_notes[:40]],
            steps=[f"Run: nmap -Pn -sV -p {port_part.split('/')[0]} {host_part}",
                   "Look up the reported product and version in the vendor's "
                   "security advisories or at https://nvd.nist.gov/."],
            remediation="Patch outdated services and close ports that do not "
                        "need to be reachable from the internet.")
    total_open = sum(len(v) for v in open_map.values())
    return (f"{len(identified)} service version(s) on {len(hosts)} host(s), "
            f"{sum(len(v) for v in new_ports.values())} port(s) the native scan "
            f"had not seen, {total_open} open in total")


# ══════════════════════════════════════════════════════════════════════════
# Registry
# ══════════════════════════════════════════════════════════════════════════

TOOLS: list[Tool] = [
    Tool("subfinder", "subfinder", ("subfinder",), "subs", False, "Subdomains",
         "Passive subdomain enumeration across dozens of sources",
         "apt install subfinder", run_subfinder),
    Tool("theharvester", "theHarvester", ("theHarvester", "theharvester"), "subs", False,
         "Subdomains", "Hosts and staff email addresses from public sources",
         "apt install theharvester", run_theharvester),
    Tool("dnsrecon", "dnsrecon", ("dnsrecon",), "subs", False, "Subdomains",
         "Standard DNS record enumeration — SOA, NS, MX, SRV, TXT",
         "apt install dnsrecon", run_dnsrecon),
    Tool("httpx", "httpx", ("httpx-toolkit", "httpx"), "http", True, "Web",
         "HTTP probing on standard and alternate ports, with technology detection",
         "apt install httpx-toolkit", run_httpx),
    Tool("whatweb", "WhatWeb", ("whatweb",), "http", True, "Web",
         "Identifies web technologies and the versions they disclose",
         "apt install whatweb", run_whatweb),
    Tool("wafw00f", "wafw00f", ("wafw00f",), "http", True, "Web",
         "Detects and names the web application firewall in front of a host",
         "apt install wafw00f", run_wafw00f),
    Tool("sslscan", "sslscan", ("sslscan",), "http", True, "TLS",
         "TLS protocol versions, cipher suites, Heartbleed and certificate checks",
         "apt install sslscan", run_sslscan),
    Tool("nuclei", "nuclei", ("nuclei",), "http", True, "Vulnerabilities",
         "Template-based checks for known CVEs, exposures and misconfigurations",
         "apt install nuclei", run_nuclei),
    Tool("nikto", "nikto", ("nikto",), "http", True, "Vulnerabilities",
         "Web server scan for default files, outdated software and misconfiguration",
         "apt install nikto", run_nikto),
    Tool("ffuf", "ffuf", ("ffuf",), "http", True, "Content discovery",
         "Finds unlinked files and directories by requesting a wordlist of paths",
         "apt install ffuf", run_ffuf),
    Tool("nmap", "nmap", ("nmap",), "ports", True, "Ports",
         "Service and version detection with safe default scripts, TCP and UDP",
         "apt install nmap", run_nmap),
]

TOOL_BY_KEY: dict[str, Tool] = {tool.key: tool for tool in TOOLS}
TOOL_KEYS: list[str] = [tool.key for tool in TOOLS]


def catalogue() -> list[dict[str, Any]]:
    """Every known tool with whether it is installed here. Feeds both UIs."""
    rows = []
    for tool in TOOLS:
        path = tool.path()
        rows.append({
            "key": tool.key, "name": tool.name, "category": tool.category,
            "phase": tool.phase, "chakra": CHAKRA_BY_KEY[tool.phase]["name"],
            "active": tool.active, "summary": tool.summary,
            "installed": bool(path), "path": path, "install": tool.install,
        })
    return rows


def phase_has_tools(cfg, phase: str) -> bool:
    return any(TOOL_BY_KEY[k].phase == phase for k in cfg.tools if k in TOOL_BY_KEY)


async def run_phase(ctx: Context, phase: str) -> None:
    """Run every selected tool that belongs to this phase, one at a time."""
    for key in ctx.cfg.tools:
        tool = TOOL_BY_KEY.get(key)
        if tool is None or tool.phase != phase:
            continue
        record: dict[str, Any] = {
            "key": tool.key, "name": tool.name, "phase": phase,
            "chakra": CHAKRA_BY_KEY[phase]["name"], "command": "", "commands": 0,
            "status": "", "seconds": 0.0, "summary": "",
        }
        ctx.result.tools.append(record)

        if ctx.cancelled():
            record.update(status="skipped", summary="scan stopped")
            continue
        if tool.active and ctx.cfg.passive_only:
            record.update(status="skipped", summary="sends traffic to the target "
                                                    "— not run in passive-only mode")
            ctx.progress.note(phase, f"{tool.name}: skipped (--passive-only)")
            continue
        binary = tool.path()
        if not binary:
            record.update(status="not installed", summary=f"install with: {tool.install}")
            ctx.progress.note(phase, f"{tool.name}: not installed ({tool.install})")
            continue

        ctx.progress.task(phase, f"{tool.name}: running")
        started = time.time()
        work = tempfile.mkdtemp(prefix=f"chakraview-{tool.key}-")
        run = Run(ctx, tool, binary, work)
        try:
            summary = await tool.runner(run)
            status = "partial" if run.partial else "completed"
            if run.partial:
                summary += " — stopped early, results are partial"
        except ToolError as exc:
            status, summary = "failed", str(exc)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # A tool whose output we could not read must not end the scan.
            status, summary = "failed", f"{type(exc).__name__}: {exc}"
            ctx.result.errors.append(f"{tool.name}: {type(exc).__name__}: {exc}")
        finally:
            shutil.rmtree(work, ignore_errors=True)

        record.update(
            status=status, summary=_clean(summary, 300),
            seconds=round(time.time() - started, 1),
            command=_clean(run.commands[0], 600) if run.commands else "",
            commands=len(run.commands))
        ctx.progress.chakra_done(phase, f"{tool.name}: {record['summary']}")
