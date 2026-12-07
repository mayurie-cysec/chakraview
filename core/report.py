"""Report writers — HTML, JSON, PDF and Excel.

One scan, four artefacts for four readers:

  html   the working copy: self-contained, filterable, every link live
  pdf    the deliverable: cover page, contents, page numbers — what gets
         attached to an email or handed to a client
  xlsx   the tracker: one finding per row, ready to assign and filter
  json   everything, for tooling

Each finding is written the same way in all of them: where it was seen, what
was seen, why it matters, the evidence, how to reproduce it by hand, and what
to change.

Everything written here goes through modules.shuddhi first. A report is the
artefact that gets forwarded to other people, so untrusted strings collected
from a target must not be able to inject markup into the HTML or PDF, or a
formula into the spreadsheet.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any

from core.context import CHAKRA_BY_KEY
from core.models import Finding, ScanResult
from modules import shuddhi

FORMATS = ("html", "json", "pdf", "xlsx")
FORMAT_LABELS = {"html": "HTML", "json": "JSON", "pdf": "PDF", "xlsx": "Excel"}
# What an operator might type for each.
FORMAT_ALIASES = {"excel": "xlsx", "xls": "xlsx"}

SEV_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
VERSION = "2.0"

SEVERITY_MEANING = {
    "CRITICAL": "Direct access to data or code execution. Act immediately.",
    "HIGH": "A clear path to compromise that needs one more step.",
    "MEDIUM": "A real weakness that requires particular conditions to exploit.",
    "LOW": "A hardening gap, or context that makes other attacks easier.",
    "INFO": "Attack surface worth knowing about. Not a weakness in itself.",
}


class ReportError(Exception):
    """A format could not be written. The message says what to install."""


def normalise_formats(formats: list[str]) -> list[str]:
    """Resolve aliases and 'all'; drop anything unknown; keep the order."""
    if "all" in formats:
        return list(FORMATS)
    out: list[str] = []
    for fmt in formats:
        fmt = FORMAT_ALIASES.get(fmt, fmt)
        if fmt in FORMATS and fmt not in out:
            out.append(fmt)
    return out


def write_all(result: ScanResult, out_dir: str, formats: list[str],
              problems: list[str] | None = None) -> dict[str, str]:
    """Write each requested format and return {format: path}.

    A format that cannot be produced (a missing library, say) is skipped and
    described in `problems` rather than costing the formats that can.
    """
    requested = normalise_formats(formats)
    if not requested:
        return {}

    os.makedirs(out_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime(result.started_at))
    base = f"chakraview_{shuddhi.sanitize_filename(result.target)}_{stamp}"

    writers = {"html": _write_html, "json": _write_json,
               "pdf": _write_pdf, "xlsx": _write_xlsx}
    paths: dict[str, str] = {}
    for fmt in requested:
        path = os.path.join(out_dir, f"{base}.{fmt}")
        try:
            writers[fmt](result, path)
        except ReportError as exc:
            if problems is None:
                raise
            problems.append(f"{FORMAT_LABELS[fmt]} report not written: {exc}")
            continue
        try:
            os.chmod(path, 0o600)   # recon output about a target: owner only
        except OSError:
            pass
        paths[fmt] = path
    return paths


# ══════════════════════════════════════════════════════════════════════════
# Shared
# ══════════════════════════════════════════════════════════════════════════

def _h(value: Any, max_len: int = 4000) -> str:
    """Sanitize then HTML-escape. Every untrusted value goes through this."""
    return shuddhi.escape_html(value, max_len=max_len)


def _report_id(result: ScanResult) -> str:
    return "CV-" + time.strftime("%Y%m%d-%H%M%S", time.localtime(result.started_at))


def _duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {seconds:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def _source(finding: Finding) -> str:
    """Who found it: the chakra, and the external tool when there was one."""
    chakra = finding.chakra.title() if finding.chakra else "ChakraView"
    return f"{finding.tool} (via {chakra})" if finding.tool else chakra


def _port_rows(result: ScanResult) -> list[dict[str, Any]]:
    rows = []
    for host, records in sorted(((result.infra or {}).get("open_ports") or {}).items()):
        for record in records:
            rows.append({
                "host": host,
                "port": record.get("port"),
                "proto": record.get("proto", "tcp"),
                "service": record.get("service", ""),
                "detail": record.get("version") or record.get("banner") or "",
                "scripts": record.get("scripts") or [],
            })
    return rows


def _summary_text(result: ScanResult) -> list[str]:
    """The executive summary, written from the numbers."""
    counts = result.severity_counts()
    findings = result.findings_sorted()
    chakras = len(result.args.get("chakras", []))
    tools = [t for t in result.tools if t.get("status") in ("completed", "partial")]
    when = time.strftime("%d %B %Y", time.localtime(result.started_at))

    first = (f"ChakraView assessed the external attack surface of {result.target} on "
             f"{when}. {chakras} reconnaissance module(s)"
             + (f" and {len(tools)} external tool(s)" if tools else "")
             + f" ran for {_duration(result.duration)} and recorded "
             f"{len(findings)} finding(s).")

    serious = counts["CRITICAL"] + counts["HIGH"]
    if not findings:
        second = "Nothing was recorded against the target in the scope that was run."
    elif serious:
        second = (f"{serious} finding(s) are rated critical or high and should be "
                  "dealt with first: each one is a short path to data or to "
                  "control of a system.")
    elif counts["MEDIUM"]:
        second = ("No critical or high-severity issue was found. "
                  f"{counts['MEDIUM']} medium-severity weakness(es) need attention.")
    else:
        second = ("No critical, high or medium-severity issue was found. What was "
                  "recorded is hardening work and attack-surface context.")

    third = (f"The overall rating is {result.risk_label} "
             f"({result.risk_score} out of 100). The scan covered "
             f"{len(result.subdomains)} hostname(s), of which "
             f"{len(result.hosts_alive())} serve HTTP, and found "
             f"{len(_port_rows(result))} open port(s).")
    return [first, second, third]


_COMMAND = re.compile(
    r"^(?:(?P<label>[^:]{3,90}):\s+)?"
    r"(?P<cmd>(?:curl|dig|nmap|nc|openssl|sslscan|nuclei|nikto|ffuf|whatweb|wafw00f|"
    r"theHarvester|python3|export|for|redis-cli|snmpwalk|ntpq|nmblookup|rpcinfo|"
    r"smbclient|showmount|rsync|telnet|pg_isready|printf|grep)\s.+)$", re.S)


def split_step(step: str) -> tuple[str, str, str]:
    """Split a reproduction step into (label, command, note).

    Steps are plain strings so every front end can show them; this finds the
    command inside one so it can be set in monospace and copied cleanly.
    """
    match = _COMMAND.match(step.strip())
    if not match:
        return step.strip(), "", ""
    command, _, note = match.group("cmd").partition("  — ")
    return (match.group("label") or "").strip(), command.strip(), note.strip()


# ══════════════════════════════════════════════════════════════════════════
# JSON
# ══════════════════════════════════════════════════════════════════════════

def _write_json(result: ScanResult, path: str) -> None:
    payload = result.to_dict()
    payload = {
        "report": {
            "id": _report_id(result),
            "generator": f"ChakraView {VERSION}",
            "summary": _summary_text(result),
        },
        **payload,
    }
    payload = shuddhi.sanitize_tree(payload, max_len=4000)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False, default=str)


# ══════════════════════════════════════════════════════════════════════════
# HTML — shared by the on-screen report and the PDF
# ══════════════════════════════════════════════════════════════════════════

_LOGO = (
    '<svg class="mark" viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" '
    'role="img" aria-label="ChakraView">'
    '<rect width="64" height="64" rx="14" fill="#0c0705"/>'
    '<circle cx="32" cy="32" r="25" fill="none" stroke="#ff7a18" stroke-width="3"/>'
    '<circle cx="32" cy="32" r="17" fill="none" stroke="#e05c0c" stroke-width="2"/>'
    '<circle cx="32" cy="32" r="10" fill="none" stroke="#fcb13f" stroke-width="1.6"/>'
    '<g stroke="#ff7a18" stroke-width="2.4" stroke-linecap="round">'
    '<path d="M32 7v10M32 47v10M7 32h10M47 32h10"/></g>'
    '<g stroke="#f5c542" stroke-width="2" stroke-linecap="round">'
    '<path d="M14.3 14.3l7 7M42.7 42.7l7 7M49.7 14.3l-7 7M21.3 42.7l-7 7"/></g>'
    '<circle cx="32" cy="32" r="5" fill="#f5c542"/></svg>'
)

_FAVICON = (
    "data:image/svg+xml,"
    "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E"
    "%3Crect width='64' height='64' rx='14' fill='%230c0705'/%3E"
    "%3Ccircle cx='32' cy='32' r='25' fill='none' stroke='%23ff7a18' stroke-width='3'/%3E"
    "%3Ccircle cx='32' cy='32' r='15' fill='none' stroke='%23e05c0c' stroke-width='2'/%3E"
    "%3Ccircle cx='32' cy='32' r='5' fill='%23f5c542'/%3E%3C/svg%3E"
)

# Structure and components. Colours come from the theme block that follows.
_CSS_BASE = """
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--page);color:var(--text);
  font:14.5px/1.6 "Inter",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
.wrap{max-width:1120px;margin:0 auto;padding:0 22px}
a{color:var(--link);text-decoration:none}
a:hover{text-decoration:underline}
code,.mono{font-family:ui-monospace,"SF Mono","Cascadia Mono",Menlo,Consolas,monospace;font-size:.9em}
code{background:var(--code-bg);border:1px solid var(--line);border-radius:5px;padding:1px 5px;
  word-break:break-word;overflow-wrap:anywhere}
h1,h2,h3,h4{line-height:1.25;margin:0}
.mark{width:40px;height:40px;flex-shrink:0}

/* Masthead */
.mast{display:flex;align-items:center;gap:13px;padding:16px 0;border-bottom:1px solid var(--line)}
.brand{font-size:17px;font-weight:700;letter-spacing:.16em}
.brand span{color:var(--accent)}
.mast .meta{margin-left:auto;text-align:right;font-size:12px;color:var(--muted);line-height:1.5}

/* Title block */
.title{padding:34px 0 8px}
.kicker{font-size:11.5px;letter-spacing:.24em;text-transform:uppercase;color:var(--accent);font-weight:600}
.title h1{font-size:34px;letter-spacing:-.02em;margin:8px 0 6px;overflow-wrap:anywhere}
.title p{margin:0;color:var(--muted)}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:1px;
  background:var(--line);border:1px solid var(--line);border-radius:10px;overflow:hidden;margin:22px 0 0}
.facts div{background:var(--panel);padding:11px 14px}
.facts dt{font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
.facts dd{margin:2px 0 0;font-weight:600;overflow-wrap:anywhere}

/* Sections */
section{padding:30px 0 6px}
section>h2{font-size:21px;display:flex;align-items:baseline;gap:11px;padding-bottom:9px;
  border-bottom:2px solid var(--accent);margin-bottom:16px}
section>h2 .n{color:var(--accent);font-size:14px;font-weight:700;letter-spacing:.06em}
h3.sub{font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);margin:22px 0 9px}
.lede{color:var(--muted);margin:0 0 14px}
p{margin:0 0 11px}

/* Risk + severity */
.overview{display:grid;grid-template-columns:minmax(210px,270px) 1fr;gap:18px;align-items:stretch}
.risk{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;text-align:center}
.risk .k{font-size:10.5px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.risk .score{font-size:52px;font-weight:800;line-height:1.05;margin:6px 0 0}
.risk .score small{font-size:16px;font-weight:500;color:var(--muted)}
.risk .label{display:inline-block;margin-top:8px;padding:3px 14px;border-radius:999px;
  font-weight:700;letter-spacing:.1em;font-size:12.5px;color:#fff}
.meter{height:8px;border-radius:99px;background:var(--line);overflow:hidden;margin-top:14px}
.meter i{display:block;height:100%;border-radius:99px}
.sevgrid{display:grid;grid-template-columns:repeat(5,1fr);gap:9px}
.sevbox{background:var(--panel);border:1px solid var(--line);border-top:4px solid;border-radius:10px;
  padding:12px 8px;text-align:center}
.sevbox b{display:block;font-size:28px;line-height:1.1}
.sevbox span{font-size:10.5px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
.dist{display:flex;height:12px;border-radius:99px;overflow:hidden;margin:13px 0 0;background:var(--line)}
.dist i{display:block;height:100%}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:9px;margin-top:14px}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 13px}
.tile b{display:block;font-size:20px}
.tile span{font-size:11px;color:var(--muted)}

.critical{--sev:var(--c-critical)} .high{--sev:var(--c-high)} .medium{--sev:var(--c-medium)}
.low{--sev:var(--c-low)} .info{--sev:var(--c-info)}
.sevbox,.find{border-top-color:var(--sev)}
.badge{display:inline-block;min-width:74px;text-align:center;padding:2px 9px;border-radius:5px;
  font-size:11px;font-weight:700;letter-spacing:.08em;color:#fff;background:var(--sev);white-space:nowrap}
.sevtext{color:var(--sev);font-weight:700}
.bg-sev{background:var(--sev)}

/* Tables */
.scroll{overflow-x:auto;border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:13px}
th{background:var(--th);color:var(--th-text);text-align:left;font-size:10.5px;letter-spacing:.1em;
  text-transform:uppercase;padding:9px 11px;white-space:nowrap}
td{padding:8px 11px;border-top:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
tbody tr:nth-child(even) td{background:var(--stripe)}
td.nowrap{white-space:nowrap}
.muted{color:var(--muted)}
.small{font-size:12px}

/* Finding */
.find{background:var(--panel);border:1px solid var(--line);border-top:4px solid var(--sev);
  border-radius:12px;margin:0 0 18px;overflow:hidden}
.find header{display:flex;flex-wrap:wrap;align-items:center;gap:10px;padding:14px 18px 12px;
  border-bottom:1px solid var(--line)}
.find .fid{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;color:var(--muted);font-weight:600}
.find h3{font-size:16.5px;flex:1 1 320px;overflow-wrap:anywhere}
.where{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:1px;
  background:var(--line);border-bottom:1px solid var(--line)}
.where div{background:var(--where);padding:9px 18px}
.where dt{font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
.where dd{margin:1px 0 0;font-weight:600;overflow-wrap:anywhere}
.fbody{padding:6px 18px 14px}
.fbody h4{font-size:10.5px;letter-spacing:.13em;text-transform:uppercase;color:var(--accent);margin:13px 0 4px}
.fbody p{margin:0}
.evidence{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;background:var(--code-bg);
  border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:6px;padding:9px 12px;
  white-space:pre-wrap;overflow-wrap:anywhere}
ul.items{margin:0;padding:0;list-style:none;border:1px solid var(--line);border-radius:6px;overflow:hidden}
ul.items li{padding:5px 12px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;
  overflow-wrap:anywhere;border-top:1px solid var(--line)}
ul.items li:first-child{border-top:0}
ul.items li:nth-child(even){background:var(--stripe)}
details.more summary{cursor:pointer;color:var(--link);font-size:12.5px;padding:6px 0}
ol.steps{margin:0;padding:0;list-style:none;counter-reset:step}
ol.steps li{counter-increment:step;position:relative;padding:5px 0 5px 34px}
ol.steps li::before{content:counter(step);position:absolute;left:0;top:5px;width:22px;height:22px;
  border-radius:50%;background:var(--accent);color:#fff;font-size:12px;font-weight:700;
  display:flex;align-items:center;justify-content:center}
ol.steps .cmd{display:block;margin:4px 0 2px;font-family:ui-monospace,Menlo,Consolas,monospace;
  font-size:12.5px;background:var(--cmd-bg);color:var(--cmd-text);border-radius:6px;padding:7px 11px;
  white-space:pre-wrap;overflow-wrap:anywhere}
ol.steps .note{display:block;font-size:12.5px;color:var(--muted)}
.fix{border:1px solid var(--line);border-left:3px solid var(--c-fix);background:var(--fix-bg);
  border-radius:6px;padding:9px 12px}
.refs{margin:0;padding-left:18px;font-size:12.5px}
.pills{display:flex;flex-wrap:wrap;gap:6px;list-style:none;margin:0;padding:0}
.pills li{border:1px solid var(--line);background:var(--panel);border-radius:999px;padding:3px 11px;font-size:12.5px}
.cols{columns:2 320px;list-style:none;margin:0;padding:0}
.cols li{break-inside:avoid;padding:2px 0;overflow-wrap:anywhere}
.callout{border:1px solid var(--line);border-left:4px solid var(--accent);background:var(--panel);
  border-radius:8px;padding:12px 16px;margin:16px 0}
.filters{display:flex;flex-wrap:wrap;gap:7px;margin:0 0 16px}
.filters button{font:inherit;font-size:12.5px;cursor:pointer;border:1px solid var(--line);background:var(--panel);
  color:var(--text);border-radius:999px;padding:5px 13px}
.filters button[aria-pressed="true"]{background:var(--accent);border-color:var(--accent);color:#fff}
footer{margin-top:34px;border-top:1px solid var(--line);padding:16px 0 30px;font-size:12px;color:var(--muted)}
footer .wrap{display:flex;flex-wrap:wrap;gap:16px}
.toc,.cover{display:none}
"""

_CSS_DARK = """
:root{--page:#0c0705;--panel:#150d07;--where:#1a1009;--line:#3a2413;--text:#fdf4e3;--muted:#c4a57e;
  --accent:#ff7a18;--link:#fcb13f;--code-bg:#1d1309;--th:#22150b;--th-text:#fcb13f;--stripe:rgba(255,122,24,.035);
  --cmd-bg:#000;--cmd-text:#fde9c8;--fix-bg:rgba(147,201,67,.07);--c-fix:#93c943;
  --c-critical:#e11d48;--c-high:#ea580c;--c-medium:#ca8a04;--c-low:#0d9488;--c-info:#78716c}
.mast{position:sticky;top:0;z-index:10;background:rgba(12,7,5,.94);backdrop-filter:blur(8px)}
@media print{
  :root{--page:#fff;--panel:#fff;--where:#faf7f2;--line:#e2d9cc;--text:#1c1410;--muted:#6b5d4f;
    --accent:#c2410c;--link:#9a3412;--code-bg:#f6f1ea;--th:#1d1309;--th-text:#fff;--stripe:#fbf8f3;
    --cmd-bg:#1d1309;--cmd-text:#fdf4e3;--fix-bg:#f1f8e8;--c-fix:#4d7c0f}
  .mast{position:static;background:none} .filters{display:none}
  .find{break-inside:avoid-page} details.more>*{display:block}
}
"""

_CSS_PRINT = """
:root{--page:#fff;--panel:#fff;--where:#faf7f2;--line:#e2d9cc;--text:#1c1410;--muted:#6b5d4f;
  --accent:#c2410c;--link:#9a3412;--code-bg:#f6f1ea;--th:#1d1309;--th-text:#fff;--stripe:#fbf8f3;
  --cmd-bg:#1d1309;--cmd-text:#fdf4e3;--fix-bg:#f1f8e8;--c-fix:#4d7c0f;
  --c-critical:#be123c;--c-high:#c2410c;--c-medium:#b45309;--c-low:#0f766e;--c-info:#57534e}
@page{size:A4;margin:22mm 15mm 19mm;
  @top-left{content:"ChakraView  ·  Reconnaissance report";font:8pt Helvetica,Arial,sans-serif;color:#6b5d4f}
  @top-right{content:string(target);font:8pt Helvetica,Arial,sans-serif;color:#6b5d4f}
  @bottom-left{content:"Confidential — authorised recipients only";font:8pt Helvetica,Arial,sans-serif;color:#6b5d4f}
  @bottom-right{content:"Page " counter(page) " of " counter(pages);font:8pt Helvetica,Arial,sans-serif;color:#6b5d4f}}
@page :first{margin:0;@top-left{content:none}@top-right{content:none}@bottom-left{content:none}@bottom-right{content:none}}
body{font-size:10pt;line-height:1.5}
.wrap{max-width:none;padding:0}
.mast,.title,.filters,footer{display:none}
section{padding:0 0 4mm}
section>h2{font-size:15pt;break-after:avoid;margin-top:2mm}
section.brk{break-before:page}
table{font-size:8.5pt} th{font-size:7.5pt} thead{display:table-header-group} tr{break-inside:avoid}
.scroll{overflow:visible}
.find{break-inside:auto;overflow:visible;margin-bottom:6mm}
.find header,.where,.fbody h4{break-after:avoid}
.find h3{font-size:11.5pt}
.where{display:table;width:100%;break-inside:avoid;border-collapse:collapse}
.where div{display:table-cell;border-right:.2mm solid var(--line);vertical-align:top}
.where div:first-child{width:52%}
.tiles{grid-template-columns:repeat(3,1fr)}
.tile b{font-size:14pt}
.facts{grid-template-columns:repeat(5,1fr)}
ol.steps li,ul.items li,.evidence,.fix{break-inside:avoid}
.fbody h4{break-after:avoid}
ul.items li,ol.steps .cmd,.evidence{font-size:8.5pt}
details.more summary{display:none}
.sevgrid b{font-size:20pt}
.risk .score{font-size:36pt}
.cols{columns:2}

.cover{display:flex;flex-direction:column;height:297mm;width:210mm;background:#0c0705;color:#fdf4e3;
  padding:26mm 20mm 18mm;break-after:page;string-set:target attr(data-target)}
.cover .top{display:flex;align-items:center;gap:5mm}
.cover .mark{width:20mm;height:20mm}
.cover .brand{font-size:20pt;color:#fdf4e3}
.cover .rule{height:1.2mm;width:36mm;background:#ff7a18;margin:46mm 0 8mm}
.cover .kicker{color:#fcb13f;font-size:10pt}
.cover h1{font-size:34pt;line-height:1.1;margin:4mm 0 3mm;color:#fff;overflow-wrap:anywhere}
.cover .tgt{font-size:20pt;color:#ff7a18;font-weight:700;overflow-wrap:anywhere}
.cover dl{display:grid;grid-template-columns:42mm 1fr;gap:3mm 4mm;margin:22mm 0 0;font-size:10.5pt}
.cover dt{color:#c4a57e;text-transform:uppercase;letter-spacing:.1em;font-size:8pt;padding-top:.8mm}
.cover dd{margin:0;font-weight:600}
.cover .conf{margin-top:auto;padding-top:5mm;border-top:.3mm solid #3a2413;font-size:8.5pt;color:#c4a57e}
.cover .pill{display:inline-block;padding:.6mm 4mm;border-radius:99px;color:#fff;font-weight:700;letter-spacing:.08em}

.toc{display:block;break-after:page}
.toc h2{font-size:15pt;padding-bottom:3mm;border-bottom:.6mm solid #c2410c;margin-bottom:5mm}
.toc ol{list-style:none;margin:0;padding:0}
.toc li{margin:0;padding:1.6mm 0;border-bottom:.2mm dotted #cbbfae}
.toc li.f{padding-left:7mm;font-size:9pt;border-bottom:0;padding-top:.6mm;padding-bottom:.6mm}
.toc a{color:#1c1410;display:flex;gap:3mm}
.toc a::after{content:target-counter(attr(href),page);margin-left:auto;color:#6b5d4f}
.toc .n{color:#c2410c;font-weight:700;min-width:7mm}
"""

_FILTER_JS = """
(function(){
  var buttons=document.querySelectorAll('.filters button');
  var cards=document.querySelectorAll('.find');
  var rows=document.querySelectorAll('#index tbody tr');
  for(var i=0;i<buttons.length;i++){
    buttons[i].addEventListener('click',function(e){
      var level=e.currentTarget.getAttribute('data-level');
      for(var j=0;j<buttons.length;j++){
        buttons[j].setAttribute('aria-pressed',String(buttons[j]===e.currentTarget));
      }
      function apply(nodes){
        for(var k=0;k<nodes.length;k++){
          nodes[k].hidden=!(level==='all'||nodes[k].getAttribute('data-sev')===level);
        }
      }
      apply(cards);apply(rows);
    });
  }
})();
"""


def _step_html(step: str) -> str:
    label, command, note = split_step(step)
    if not command:
        return f"<li>{_h(label, 900)}</li>"
    parts = []
    if label:
        parts.append(f"{_h(label, 300)}:")
    parts.append(f'<span class="cmd">{_h(command, 1200)}</span>')
    if note:
        parts.append(f'<span class="note">{_h(note, 400)}</span>')
    return "<li>" + "".join(parts) + "</li>"


def _items_html(items: list[str], visible: int, pdf: bool) -> str:
    """A list of affected items; long lists fold on screen and cap in print."""
    if pdf:
        cap = 40
        shown = items[:cap]
        html = '<ul class="items">' + "".join(f"<li>{_h(i, 500)}</li>" for i in shown) + "</ul>"
        if len(items) > cap:
            html += (f'<p class="muted small">… and {len(items) - cap} more — the '
                     "full list is in the HTML, Excel and JSON reports.</p>")
        return html
    head = '<ul class="items">' + "".join(f"<li>{_h(i, 500)}</li>" for i in items[:visible]) + "</ul>"
    if len(items) <= visible:
        return head
    rest = '<ul class="items">' + "".join(f"<li>{_h(i, 500)}</li>" for i in items[visible:]) + "</ul>"
    return (head + f'<details class="more"><summary>Show {len(items) - visible} more'
            f"</summary>{rest}</details>")


def _finding_html(finding: Finding, pdf: bool) -> str:
    level = finding.severity.label.lower()
    out = [f'<article class="find {level}" id="{_h(finding.id, 12)}" data-sev="{level}">',
           "<header>",
           f'<span class="fid">{_h(finding.id, 12)}</span>',
           f'<span class="badge">{finding.severity.label}</span>',
           f"<h3>{_h(finding.title, 300)}</h3>",
           "</header>",
           '<dl class="where">',
           f"<div><dt>Location</dt><dd><code>{_h(finding.location or finding.asset, 500)}</code></dd></div>",
           f"<div><dt>Asset</dt><dd>{_h(finding.asset, 300)}</dd></div>",
           f"<div><dt>Found by</dt><dd>{_h(_source(finding), 80)}</dd></div>",
           "</dl>",
           '<div class="fbody">']
    if finding.detail:
        out.append(f"<h4>Description</h4><p>{_h(finding.detail, 2500)}</p>")
    if finding.impact:
        out.append(f"<h4>Impact</h4><p>{_h(finding.impact, 1200)}</p>")
    if finding.evidence:
        out.append(f'<h4>Evidence</h4><div class="evidence">{_h(finding.evidence, 1500)}</div>')
    if finding.affected:
        out.append(f"<h4>Affected ({len(finding.affected)})</h4>"
                   + _items_html(finding.affected, 8, pdf))
    if finding.steps:
        out.append('<h4>Steps to reproduce</h4><ol class="steps">'
                   + "".join(_step_html(s) for s in finding.steps[:12]) + "</ol>")
    if finding.remediation:
        out.append(f'<h4>Remediation</h4><div class="fix">{_h(finding.remediation, 1200)}</div>')
    links = [r for r in finding.references[:6] if str(r).startswith(("http://", "https://"))]
    if links:
        out.append('<h4>References</h4><ul class="refs">' + "".join(
            f'<li><a href="{_h(r, 400)}" rel="noopener noreferrer nofollow" target="_blank">'
            f"{_h(r, 140)}</a></li>" for r in links) + "</ul>")
    out.append("</div></article>")
    return "".join(out)


def _table(headers: list[str], rows: list[list[str]], widths: list[str] | None = None) -> str:
    """rows hold ready-escaped HTML."""
    cols = ""
    if widths:
        cols = "<colgroup>" + "".join(
            f'<col style="width:{w}">' if w else "<col>" for w in widths) + "</colgroup>"
    head = "".join(f"<th>{h}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return (f'<div class="scroll"><table>{cols}<thead><tr>{head}</tr></thead>'
            f"<tbody>{body}</tbody></table></div>")


def build_html(result: ScanResult, pdf: bool = False) -> str:
    """The whole report as one HTML document.

    pdf=False is the interactive page. pdf=True is the same content laid out
    for paper: a cover, a table of contents with page numbers, light colours
    and no script.
    """
    counts = result.severity_counts()
    findings = result.findings_sorted()
    target = _h(result.target, 253)
    infra = result.infra or {}
    archive = result.archive or {}
    dns = result.dns or {}
    ports = _port_rows(result)
    report_id = _report_id(result)
    scanned = time.strftime("%d %B %Y, %H:%M", time.localtime(result.started_at))
    risk_class = {"CLEAN": "info"}.get(result.risk_label, result.risk_label.lower())
    limit = (lambda n: n) if not pdf else (lambda n: min(n, 150))

    sections: list[tuple[str, str, str]] = []     # (anchor, title, html)

    def section(anchor: str, title: str, body: list[str]) -> None:
        sections.append((anchor, title, "".join(body)))

    # ── 1. Executive summary ──────────────────────────────────────────────
    body = [f"<p>{_h(p, 900)}</p>" for p in _summary_text(result)]
    body.append('<div class="overview">')
    body.append(
        f'<div class="risk {risk_class}"><div class="k">Overall risk</div>'
        f'<div class="score sevtext">{result.risk_score}<small> / 100</small></div>'
        f'<span class="label bg-sev">{_h(result.risk_label, 12)}</span>'
        f'<div class="meter"><i class="bg-sev" style="width:{result.risk_score}%"></i></div></div>')
    body.append('<div><div class="sevgrid">')
    for severity in SEV_ORDER:
        body.append(f'<div class="sevbox {severity.lower()}"><b class="sevtext">'
                    f"{counts[severity]}</b><span>{severity.title()}</span></div>")
    body.append("</div>")
    if findings:
        body.append('<div class="dist">' + "".join(
            f'<i class="{s.lower()} bg-sev" style="width:{counts[s] * 100 / len(findings):.2f}%"></i>'
            for s in SEV_ORDER if counts[s]) + "</div>")
    body.append('<div class="tiles">')
    for label, value in (
        ("Hostnames", len(result.subdomains)),
        ("Resolving", len(result.hosts_resolved())),
        ("Web services", len(result.hosts_alive())),
        ("Open ports", len(ports)),
        ("Takeover candidates", len(result.takeover)),
        ("Secrets in JS", len(result.secrets)),
    ):
        body.append(f'<div class="tile"><b>{value}</b><span>{label}</span></div>')
    body.append("</div></div></div>")

    top = [f for f in findings if f.severity.label in ("CRITICAL", "HIGH", "MEDIUM")][:6]
    if top:
        body.append('<h3 class="sub">Priorities</h3>')
        body.append(_table(
            ["Ref", "Severity", "Finding", "Location"],
            [[f'<a href="#{_h(f.id, 12)}" class="mono">{_h(f.id, 12)}</a>',
              f'<span class="badge {f.severity.label.lower()}">{f.severity.label}</span>',
              _h(f.title, 200), f"<code>{_h(f.location, 200)}</code>"] for f in top],
            ["11%", "13%", "40%", ""]))
    body.append(
        '<div class="callout"><strong>How to read this report.</strong> This is '
        "reconnaissance output. Every finding states where it was observed and "
        "how to reproduce it; confirm each one against the live target before "
        "treating it as a vulnerability. Archive and search-engine results show "
        "what was once reachable, not necessarily what is reachable now.</div>")
    section("summary", "Executive summary", body)

    # ── 2. Findings index ─────────────────────────────────────────────────
    if findings:
        body = [f'<p class="lede">{len(findings)} finding(s), most severe first. '
                "Each reference links to the full write-up.</p>"]
        rows = "".join(
            f'<tr data-sev="{f.severity.label.lower()}">'
            f'<td class="nowrap"><a href="#{_h(f.id, 12)}" class="mono">{_h(f.id, 12)}</a></td>'
            f'<td><span class="badge {f.severity.label.lower()}">{f.severity.label}</span></td>'
            f"<td>{_h(f.title, 220)}</td>"
            f"<td><code>{_h(f.location or f.asset, 220)}</code></td>"
            f'<td class="small">{_h(_source(f), 60)}</td></tr>' for f in findings)
        body.append(
            '<div class="scroll" id="index"><table><colgroup><col style="width:10%">'
            '<col style="width:12%"><col style="width:35%"><col><col style="width:14%">'
            "</colgroup><thead><tr><th>Ref</th><th>Severity</th><th>Finding</th>"
            f"<th>Location</th><th>Found by</th></tr></thead><tbody>{rows}</tbody></table></div>")
        section("findings-index", "Findings at a glance", body)

    # ── 3. Detailed findings ──────────────────────────────────────────────
    body = []
    if findings:
        body.append('<div class="filters" role="group" aria-label="Filter findings by severity">'
                    f'<button type="button" data-level="all" aria-pressed="true">All ({len(findings)})</button>'
                    + "".join(
                        f'<button type="button" data-level="{s.lower()}" aria-pressed="false">'
                        f"{s.title()} ({counts[s]})</button>" for s in SEV_ORDER if counts[s])
                    + "</div>")
        body.extend(_finding_html(f, pdf) for f in findings)
    else:
        body.append('<p class="lede">No findings were recorded.</p>')
    section("findings", "Detailed findings", body)

    # ── 4. Attack surface ─────────────────────────────────────────────────
    body = []
    hosts = sorted(result.subdomains.values(), key=lambda e: (e.status or 999, e.host))
    if hosts:
        body.append('<h3 class="sub">Hosts</h3>')
        body.append(f'<p class="lede">{len(hosts)} collected · {len(result.hosts_resolved())} '
                    f"resolving · {len(result.hosts_alive())} serving HTTP.</p>")
        shown = hosts if not pdf else [h for h in hosts if h.resolved][:150]
        rows = []
        for entry in shown:
            status = "—" if entry.status is None else str(entry.status)
            name = (f'<a href="{_h(entry.url, 400)}" target="_blank" '
                    f'rel="noopener noreferrer nofollow">{_h(entry.host, 253)}</a>'
                    if entry.url else _h(entry.host, 253))
            port_text = ", ".join([str(p) for p in entry.ports]
                                  + [f"{p}/udp" for p in entry.udp_ports])
            rows.append([status, name, _h(", ".join(entry.ips[:3]), 200) or "—",
                         _h(entry.title, 120) or "—", _h(", ".join(entry.tech[:6]), 200) or "—",
                         _h(port_text, 200) or "—",
                         f'<span class="muted small">{_h(", ".join(sorted(entry.sources)), 200)}</span>'])
        body.append(_table(["HTTP", "Host", "Address", "Title", "Technology", "Ports", "Sources"],
                           rows, ["6%", "22%", "14%", "17%", "15%", "11%", ""]))
        if pdf and len(shown) < len(hosts):
            body.append(f'<p class="muted small">{len(hosts) - len(shown)} further '
                        "hostnames (unresolved, or beyond the first 150) are listed in "
                        "the HTML, Excel and JSON reports.</p>")

    if ports:
        body.append('<h3 class="sub">Open ports and services</h3>')
        body.append(_table(
            ["Host", "Port", "Service", "Version / banner"],
            [[_h(r["host"], 253), f'<span class="mono">{r["port"]}/{_h(r["proto"], 4)}</span>',
              _h(r["service"], 60),
              _h(r["detail"], 240) + "".join(
                  f'<div class="muted small">{_h(s, 260)}</div>' for s in r["scripts"][:4])]
             for r in ports[:limit(2000)]],
            ["28%", "11%", "17%", ""]))

    addresses = infra.get("addresses") or []
    if addresses:
        body.append('<h3 class="sub">Infrastructure</h3>')
        body.append(_table(
            ["Address", "Organisation", "Reverse DNS", "Location", "Edge / cloud"],
            [[f'<span class="mono">{_h(r.get("ip"), 60)}</span>', _h(r.get("org"), 200) or "—",
              _h(r.get("reverse_dns"), 253) or "—",
              _h(", ".join(p for p in (r.get("city"), r.get("country")) if p), 120) or "—",
              _h(r.get("cdn") or r.get("cloud") or "—", 80)] for r in addresses]))
    technologies = infra.get("technologies") or {}
    if technologies:
        body.append('<h3 class="sub">Technologies identified</h3><ul class="pills">' + "".join(
            f'<li>{_h(n, 60)} <span class="muted">×{c}</span></li>'
            for n, c in list(technologies.items())[:80]) + "</ul>")

    records = dns.get("records") or {}
    if records:
        body.append('<h3 class="sub">DNS records</h3>')
        body.append(_table(
            ["Type", "Value"],
            [[f"<strong>{_h(t, 10)}</strong>", f'<span class="mono">{_h(v, 600)}</span>']
             for t, values in records.items() for v in values][:limit(400)], ["10%", ""]))
        spf, dmarc = dns.get("spf"), dns.get("dmarc")
        selectors = dns.get("dkim_selectors") or []
        posture = [
            (f"SPF: {_h(spf.get('all') or 'no all mechanism', 20)}, {spf.get('lookups', 0)} lookups"
             if spf else "SPF: absent"),
            (f"DMARC: p={_h(dmarc.get('policy') or 'none', 20)}" if dmarc else "DMARC: absent"),
            (f"DKIM selectors: {_h(', '.join(selectors), 300)}" if selectors
             else "DKIM: no common selector found"),
        ]
        body.append('<ul class="pills" style="margin-top:10px">'
                    + "".join(f"<li>{p}</li>" for p in posture) + "</ul>")

    if result.takeover:
        body.append('<h3 class="sub">Subdomain takeover candidates</h3>')
        body.append(_table(
            ["Host", "CNAME", "Service", "Confidence", "Signal"],
            [[_h(h.get("host"), 253), _h(h.get("cname"), 253), _h(h.get("service"), 80),
              _h(h.get("confidence"), 20), _h(h.get("signal"), 300)] for h in result.takeover]))

    if result.secrets:
        body.append('<h3 class="sub">Secrets in client-side JavaScript</h3>'
                    '<p class="lede">Values are redacted.</p>')
        body.append(_table(
            ["Severity", "Type", "Source", "Value"],
            [[f'<span class="badge {str(s.get("severity", "info")).lower()}">'
              f'{_h(s.get("severity"), 20)}</span>', _h(s.get("type"), 100),
              f'<span class="mono small">{_h(s.get("source"), 400)}</span>',
              f'<span class="mono">{_h(s.get("match"), 100)}</span>'] for s in result.secrets[:200]],
            ["12%", "22%", "", "20%"]))

    if result.endpoints:
        cap = 500 if not pdf else 120
        body.append(f'<h3 class="sub">API endpoints recovered from JavaScript '
                    f"({len(result.endpoints)})</h3>")
        body.append('<ul class="cols mono small">' + "".join(
            f"<li>{_h(e, 300)}</li>" for e in result.endpoints[:cap]) + "</ul>")
        if len(result.endpoints) > cap:
            body.append(f'<p class="muted small">… and {len(result.endpoints) - cap} '
                        "more in the JSON report.</p>")

    if archive.get("found"):
        sensitive = archive.get("sensitive") or []
        parameters = archive.get("interesting_parameters") or {}
        body.append('<h3 class="sub">Web archive</h3>'
                    f'<p class="lede">{archive.get("total", 0)} archived URLs indexed.</p>')
        if sensitive:
            body.append(_table(
                ["Severity", "Type", "Archived URL"],
                [[f'<span class="badge {str(i.get("severity", "info")).lower()}">'
                  f'{_h(i.get("severity"), 20)}</span>', _h(i.get("ext"), 20),
                  f'<span class="mono small">{_h(i.get("url"), 500)}</span>']
                 for i in sensitive[:120 if not pdf else 60]], ["12%", "9%", ""]))
        if parameters:
            body.append(_table(
                ["Parameter", "Suggested class", "URLs", "Sample"],
                [[f'<span class="mono">{_h(n, 80)}</span>', _h(i.get("reason"), 120),
                  str(i.get("count", 0)),
                  f'<span class="mono small">{_h(i.get("sample"), 300)}</span>']
                 for n, i in sorted(parameters.items())[:limit(300)]],
                ["16%", "24%", "7%", ""]))
    if body:
        section("surface", "Attack surface", body)

    # ── 5. Search queries ─────────────────────────────────────────────────
    dork_data = result.dorks or {}
    queries = dork_data.get("queries") or []
    if queries:
        body = [f'<p class="lede">{len(queries)} prepared queries'
                + (", each a live link." if not pdf else
                   ". The links are live in the HTML report; the queries are printed here.")
                + f" {_h(dork_data.get('note'), 400)}</p>"]
        group = ""
        shown_queries = queries if not pdf else queries[:60]
        for dork in shown_queries:
            if dork["group"] != group:
                if group:
                    body.append("</tbody></table></div>")
                group = dork["group"]
                body.append(f'<h3 class="sub">{_h(group, 80)}</h3><div class="scroll"><table><tbody>')
            engines = " · ".join(
                f'<a href="{_h(u, 900)}" target="_blank" rel="noopener noreferrer nofollow">'
                f"{_h(e, 30)}</a>" for e, u in dork["urls"].items())
            body.append(f'<tr><td><span class="mono small">{_h(dork["query"], 400)}</span></td>'
                        f'<td class="nowrap small" style="width:22%">{engines}</td></tr>')
        if group:
            body.append("</tbody></table></div>")
        if not pdf:
            for name, links in (dork_data.get("platforms") or {}).items():
                body.append(f'<h3 class="sub">{_h(name, 80)}</h3><ul class="pills">' + "".join(
                    f'<li><a href="{_h(l.get("url"), 900)}" target="_blank" '
                    f'rel="noopener noreferrer nofollow">{_h(l.get("label"), 200)}</a></li>'
                    for l in links) + "</ul>")
        section("dorks", "Search queries for manual review", body)

    # ── 6. Scope and method ───────────────────────────────────────────────
    args = result.args or {}
    body = ['<h3 class="sub">Scope</h3>']
    scope_rows = [
        ["Target", f"<strong>{target}</strong>"],
        ["Started", _h(scanned, 60)],
        ["Duration", _duration(result.duration)],
        ["Mode", "Passive only — nothing was sent to the target" if args.get("passive_only")
         else ("Deep — raised limits" if args.get("deep") else "Standard")],
        ["Ports", f'{_h(args.get("ports"), 20)} · {_h(str(args.get("protocol", "tcp")).upper(), 8)}'],
        ["GitHub code search", "authenticated" if args.get("github_auth") else "not run (no token)"],
    ]
    body.append(_table(["Setting", "Value"], scope_rows, ["24%", ""]))

    body.append('<h3 class="sub">Modules run</h3>')
    ran = args.get("chakras") or []
    body.append(_table(
        ["#", "Chakra", "What it does"],
        [[_h(CHAKRA_BY_KEY[k]["num"], 6), _h(CHAKRA_BY_KEY[k]["name"].title(), 30),
          _h(CHAKRA_BY_KEY[k]["sub"], 200)] for k in ran if k in CHAKRA_BY_KEY],
        ["6%", "18%", ""]))

    if result.tools:
        body.append('<h3 class="sub">External tools</h3>'
                    '<p class="lede">Each tool was executed with the command shown and its '
                    "output merged into this report.</p>")
        body.append(_table(
            ["Tool", "Status", "Time", "Command", "Result"],
            [[f"<strong>{_h(t.get('name'), 30)}</strong>", _h(t.get("status"), 20),
              _duration(float(t.get("seconds") or 0)),
              f'<span class="mono small">{_h(t.get("command"), 600)}</span>'
              + (f'<div class="muted small">+ {int(t.get("commands", 1)) - 1} more run(s)</div>'
                 if int(t.get("commands") or 0) > 1 else ""),
              _h(t.get("summary"), 300)] for t in result.tools],
            ["11%", "13%", "9%", "37%", ""]))

    body.append('<h3 class="sub">Severity scale</h3>')
    body.append(_table(
        ["Rating", "Meaning"],
        [[f'<span class="badge {s.lower()}">{s}</span>', SEVERITY_MEANING[s]] for s in SEV_ORDER],
        ["16%", ""]))

    if result.skipped:
        body.append('<h3 class="sub">Not run</h3><ul class="pills">'
                    + "".join(f"<li>{_h(s, 120)}</li>" for s in result.skipped) + "</ul>")
    if result.errors:
        body.append('<h3 class="sub">Errors during the scan</h3><ul class="refs">'
                    + "".join(f"<li>{_h(e, 400)}</li>" for e in result.errors[:40]) + "</ul>")
    section("method", "Scope and method", body)

    # ── Assemble ──────────────────────────────────────────────────────────
    out: list[str] = ["<!doctype html>", '<html lang="en"><head>', '<meta charset="utf-8">',
                      '<meta name="viewport" content="width=device-width, initial-scale=1">',
                      f"<title>ChakraView report — {target}</title>",
                      f'<meta name="description" content="Reconnaissance report for {target}: '
                      f'{len(findings)} findings, risk {_h(result.risk_label, 12)} '
                      f'({result.risk_score}/100).">',
                      '<meta name="robots" content="noindex, nofollow">',
                      f'<meta name="generator" content="ChakraView {VERSION}">',
                      f'<link rel="icon" href="{_FAVICON}">',
                      f"<style>{_CSS_BASE}{_CSS_PRINT if pdf else _CSS_DARK}</style>",
                      "</head><body>"]

    if pdf:
        out.append(
            f'<div class="cover" data-target="{target}">'
            f'<div class="top">{_LOGO}<div class="brand">CHAKRA<span>VIEW</span></div></div>'
            '<div class="rule"></div>'
            '<div class="kicker">Security assessment</div>'
            "<h1>External Reconnaissance Report</h1>"
            f'<div class="tgt">{target}</div>'
            "<dl>"
            f"<dt>Report</dt><dd>{_h(report_id, 30)}</dd>"
            f"<dt>Date</dt><dd>{_h(scanned, 60)}</dd>"
            f'<dt>Overall risk</dt><dd><span class="pill {risk_class} bg-sev">'
            f"{_h(result.risk_label, 12)}</span> &nbsp;{result.risk_score} / 100</dd>"
            f"<dt>Findings</dt><dd>{len(findings)} — "
            + (", ".join(f"{counts[s]} {s.lower()}" for s in SEV_ORDER if counts[s]) or "none")
            + "</dd>"
            f"<dt>Prepared with</dt><dd>ChakraView {VERSION}</dd>"
            "</dl>"
            '<div class="conf">CONFIDENTIAL. This document describes weaknesses in the '
            "systems named above. It is intended only for the people authorised to "
            "receive it and must not be shared further without the owner's consent."
            "</div></div>")
        out.append('<nav class="toc"><h2>Contents</h2><ol>')
        for number, (anchor, title, _) in enumerate(sections, 1):
            out.append(f'<li><a href="#{anchor}"><span class="n">{number}</span>'
                       f"<span>{title}</span></a></li>")
            if anchor == "findings":
                for f in findings[:45]:
                    out.append(f'<li class="f"><a href="#{_h(f.id, 12)}"><span>'
                               f"{_h(f.id, 12)} &nbsp;{_h(f.title, 90)}</span></a></li>")
        out.append("</ol></nav>")

    out.append('<div class="wrap" id="top">')
    out.append(f'<div class="mast">{_LOGO}<div class="brand">CHAKRA<span>VIEW</span></div>'
               f'<div class="meta">{_h(report_id, 30)}<br>{_h(scanned, 60)}</div></div>')
    out.append('<div class="title"><div class="kicker">External reconnaissance report</div>'
               f"<h1>{target}</h1>"
               '<dl class="facts">'
               f"<div><dt>Overall risk</dt><dd>{_h(result.risk_label, 12)} · "
               f"{result.risk_score} / 100</dd></div>"
               f"<div><dt>Findings</dt><dd>{len(findings)}</dd></div>"
               f"<div><dt>Date</dt><dd>{_h(scanned, 60)}</dd></div>"
               f"<div><dt>Duration</dt><dd>{_duration(result.duration)}</dd></div>"
               f"<div><dt>Report</dt><dd>{_h(report_id, 30)}</dd></div>"
               "</dl></div>")

    for number, (anchor, title, html) in enumerate(sections, 1):
        brk = ' class="brk"' if anchor in ("findings", "surface", "method") else ""
        out.append(f'<section id="{anchor}"{brk}><h2><span class="n">{number:02d}</span>'
                   f"{title}</h2>{html}</section>")
    out.append("</div>")

    out.append(f'<footer><div class="wrap"><span>Generated by ChakraView {VERSION}</span>'
               f"<span>{_h(report_id, 30)}</span>"
               '<a href="#top">Back to top</a>'
               '<span style="margin-left:auto">Confidential — authorised reconnaissance only'
               "</span></div></footer>")
    if not pdf:
        out.append(f"<script>{_FILTER_JS}</script>")
    out.append("</body></html>")
    return "\n".join(out)


def _write_html(result: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(build_html(result))


# ══════════════════════════════════════════════════════════════════════════
# PDF
# ══════════════════════════════════════════════════════════════════════════

def _write_pdf(result: ScanResult, path: str) -> None:
    """Render the print layout to PDF.

    WeasyPrint does the work: it lays the HTML out as pages, which is what
    gives the PDF a real table of contents and page numbers. Without it, a
    headless Chromium prints the same document.
    """
    html = build_html(result, pdf=True)
    try:
        import logging

        from weasyprint import HTML

        logging.getLogger("weasyprint").setLevel(logging.ERROR)
        logging.getLogger("fontTools").setLevel(logging.ERROR)
        HTML(string=html, base_url=os.path.dirname(os.path.abspath(path))).write_pdf(path)
        return
    except ImportError:
        pass
    except Exception as exc:                    # layout engine failure
        raise ReportError(f"WeasyPrint failed: {type(exc).__name__}: {exc}") from exc

    browser = next((b for b in ("chromium", "chromium-browser", "google-chrome")
                    if shutil.which(b)), "")
    if not browser:
        raise ReportError("PDF needs WeasyPrint (pip install weasyprint) "
                          "or a Chromium browser on the PATH")
    work = tempfile.mkdtemp(prefix="chakraview-pdf-")
    try:
        source = os.path.join(work, "report.html")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write(html)
        subprocess.run(
            [browser, "--headless", "--no-sandbox", "--disable-gpu",
             "--no-pdf-header-footer", f"--print-to-pdf={os.path.abspath(path)}",
             "file://" + source],
            check=True, timeout=180, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.SubprocessError, OSError) as exc:
        raise ReportError(f"{browser} could not print the report: {exc}") from exc
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if not os.path.isfile(path):
        raise ReportError(f"{browser} produced no PDF")


# ══════════════════════════════════════════════════════════════════════════
# Excel
# ══════════════════════════════════════════════════════════════════════════

_XL_SEVERITY = {"CRITICAL": "BE123C", "HIGH": "C2410C", "MEDIUM": "B45309",
                "LOW": "0F766E", "INFO": "57534E"}
_XL_DARK, _XL_ACCENT, _XL_STRIPE, _XL_LINE = "1D1309", "C2410C", "FBF8F3", "E2D9CC"


def _xl_text(value: Any, max_len: int = 8000) -> str:
    """Clean a value for a cell. Newlines are kept; control characters are not."""
    if isinstance(value, (list, tuple)):
        value = "\n".join(str(v) for v in value)
    return shuddhi.sanitize(value, allow_newlines=True, max_len=max_len)


def _write_xlsx(result: ScanResult, path: str) -> None:
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
        from openpyxl.utils import get_column_letter
    except ImportError as exc:
        raise ReportError("Excel needs openpyxl (pip install openpyxl)") from exc

    counts = result.severity_counts()
    findings = result.findings_sorted()
    thin = Side(style="thin", color=_XL_LINE)
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    head_font = Font(bold=True, color="FFFFFF", size=10)
    head_fill = PatternFill("solid", fgColor=_XL_DARK)
    stripe = PatternFill("solid", fgColor=_XL_STRIPE)
    wrap = Alignment(wrap_text=True, vertical="top")

    def put(sheet, row: int, column: int, value: Any):
        """Write a cell as inert text.

        Scan output is attacker-influenced. A value beginning with = + - or @
        would otherwise be read by Excel as a formula, so anything that is
        not a number is stored explicitly as a string.
        """
        cell = sheet.cell(row=row, column=column)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            cell.value = value
        else:
            cell.value = _xl_text(value)
            cell.data_type = "s"
        return cell

    def table(sheet, headers: list[tuple[str, int]], rows: list[list[Any]],
              start: int = 1, severity_column: int = 0) -> None:
        for index, (title, width) in enumerate(headers, 1):
            cell = put(sheet, start, index, title)
            cell.font, cell.fill, cell.border = head_font, head_fill, border
            cell.alignment = Alignment(vertical="center", wrap_text=True)
            sheet.column_dimensions[get_column_letter(index)].width = width
        sheet.row_dimensions[start].height = 24
        for offset, row in enumerate(rows, 1):
            for index, value in enumerate(row, 1):
                cell = put(sheet, start + offset, index, value)
                cell.alignment, cell.border = wrap, border
                if offset % 2 == 0:
                    cell.fill = stripe
                if index == severity_column and str(value) in _XL_SEVERITY:
                    cell.fill = PatternFill("solid", fgColor=_XL_SEVERITY[str(value)])
                    cell.font = Font(bold=True, color="FFFFFF")
                    cell.alignment = Alignment(horizontal="center", vertical="top")
        sheet.freeze_panes = sheet.cell(row=start + 1, column=1)
        if rows:
            sheet.auto_filter.ref = (
                f"A{start}:{get_column_letter(len(headers))}{start + len(rows)}")
        sheet.sheet_view.showGridLines = False

    book = Workbook()

    # ── Summary ──
    sheet = book.active
    sheet.title = "Summary"
    sheet.sheet_view.showGridLines = False
    sheet.column_dimensions["A"].width = 3
    sheet.column_dimensions["B"].width = 26
    sheet.column_dimensions["C"].width = 22
    sheet.column_dimensions["D"].width = 80
    for column in range(1, 8):
        sheet.cell(row=1, column=column).fill = head_fill
        sheet.cell(row=2, column=column).fill = head_fill
        sheet.cell(row=3, column=column).fill = PatternFill("solid", fgColor=_XL_ACCENT)
    sheet.row_dimensions[1].height = 34
    sheet.row_dimensions[2].height = 22
    sheet.row_dimensions[3].height = 4
    title = put(sheet, 1, 2, "CHAKRAVIEW")
    title.font = Font(bold=True, size=20, color="FF7A18")
    title.alignment = Alignment(vertical="center")
    subtitle = put(sheet, 2, 2, "External Reconnaissance Report")
    subtitle.font = Font(size=12, color="FFFFFF")

    row = 5
    for label, value in (
        ("Target", result.target),
        ("Report", _report_id(result)),
        ("Date", time.strftime("%d %B %Y, %H:%M", time.localtime(result.started_at))),
        ("Duration", _duration(result.duration)),
        ("Overall risk", f"{result.risk_label} ({result.risk_score} / 100)"),
        ("Findings", len(findings)),
        ("Hostnames", len(result.subdomains)),
        ("Web services", len(result.hosts_alive())),
        ("Open ports", len(_port_rows(result))),
    ):
        key = put(sheet, row, 2, label)
        key.font = Font(bold=True, color="6B5D4F")
        cell = put(sheet, row, 3, value)
        cell.font = Font(bold=True, size=11)
        cell.alignment = Alignment(horizontal="left")
        row += 1

    row += 1
    put(sheet, row, 2, "Findings by severity").font = Font(bold=True, size=12, color=_XL_ACCENT)
    row += 1
    for severity in SEV_ORDER:
        name = put(sheet, row, 2, severity)
        name.fill = PatternFill("solid", fgColor=_XL_SEVERITY[severity])
        name.font = Font(bold=True, color="FFFFFF")
        name.alignment = Alignment(horizontal="center")
        count = put(sheet, row, 3, counts[severity])
        count.font = Font(bold=True, size=11)
        count.alignment = Alignment(horizontal="left")
        put(sheet, row, 4, SEVERITY_MEANING[severity]).font = Font(color="6B5D4F")
        row += 1

    row += 1
    put(sheet, row, 2, "Summary").font = Font(bold=True, size=12, color=_XL_ACCENT)
    for paragraph in _summary_text(result):
        row += 1
        sheet.merge_cells(start_row=row, start_column=2, end_row=row, end_column=4)
        cell = put(sheet, row, 2, paragraph)
        cell.alignment = wrap
        sheet.row_dimensions[row].height = 46
    row += 2
    sheet.merge_cells(start_row=row, start_column=2, end_row=row, end_column=4)
    note = put(sheet, row, 2, "Confidential. Reconnaissance output — confirm each finding "
                              "against the live target before treating it as a vulnerability.")
    note.font = Font(italic=True, color="6B5D4F")
    note.alignment = wrap
    sheet.row_dimensions[row].height = 30

    # ── Findings ──
    sheet = book.create_sheet("Findings")
    table(sheet, [
        ("Ref", 9), ("Severity", 12), ("Finding", 38), ("Location", 38), ("Asset", 24),
        ("Description", 55), ("Impact", 45), ("Evidence", 45), ("Affected", 50),
        ("Steps to reproduce", 65), ("Remediation", 50), ("References", 40),
        ("Found by", 20), ("Status", 14), ("Owner", 16), ("Notes", 30),
    ], [[
        f.id, f.severity.label, f.title, f.location or f.asset, f.asset, f.detail,
        f.impact, f.evidence,
        "\n".join(f.affected[:200]) + (f"\n… and {len(f.affected) - 200} more"
                                       if len(f.affected) > 200 else ""),
        "\n".join(f"{n}. {s}" for n, s in enumerate(f.steps, 1)),
        f.remediation, "\n".join(f.references[:6]), _source(f), "Open", "", "",
    ] for f in findings], severity_column=2)

    # ── Hosts ──
    sheet = book.create_sheet("Hosts")
    table(sheet, [
        ("Host", 38), ("Addresses", 28), ("HTTP status", 12), ("URL", 42), ("Title", 36),
        ("Server", 22), ("Technology", 40), ("TCP ports", 22), ("UDP ports", 16),
        ("CNAME", 34), ("Sources", 30),
    ], [[
        e.host, ", ".join(e.ips[:4]), e.status if e.status is not None else "",
        e.url, e.title, e.server, ", ".join(e.tech[:10]),
        ", ".join(map(str, e.ports)), ", ".join(map(str, e.udp_ports)),
        e.cname, ", ".join(sorted(e.sources)),
    ] for e in sorted(result.subdomains.values(), key=lambda x: (x.status or 999, x.host))])

    # ── Open ports ──
    sheet = book.create_sheet("Open ports")
    table(sheet, [("Host", 38), ("Port", 9), ("Protocol", 10), ("Service", 24),
                  ("Version / banner", 60), ("Script output", 70)],
          [[r["host"], r["port"], r["proto"], r["service"], r["detail"],
            "\n".join(r["scripts"][:8])] for r in _port_rows(result)])

    # ── Tools ──
    if result.tools:
        sheet = book.create_sheet("Tools")
        table(sheet, [("Tool", 16), ("Status", 14), ("Seconds", 10), ("Runs", 7),
                      ("Command", 90), ("Result", 60)],
              [[t.get("name"), t.get("status"), float(t.get("seconds") or 0),
                int(t.get("commands") or 0), t.get("command"), t.get("summary")]
               for t in result.tools])

    # ── Scan details ──
    sheet = book.create_sheet("Scan details")
    rows = [[key, ", ".join(str(v) for v in value) if isinstance(value, list) else value]
            for key, value in (result.args or {}).items()]
    rows += [["skipped", "\n".join(result.skipped)], ["errors", "\n".join(result.errors[:40])]]
    table(sheet, [("Setting", 24), ("Value", 110)], rows)

    book.properties.title = f"ChakraView report — {_xl_text(result.target, 253)}"
    book.properties.creator = f"ChakraView {VERSION}"
    try:
        book.save(path)
    except OSError:
        raise
    except Exception as exc:
        raise ReportError(f"could not write the workbook: {type(exc).__name__}: {exc}") from exc
