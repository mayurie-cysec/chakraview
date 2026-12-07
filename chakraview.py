#!/usr/bin/env python3
"""
ChakraView — strategic reconnaissance formation.

Ten chakras run in order against one target: GitHub OSINT, infrastructure,
DNS and mail posture, archive archaeology, subdomain enumeration, HTTP
probing, takeover detection, port scanning, JavaScript mining and a dork
arsenal. Findings are collected into one model and written out as HTML, PDF,
Excel or JSON.

    python3 chakraview.py -d example.com
    python3 chakraview.py -d example.com --deep -f all
    python3 chakraview.py -d example.com --passive-only
    python3 chakraview.py --serve

Authorised reconnaissance only. Several chakras send traffic to the target.

Copyright (c) 2026 Mayuri Patwardhan. Released under the MIT License; see
the LICENSE file.
"""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.context import CHAKRA_KEYS, CHAKRAS, PORT_PROFILES, Config  # noqa: E402
from core.engine import normalise_target, run_scan  # noqa: E402
from core.ports import PROTOCOLS, parse_ports  # noqa: E402
from core.report import FORMAT_ALIASES, FORMATS, write_all  # noqa: E402
from core.tools import TOOL_KEYS, catalogue  # noqa: E402
from core.ui import TerminalUI  # noqa: E402

VERSION = "2.0.1"

EPILOG = f"""
chakras (use with --only / --skip):
  {', '.join(CHAKRA_KEYS)}

port profiles (use --protocol tcp|udp|both to choose the protocol):
  {', '.join(PORT_PROFILES)}  (or your own: --ports 22,80,8000-8100)

external tools (use with --tools, see --list-tools):
  {', '.join(TOOL_KEYS)}

environment:
  GITHUB_TOKEN             unlocks GitHub code search — the chakra that finds
                           committed credentials. Read-only scope is enough.
  SECURITYTRAILS_API_KEY   extra passive subdomain source
  VT_API_KEY               extra passive subdomain source (VirusTotal)
  LEAKIX_API_KEY           extra passive subdomain source
  OTX_API_KEY              richer AlienVault OTX passive DNS
  URLSCAN_API_KEY          higher urlscan.io rate limit

examples:
  chakraview.py -d example.com
  chakraview.py -d example.com --deep -f all -o ./reports
  chakraview.py -d example.com --passive-only          # no traffic to target
  chakraview.py -d example.com --only subs,http,takeover
  chakraview.py -d example.com --skip ports,js --plain
  chakraview.py -d example.com --ports top1000 --protocol both
  chakraview.py -d example.com --tools nmap,nuclei,sslscan -f html,pdf,xlsx
  chakraview.py --serve --port 8787                    # web dashboard
"""


def _csv(value: str) -> list[str]:
    return [item.strip().lower() for item in value.split(",") if item.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chakraview",
        description="ChakraView — strategic reconnaissance formation for security researchers.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    target = parser.add_argument_group("target")
    target.add_argument("-d", "--domain", help="Target domain (example.com, or a full URL)")

    output = parser.add_argument_group("output")
    output.add_argument("-o", "--output", default="reports", metavar="DIR",
                        help="Report directory (default: reports)")
    output.add_argument("-f", "--format", default="html", metavar="LIST",
                        help=f"Comma-separated: {', '.join(FORMATS)} (or excel), "
                             "or 'all' (default: html)")
    output.add_argument("--no-report", action="store_true",
                        help="Print to the terminal only, write nothing to disk")
    output.add_argument("--plain", action="store_true",
                        help="No colour and no animation — for logs and pipes")
    output.add_argument("--quiet", action="store_true",
                        help="Suppress progress; print the summary only")
    output.add_argument("--no-banner", action="store_true", help="Skip the banner")

    scope = parser.add_argument_group("scope")
    scope.add_argument("--only", type=_csv, default=[], metavar="LIST",
                       help="Run only these chakras")
    scope.add_argument("--skip", type=_csv, default=[], metavar="LIST",
                       help="Skip these chakras")
    scope.add_argument("--passive-only", action="store_true",
                       help="Third-party sources only — sends no traffic to the target")
    scope.add_argument("--deep", action="store_true",
                       help="Raise every limit: more ports, more hosts, more scripts")

    tuning = parser.add_argument_group("tuning")
    tuning.add_argument("-c", "--concurrency", type=int, default=50, metavar="N",
                        help="Concurrent requests (default: 50)")
    tuning.add_argument("-t", "--timeout", type=float, default=10.0, metavar="SEC",
                        help="Per-request timeout (default: 10)")
    tuning.add_argument("--retries", type=int, default=1, metavar="N",
                        help="Retries per failed request (default: 1)")
    tuning.add_argument("-w", "--wordlist", default="", metavar="FILE",
                        help="Subdomain wordlist (default: built-in curated list)")
    tuning.add_argument("--ports", default="top25", metavar="PROFILE",
                        help=f"{', '.join(PORT_PROFILES)} — or your own list and "
                             "ranges: 22,80,8000-8100 (default: top25)")
    tuning.add_argument("--protocol", default="tcp", choices=PROTOCOLS,
                        help="Scan TCP ports, UDP ports, or both (default: tcp)")
    tuning.add_argument("--max-probe-hosts", type=int, default=400, metavar="N",
                        help="Cap on hosts probed over HTTP (default: 400)")
    tuning.add_argument("--verify-tls", action="store_true",
                        help="Verify TLS certificates (off by default — recon hits "
                             "hosts with broken or self-signed certificates)")
    tuning.add_argument("--github-token", default="", metavar="TOKEN",
                        help="GitHub token (prefer the GITHUB_TOKEN env var)")

    arsenal = parser.add_argument_group("external tools")
    arsenal.add_argument("--tools", type=_csv, default=[], metavar="LIST",
                         help="Also run these installed tools and merge their "
                              "results: " + ", ".join(TOOL_KEYS) + ", or 'all'")
    arsenal.add_argument("--list-tools", action="store_true",
                         help="List the supported tools and which are installed")

    web = parser.add_argument_group("web dashboard")
    web.add_argument("--serve", action="store_true",
                     help="Serve the landing page and scan dashboard")
    web.add_argument("--host", default="127.0.0.1", metavar="ADDR",
                     help="Bind address for --serve (default: 127.0.0.1)")
    web.add_argument("--port", type=int, default=8787, metavar="PORT",
                     help="Port for --serve (default: 8787)")

    accounts = parser.add_argument_group("accounts (web dashboard)")
    accounts.add_argument("--create-user", metavar="NAME",
                          help="Create a dashboard account and enrol it in 2FA")
    accounts.add_argument("--admin", action="store_true",
                          help="With --create-user: make the account an administrator")
    accounts.add_argument("--list-users", action="store_true",
                          help="List dashboard accounts")
    accounts.add_argument("--reset-password", metavar="NAME",
                          help="Set a new password for an account")
    accounts.add_argument("--reset-2fa", metavar="NAME",
                          help="Issue a new TOTP secret for an account")
    accounts.add_argument("--disable-user", metavar="NAME",
                          help="Disable an account and end its sessions")
    accounts.add_argument("--enable-user", metavar="NAME", help="Re-enable an account")
    accounts.add_argument("--db", default="", metavar="PATH",
                          help="Database file (default: chakraview.db beside this script)")

    misc = parser.add_argument_group("misc")
    misc.add_argument("--list-chakras", action="store_true",
                      help="List the chakras and exit")
    misc.add_argument("-V", "--version", action="version",
                      version=f"ChakraView {VERSION}")
    return parser


def list_chakras() -> None:
    print(f"\nChakraView {VERSION} — ten chakras\n")
    for chakra in CHAKRAS:
        print(f"  {chakra['num']:>5}. {chakra['key']:<9} {chakra['name']:<13} "
              f"{chakra['sub']}")
    print("\n  Use --only or --skip with the key in the second column.\n")


def list_tools() -> None:
    print(f"\nChakraView {VERSION} — external tools\n")
    for tool in catalogue():
        state = "installed" if tool["installed"] else f"missing — {tool['install']}"
        mode = "active " if tool["active"] else "passive"
        print(f"  {tool['key']:<13} {tool['category']:<18} {mode}  {state}")
        print(f"  {'':<13} {tool['summary']}  (runs with {tool['chakra'].title()})")
    print("\n  Select with --tools nmap,nuclei   or   --tools all\n")


def _open_auth(db_path: str):
    from core.auth import Auth
    from core.db import Database

    db = Database(db_path)
    return db, Auth(db)


def _prompt_password(username: str) -> str | None:
    """Ask twice, never echo, and refuse a weak one."""
    import getpass

    from core.auth import password_problem

    for _ in range(3):
        first = getpass.getpass("  New password: ")
        problem = password_problem(first, username)
        if problem:
            print(f"  {problem}")
            continue
        if first != getpass.getpass("  Confirm password: "):
            print("  Passwords did not match.")
            continue
        return first
    print("\n  Giving up after three attempts.\n")
    return None


def _show_enrolment(username: str, secret: str) -> None:
    from core import qr
    from core.auth import totp_uri

    print()
    print("  ── Two-factor enrolment ─────────────────────────────────────")
    print("  Scan this with an authenticator app (Aegis, 1Password, Authy,")
    print("  Google Authenticator).")
    print()
    print(f"    Account : ChakraView:{username}")
    print()
    try:
        print(qr.terminal(totp_uri(secret, username), indent="    ",
                          ansi=sys.stdout.isatty()))
    except (ValueError, UnicodeEncodeError):
        # No way to draw it here — fall back to the key itself.
        print(f"    Key     : {secret}")
        print("    Type    : Time-based, SHA1, 6 digits, 30 seconds")
    print()
    print("  The first sign-in confirms the enrolment. Until then the same")
    print("  code is shown at the login screen, so the account's owner can")
    print("  scan it there; after that it is never disclosed.")
    print("  ─────────────────────────────────────────────────────────────")
    print()


def run_account_command(args: argparse.Namespace) -> int | None:
    """Handle the account flags. Returns an exit code, or None if none applied."""
    from core.auth import AuthError, hash_password, new_totp_secret

    wants = (args.create_user or args.list_users or args.reset_password
             or args.reset_2fa or args.disable_user or args.enable_user)
    if not wants:
        return None

    db, auth = _open_auth(args.db)

    if args.list_users:
        rows = db.query("SELECT username, is_admin, is_active, totp_confirmed,"
                        " created_at, last_login_at FROM users ORDER BY username")
        if not rows:
            print("\n  No accounts yet. Create one:\n"
                  "      python3 chakraview.py --create-user <name> --admin\n")
            return 0
        print(f"\n  {len(rows)} account(s) in {db.path}\n")
        print(f"  {'USERNAME':<24} {'ROLE':<8} {'STATE':<10} {'2FA':<12} LAST SIGN-IN")
        for r in rows:
            last = (time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last_login_at"]))
                    if r["last_login_at"] else "never")
            print(f"  {r['username']:<24} {'admin' if r['is_admin'] else 'user':<8} "
                  f"{'active' if r['is_active'] else 'disabled':<10} "
                  f"{'confirmed' if r['totp_confirmed'] else 'pending':<12} {last}")
        print()
        return 0

    if args.create_user:
        username = args.create_user.strip()
        print(f"\n  Creating account '{username}'"
              f"{' (administrator)' if args.admin else ''} in {db.path}")
        password = _prompt_password(username)
        if password is None:
            return 1
        try:
            user = auth.create_user(username, password, is_admin=args.admin)
        except AuthError as exc:
            print(f"\n  {exc.message}\n")
            return 1
        print(f"\n  Account created.")
        _show_enrolment(username, user["totp_secret"])
        return 0

    target = args.reset_password or args.reset_2fa or args.disable_user or args.enable_user
    row = db.one("SELECT * FROM users WHERE username = ?", (target,))
    if row is None:
        print(f"\n  No account named '{target}'.\n")
        return 1

    if args.reset_password:
        print(f"\n  Setting a new password for '{target}'")
        password = _prompt_password(target)
        if password is None:
            return 1
        digest, salt, n, r, p = hash_password(password)
        db.execute("UPDATE users SET password_hash=?, password_salt=?, kdf_n=?,"
                   " kdf_r=?, kdf_p=?, failed_attempts=0, locked_until=0 WHERE id=?",
                   (digest, salt, n, r, p, row["id"]))
        auth.end_all_sessions(row["id"])
        print("\n  Password changed. All existing sessions were signed out.\n")
        return 0

    if args.reset_2fa:
        secret = new_totp_secret()
        db.execute("UPDATE users SET totp_secret=?, totp_confirmed=0 WHERE id=?",
                   (secret, row["id"]))
        auth.end_all_sessions(row["id"])
        print(f"\n  New second factor issued for '{target}'. "
              "All existing sessions were signed out.")
        _show_enrolment(target, secret)
        return 0

    if args.disable_user:
        db.execute("UPDATE users SET is_active=0 WHERE id=?", (row["id"],))
        auth.end_all_sessions(row["id"])
        print(f"\n  '{target}' disabled and signed out of every session.\n")
        return 0

    db.execute("UPDATE users SET is_active=1, failed_attempts=0, locked_until=0"
               " WHERE id=?", (row["id"],))
    print(f"\n  '{target}' re-enabled.\n")
    return 0


def resolve_config(args: argparse.Namespace) -> tuple[Config | None, str]:
    """Validate arguments into a Config, or return an error message."""
    target = normalise_target(args.domain or "")
    if not target:
        return None, f"'{args.domain}' is not a usable domain name."
    if "." not in target:
        return None, (f"'{target}' has no dot — ChakraView needs a registrable "
                      "domain such as example.com.")

    formats = [FORMAT_ALIASES.get(f, f) for f in _csv(args.format)]
    if "all" in formats:
        formats = list(FORMATS)
    unknown = [f for f in formats if f not in FORMATS]
    if unknown:
        return None, (f"unknown report format(s): {', '.join(unknown)}. "
                      f"Choose from {', '.join(FORMATS)} or 'all'.")

    for name, values in (("--only", args.only), ("--skip", args.skip)):
        bad = [v for v in values if v not in CHAKRA_KEYS]
        if bad:
            return None, (f"{name}: unknown chakra(s) {', '.join(bad)}. "
                          f"Valid keys: {', '.join(CHAKRA_KEYS)}")

    custom_ports: list[int] = []
    ports_profile = args.ports.strip().lower()
    if ports_profile not in PORT_PROFILES:
        try:
            custom_ports = parse_ports(args.ports)
        except ValueError:
            return None, (f"--ports: '{args.ports}' is neither a profile "
                          f"({', '.join(PORT_PROFILES)}) nor a list of ports and "
                          "ranges such as 22,80,8000-8100.")
        if not custom_ports:
            return None, "--ports: no ports given."

    tools = list(TOOL_KEYS) if "all" in args.tools else args.tools
    unknown_tools = [t for t in tools if t not in TOOL_KEYS]
    if unknown_tools:
        return None, (f"--tools: unknown tool(s) {', '.join(unknown_tools)}. "
                      f"Supported: {', '.join(TOOL_KEYS)} (see --list-tools).")
    if "all" in args.tools:
        # 'all' means every tool that is actually here, not a list of errors.
        installed = {t["key"] for t in catalogue() if t["installed"]}
        tools = [t for t in tools if t in installed]

    if args.wordlist and not os.path.isfile(args.wordlist):
        return None, f"--wordlist: no such file: {args.wordlist}"

    if args.concurrency < 1:
        return None, "--concurrency must be at least 1."
    if args.timeout <= 0:
        return None, "--timeout must be greater than 0."

    cfg = Config(
        domain=target,
        out_dir=args.output,
        formats=formats,
        concurrency=args.concurrency,
        timeout=args.timeout,
        retries=max(0, args.retries),
        wordlist=args.wordlist,
        only=args.only,
        skip=args.skip,
        passive_only=args.passive_only,
        ports_profile=ports_profile if not custom_ports else "custom",
        custom_ports=custom_ports,
        protocol=args.protocol,
        tools=tools,
        max_probe_hosts=args.max_probe_hosts,
        deep=args.deep,
        github_token=args.github_token,
        plain=args.plain,
        quiet=args.quiet,
        no_banner=args.no_banner,
        verify_tls=args.verify_tls,
    )

    if not cfg.active_chakras() and not cfg.tools:
        return None, "every chakra is disabled — check --only / --skip."
    return cfg, ""


async def scan(cfg: Config, ui: TerminalUI, write: bool) -> int:
    ui.banner()
    ui.target_header(cfg.domain, len(cfg.active_chakras()))
    ui.start()

    interrupted = False
    try:
        result = await run_scan(cfg, progress=ui)
    except KeyboardInterrupt:
        ui.stop()
        ui.error("interrupted — retreating from Kurukshetra.")
        return 130
    finally:
        ui.stop()

    ui.render_results(result)

    if write:
        try:
            problems: list[str] = []
            paths = write_all(result, cfg.out_dir, cfg.formats, problems)
            ui.report_saved(paths)
            for problem in problems:
                ui.error(problem)
        except OSError as exc:
            ui.error(f"could not write report: {exc}")
            return 1

    ui.closing()
    return 0 if not interrupted else 130


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.list_chakras:
        list_chakras()
        return 0
    if args.list_tools:
        list_tools()
        return 0

    account_exit = run_account_command(args)
    if account_exit is not None:
        return account_exit

    if args.serve:
        from server.app import serve

        return serve(args.host, args.port, args.db)

    if not args.domain:
        parser.print_usage()
        print("\nchakraview: a target is required — pass -d example.com, "
              "or --serve for the web dashboard.\n")
        return 2

    cfg, error = resolve_config(args)
    if cfg is None:
        print(f"\nchakraview: {error}\n", file=sys.stderr)
        return 2

    try:
        return asyncio.run(scan(cfg, TerminalUI(cfg), write=not args.no_report))
    except KeyboardInterrupt:
        print("\n\n  [!] Interrupted — retreating from Kurukshetra.\n")
        return 130


if __name__ == "__main__":
    sys.exit(main())
