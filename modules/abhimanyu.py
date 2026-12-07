"""
ABHIMANYU — the one who breaks into the formation.

A port scan across the live hosts, over TCP and UDP. The point is not a port
list; it is finding the services that should never have been reachable from
the internet — a database, a cache with no auth, a container API, an SNMP
agent still answering to "public".

TCP is a connect scan: it completes the handshake, so a result is a service
that genuinely accepted a connection rather than an inference from a
half-open probe.

UDP has no handshake, so the only certain result is an answer. Each common
UDP service is sent a request in its own protocol, and a port is reported
open only when something replies. Silence is not reported — it cannot be told
apart from a firewall.
"""

from __future__ import annotations

import asyncio
import resource
import struct
from typing import Iterator, Sequence

from core.context import Context
from core.models import Severity, Subdomain
from core.net import grab_banner, tcp_open, udp_probe
from core.ports import service_name
from modules import shuddhi

SERVICES: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 69: "TFTP",
    79: "Finger", 80: "HTTP", 81: "HTTP-alt", 88: "Kerberos", 110: "POP3",
    111: "rpcbind", 123: "NTP", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    500: "IKE", 512: "rexec", 513: "rlogin", 514: "syslog", 515: "LPD",
    587: "SMTP-sub", 623: "IPMI", 631: "IPP", 636: "LDAPS", 873: "rsync",
    902: "VMware", 989: "FTPS-data", 990: "FTPS", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1099: "Java RMI", 1433: "MSSQL", 1521: "Oracle DB",
    1723: "PPTP", 1883: "MQTT", 2049: "NFS", 2082: "cPanel", 2083: "cPanel-SSL",
    2086: "WHM", 2087: "WHM-SSL", 2095: "Webmail", 2096: "Webmail-SSL",
    2181: "ZooKeeper", 2375: "Docker API", 2376: "Docker API TLS",
    2379: "etcd", 3000: "Dev server / Grafana", 3128: "Squid proxy",
    3268: "LDAP-GC", 3306: "MySQL", 3389: "RDP", 4040: "Spark UI",
    4443: "HTTPS-alt", 4444: "Metasploit / alt", 4567: "Sinatra",
    4848: "GlassFish", 5000: "Dev server / Docker registry", 5432: "PostgreSQL",
    5601: "Kibana", 5672: "AMQP", 5900: "VNC", 5984: "CouchDB",
    5985: "WinRM", 6379: "Redis", 6443: "Kubernetes API", 7001: "WebLogic",
    7077: "Spark master", 7474: "Neo4j", 8000: "HTTP-alt", 8008: "HTTP-alt",
    8009: "AJP", 8080: "HTTP-proxy", 8081: "HTTP-alt", 8088: "Hadoop",
    8089: "Splunk", 8161: "ActiveMQ", 8443: "HTTPS-alt", 8500: "Consul",
    8686: "JMX", 8888: "HTTP-alt", 9000: "SonarQube / PHP-FPM",
    9001: "Supervisor", 9042: "Cassandra", 9092: "Kafka",
    9200: "Elasticsearch", 9300: "Elasticsearch cluster", 9443: "HTTPS-alt",
    10000: "Webmin", 11211: "Memcached", 15672: "RabbitMQ UI",
    27017: "MongoDB", 27018: "MongoDB shard", 50070: "Hadoop NameNode",
}

# Ports that should essentially never face the internet. Severity reflects how
# directly exposure leads to data access.
RISKY_PORTS: dict[int, tuple[Severity, str]] = {
    23: (Severity.HIGH, "Telnet transmits credentials in cleartext"),
    69: (Severity.MEDIUM, "TFTP has no authentication at all"),
    79: (Severity.LOW, "Finger discloses local user accounts"),
    111: (Severity.MEDIUM, "rpcbind enumerates RPC services for an attacker"),
    135: (Severity.HIGH, "MSRPC exposed to the internet"),
    139: (Severity.HIGH, "NetBIOS exposed to the internet"),
    161: (Severity.HIGH, "SNMP often still answers on the default community string"),
    389: (Severity.MEDIUM, "LDAP exposed without TLS"),
    445: (Severity.CRITICAL, "SMB exposed to the internet"),
    512: (Severity.HIGH, "rexec is an unauthenticated remote execution service"),
    513: (Severity.HIGH, "rlogin trusts the client's claimed identity"),
    514: (Severity.MEDIUM, "syslog accepting remote input"),
    623: (Severity.HIGH, "IPMI gives out-of-band control of the hardware"),
    873: (Severity.MEDIUM, "rsync daemon often allows anonymous module listing"),
    1099: (Severity.HIGH, "Java RMI commonly permits remote class loading"),
    1433: (Severity.HIGH, "Microsoft SQL Server reachable from the internet"),
    1521: (Severity.HIGH, "Oracle database reachable from the internet"),
    2049: (Severity.HIGH, "NFS export reachable from the internet"),
    2181: (Severity.HIGH, "ZooKeeper has no authentication by default"),
    2375: (Severity.CRITICAL, "Unauthenticated Docker API is root on the host"),
    2376: (Severity.HIGH, "Docker API exposed (TLS)"),
    2379: (Severity.CRITICAL, "etcd holds cluster secrets and has no default auth"),
    3306: (Severity.HIGH, "MySQL reachable from the internet"),
    3389: (Severity.HIGH, "RDP exposed — a standing target for credential attacks"),
    4040: (Severity.MEDIUM, "Spark UI discloses jobs, configuration and data paths"),
    5432: (Severity.HIGH, "PostgreSQL reachable from the internet"),
    5601: (Severity.MEDIUM, "Kibana frequently ships without authentication"),
    5672: (Severity.MEDIUM, "AMQP broker reachable from the internet"),
    5900: (Severity.HIGH, "VNC exposed, often with no password"),
    5984: (Severity.HIGH, "CouchDB has historically shipped world-readable"),
    5985: (Severity.HIGH, "WinRM exposed — remote PowerShell"),
    6379: (Severity.CRITICAL, "Redis has no authentication by default"),
    6443: (Severity.HIGH, "Kubernetes API server reachable from the internet"),
    7001: (Severity.HIGH, "WebLogic has a long history of pre-auth RCE"),
    7474: (Severity.HIGH, "Neo4j browser reachable from the internet"),
    8009: (Severity.HIGH, "AJP connector — Ghostcat file read / RCE"),
    8086: (Severity.MEDIUM, "InfluxDB reachable from the internet"),
    8161: (Severity.MEDIUM, "ActiveMQ console reachable from the internet"),
    8500: (Severity.HIGH, "Consul exposes service configuration and KV data"),
    8686: (Severity.HIGH, "JMX allows remote code execution when unauthenticated"),
    9042: (Severity.HIGH, "Cassandra reachable from the internet"),
    9092: (Severity.HIGH, "Kafka broker reachable from the internet"),
    9200: (Severity.CRITICAL, "Elasticsearch has no authentication by default"),
    9300: (Severity.HIGH, "Elasticsearch transport port reachable"),
    10000: (Severity.HIGH, "Webmin runs as root and has had pre-auth RCE"),
    11211: (Severity.HIGH, "Memcached is unauthenticated and amplifies DDoS"),
    15672: (Severity.MEDIUM, "RabbitMQ console often keeps guest/guest"),
    27017: (Severity.CRITICAL, "MongoDB has historically bound with no auth"),
    27018: (Severity.HIGH, "MongoDB shard reachable from the internet"),
    50070: (Severity.HIGH, "Hadoop NameNode UI exposes the filesystem"),
}

# Banners worth grabbing. HTTP ports are handled by arjuna instead.
BANNER_PORTS = {
    21, 22, 23, 25, 110, 143, 465, 587, 993, 995, 3306, 5432, 6379,
    9200, 11211, 27017, 1433, 5900, 873,
}



# ── UDP ───────────────────────────────────────────────────────────────────

def _snmp_get(community: bytes = b"public") -> bytes:
    """SNMPv1 GetRequest for sysDescr.0 — the standard discovery probe."""
    def tlv(tag: int, body: bytes) -> bytes:
        return bytes([tag, len(body)]) + body
    oid = tlv(0x06, bytes([0x2B, 6, 1, 2, 1, 1, 1, 0]))
    varbinds = tlv(0x30, tlv(0x30, oid + tlv(0x05, b"")))
    pdu = tlv(0xA0, tlv(0x02, b"\x43\x56\x00\x01") + tlv(0x02, b"\x00")
              + tlv(0x02, b"\x00") + varbinds)
    return tlv(0x30, tlv(0x02, b"\x00") + tlv(0x04, community) + pdu)


def _dns_query(name: str, qtype: int, qclass: int = 1) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return (b"\x43\x56\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            + labels + b"\x00" + struct.pack(">HH", qtype, qclass))


# A request each service will answer if it is there. Ports without an entry
# are sent a single null byte, which only the chattiest services reply to.
UDP_PAYLOADS: dict[int, bytes] = {
    53: _dns_query("version.bind", 16, 3),
    69: b"\x00\x01chakraview-probe\x00octet\x00",
    111: struct.pack(">10I", 0x43560001, 0, 2, 100000, 2, 0, 0, 0, 0, 0),
    123: b"\x1b" + b"\x00" * 47,
    137: (b"\x43\x56\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00"
          b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"),
    161: _snmp_get(),
    520: b"\x01\x01\x00\x00" + b"\x00" * 16 + b"\x00\x00\x00\x10",
    623: b"\x06\x00\xff\x06\x00\x00\x11\xbe\x80\x00\x00\x00",
    1194: b"\x38" + b"\x43\x56" * 4 + b"\x00\x00\x00\x00\x00",
    1434: b"\x02",
    1900: (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n'),
    5060: (b"OPTIONS sip:probe@chakraview.invalid SIP/2.0\r\n"
           b"Via: SIP/2.0/UDP chakraview.invalid;branch=z9hG4bK-cv\r\n"
           b"From: <sip:probe@chakraview.invalid>;tag=cv\r\n"
           b"To: <sip:probe@chakraview.invalid>\r\nCall-ID: cv-probe\r\n"
           b"CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"),
    5353: _dns_query("_services._dns-sd._udp.local", 12),
    5683: b"\x40\x01\x43\x56\xbb.well-known\x04core",
    11211: b"\x00\x00\x00\x00\x00\x01\x00\x00version\r\n",
    27015: b"\xff\xff\xff\xffTSource Engine Query\x00",
}

UDP_SERVICES: dict[int, str] = {
    53: "DNS", 67: "DHCP", 69: "TFTP", 111: "rpcbind", 123: "NTP",
    137: "NetBIOS name service", 161: "SNMP", 500: "IKE", 520: "RIP",
    623: "IPMI", 1194: "OpenVPN", 1434: "MSSQL browser", 1900: "SSDP / UPnP",
    3702: "WS-Discovery", 4500: "IPsec NAT-T", 5060: "SIP", 5353: "mDNS",
    5683: "CoAP", 11211: "Memcached", 27015: "Source engine",
}

RISKY_UDP: dict[int, tuple[Severity, str]] = {
    69: (Severity.MEDIUM, "TFTP has no authentication at all"),
    111: (Severity.MEDIUM, "rpcbind enumerates RPC services for an attacker"),
    123: (Severity.LOW, "An NTP daemon that answers the internet can be abused "
                        "for reflection if monlist or mode 6 queries are enabled"),
    137: (Severity.HIGH, "NetBIOS name service discloses host and domain names"),
    161: (Severity.HIGH, "The SNMP agent answered a request using the default "
                         "community string 'public'"),
    520: (Severity.LOW, "RIP answers routing requests from the internet"),
    623: (Severity.HIGH, "IPMI gives out-of-band control of the hardware"),
    1434: (Severity.MEDIUM, "The SQL Server browser discloses instance names and ports"),
    1900: (Severity.MEDIUM, "SSDP answers from the internet — UPnP is exposed and "
                            "the host can be used for reflection"),
    5353: (Severity.LOW, "mDNS answers unicast queries from the internet"),
    5683: (Severity.LOW, "CoAP answers from the internet and can be used for reflection"),
    11211: (Severity.HIGH, "Memcached answers over UDP — unauthenticated and a "
                           "very large amplification factor"),
}

# How to look at a service by hand once the port is known to be open.
VERIFY_TCP: dict[int, str] = {
    23: "telnet {host} 23",
    111: "rpcinfo -p {host}",
    445: "smbclient -L //{host} -N",
    873: "rsync {host}::",
    2049: "showmount -e {host}",
    2375: "curl -s http://{host}:2375/version",
    2379: "curl -s http://{host}:2379/version",
    3306: "nmap -Pn -p 3306 --script mysql-info {host}",
    3389: "nmap -Pn -p 3389 --script rdp-enum-encryption {host}",
    5432: "pg_isready -h {host} -p 5432",
    5601: "curl -sI http://{host}:5601/app/kibana",
    5900: "nmap -Pn -p 5900 --script vnc-info {host}",
    5984: "curl -s http://{host}:5984/_all_dbs",
    6379: "redis-cli -h {host} -p 6379 INFO server",
    6443: "curl -sk https://{host}:6443/version",
    8009: "nmap -Pn -p 8009 --script ajp-headers {host}",
    8500: "curl -s http://{host}:8500/v1/agent/self",
    9200: "curl -s http://{host}:9200/_cat/indices?v",
    10000: "curl -skI https://{host}:10000/",
    11211: "printf 'stats\\r\\n' | nc -w 3 {host} 11211",
    15672: "curl -sI http://{host}:15672/",
    27017: "nmap -Pn -p 27017 --script mongodb-info {host}",
    50070: "curl -sI http://{host}:50070/",
}

VERIFY_UDP: dict[int, str] = {
    69: "nmap -Pn -sU -p 69 --script tftp-enum {host}",
    111: "rpcinfo -p {host}",
    123: "ntpq -c rv {host}",
    137: "nmblookup -A {host}",
    161: "snmpwalk -v2c -c public {host} 1.3.6.1.2.1.1",
    623: "nmap -Pn -sU -p 623 --script ipmi-version {host}",
    1434: "nmap -Pn -sU -p 1434 --script ms-sql-info {host}",
    1900: "nmap -Pn -sU -p 1900 --script upnp-info {host}",
    5353: "dig @{host} -p 5353 _services._dns-sd._udp.local PTR",
    11211: "nmap -Pn -sU -p 11211 --script memcached-info {host}",
}


def label(port: int, proto: str = "tcp") -> str:
    """Human name for a port: our own table first, then the IANA registry."""
    table = SERVICES if proto == "tcp" else UDP_SERVICES
    return table.get(port) or service_name(port, proto)


def host_cap(port_count: int, deep: bool) -> int:
    """How many hosts to scan. The wider the sweep, the fewer hosts get it."""
    if port_count > 5000:
        return 10 if deep else 3
    if port_count > 200:
        return 60 if deep else 20
    return 200 if deep else 40


def _socket_budget(wanted: int) -> int:
    """Concurrent sockets we can open without running out of descriptors."""
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard == resource.RLIM_INFINITY or hard > 8192:
            hard = 8192
        if soft < hard:
            resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
            soft = hard
    except (ValueError, OSError):
        soft = 1024
    return max(20, min(wanted, soft - 200))


def select_targets(ctx: Context, port_count: int, key: str = "ports") -> list[Subdomain]:
    """One host per unique address, capped according to the size of the sweep."""
    seen_ips: set[str] = set()
    targets: list[Subdomain] = []
    for entry in ctx.result.hosts_resolved():
        first_ip = entry.ips[0]
        if first_ip in seen_ips:
            continue
        seen_ips.add(first_ip)
        targets.append(entry)

    limit = host_cap(port_count, ctx.cfg.deep)
    if len(targets) > limit:
        # The apex first, then hosts that answered HTTP — they are known alive.
        targets.sort(key=lambda e: (e.host != ctx.target, not e.alive, e.host))
        ctx.progress.note(
            key, f"scanning {limit} of {len(targets)} unique hosts"
                 + ("" if ctx.cfg.deep else " (--deep raises this)"))
        targets = targets[:limit]
    return targets


async def _sweep(ctx: Context, jobs: Iterator, workers: int, probe) -> None:
    """Run probe(job) over a lazy stream of jobs with a fixed worker pool.

    A full-range scan of several hosts is hundreds of thousands of probes;
    creating a task for each up front would hold them all in memory at once.
    """
    async def worker() -> None:
        for job in jobs:
            if ctx.cancelled():
                return
            await probe(*job)
            ctx.progress.advance("ports")

    await asyncio.gather(*(worker() for _ in range(workers)))


def _steps(host: str, port: int, proto: str) -> list[str]:
    if proto == "udp":
        steps = [f"Confirm the port answers: nmap -Pn -sU -sV -p {port} {host}"]
        command = VERIFY_UDP.get(port)
    else:
        steps = [f"Confirm the port is open: nmap -Pn -sV -p {port} {host}  "
                 f"(or: nc -vz {host} {port})"]
        command = VERIFY_TCP.get(port)
    if command:
        steps.append("Query the service without credentials: " + command.format(host=host))
    steps.append("Run the check from an external network. A port that is open "
                 "from inside the organisation is not this finding.")
    return steps


async def run(ctx: Context) -> None:
    res = ctx.result
    cfg = ctx.cfg
    key = "ports"

    tcp_ports: Sequence[int] = cfg.ports if cfg.scan_tcp else []
    udp_ports: Sequence[int] = cfg.udp_ports if cfg.scan_udp else []
    if len(udp_ports) > 1100:
        # A blind 65535-port UDP sweep is hours of silence: closed ports are
        # rate-limited by the target's ICMP and open ones need the right
        # request. Keep to the ports that are actually seen open in practice.
        from core.ports import UDP_PROFILES
        udp_ports = UDP_PROFILES["top1000"]
        ctx.progress.note(key, "UDP sweep limited to the top 1000 ports — "
                               "select the nmap tool for the full UDP range")

    targets = select_targets(ctx, max(len(tcp_ports), len(udp_ports)), key)
    if not targets:
        ctx.progress.note(key, "no resolved hosts to scan")
        return

    open_map: dict[str, list[dict]] = {}
    wide = len(tcp_ports) > 200

    # ── TCP ───────────────────────────────────────────────────────────────
    if tcp_ports:
        total = len(targets) * len(tcp_ports)
        ctx.progress.task(
            key, f"Scanning {len(tcp_ports)} TCP ports on {len(targets)} host(s)",
            total=total)
        workers = _socket_budget(1000 if wide else max(50, cfg.concurrency * 4))
        timeout = min(cfg.timeout, 1.5 if wide else 3.0)

        async def tcp(entry: Subdomain, port: int) -> None:
            if not await tcp_open(entry.host, port, timeout=timeout):
                return
            entry.ports.append(port)
            record = {"port": port, "proto": "tcp", "service": label(port),
                      "banner": "", "version": ""}
            if port in BANNER_PORTS or port not in SERVICES:
                record["banner"] = shuddhi.sanitize(
                    await grab_banner(entry.host, port, timeout=min(timeout, 2.0)),
                    max_len=160)
            open_map.setdefault(entry.host, []).append(record)
            ctx.progress.hit(key, f"{entry.host}:{port}/tcp ({record['service']})")

        # Port-major order, so no single host takes a burst of connections.
        await _sweep(ctx, ((e, p) for p in tcp_ports for e in targets), workers, tcp)

    # ── UDP ───────────────────────────────────────────────────────────────
    if udp_ports and not ctx.cancelled():
        total = len(targets) * len(udp_ports)
        ctx.progress.task(
            key, f"Probing {len(udp_ports)} UDP ports on {len(targets)} host(s)",
            total=total)
        workers = _socket_budget(max(50, cfg.concurrency * 2))
        timeout = min(cfg.timeout, 2.5)

        async def udp(entry: Subdomain, port: int) -> None:
            state, reply = await udp_probe(
                entry.host, port, UDP_PAYLOADS.get(port, b"\x00"), timeout=timeout)
            if state != "open":
                return
            entry.udp_ports.append(port)
            text = reply[:120].decode("utf-8", "replace")
            printable = sum(c.isprintable() for c in text) >= len(text) * 0.8
            record = {"port": port, "proto": "udp", "service": label(port, "udp"),
                      "banner": shuddhi.sanitize(text, max_len=120) if printable
                                else f"{len(reply)}-byte reply: {reply[:24].hex()}",
                      "version": ""}
            open_map.setdefault(entry.host, []).append(record)
            ctx.progress.hit(key, f"{entry.host}:{port}/udp ({record['service']})")

        await _sweep(ctx, ((e, p) for p in udp_ports for e in targets), workers, udp)

    for entry in targets:
        entry.ports.sort()
        entry.udp_ports.sort()

    res.infra["open_ports"] = {
        h: sorted(v, key=lambda r: (r["proto"], r["port"])) for h, v in open_map.items()
    }
    res.infra["port_scan"] = {
        "hosts": [e.host for e in targets],
        "tcp_ports": len(tcp_ports),
        "udp_ports": len(udp_ports),
        "profile": cfg.ports_profile,
        "protocol": cfg.protocol,
    }

    report_exposures(ctx, open_map)

    total_open = sum(len(v) for v in open_map.values())
    tcp_open_count = sum(1 for v in open_map.values() for r in v if r["proto"] == "tcp")
    risky = sum(1 for f in res.findings if f.chakra == "ABHIMANYU")
    ctx.progress.chakra_done(
        key, f"{total_open} open port(s) across {len(open_map)} host(s) "
             f"({tcp_open_count} tcp, {total_open - tcp_open_count} udp) · {risky} risky")


def report_exposures(ctx: Context, open_map: dict[str, list[dict]], tool: str = "") -> None:
    """One finding per risky port, covering every host it is open on.

    Shared with the nmap integration, which reports what it finds the same
    way so the two never describe one exposure in two different shapes.
    """
    by_port: dict[tuple[str, int], list[tuple[str, dict]]] = {}
    for host, records in open_map.items():
        for record in records:
            by_port.setdefault((record.get("proto", "tcp"), record["port"]), []).append(
                (host, record))

    for (proto, port), hits in sorted(by_port.items()):
        table = RISKY_PORTS if proto == "tcp" else RISKY_UDP
        if port not in table:
            continue
        severity, reason = table[port]
        service = label(port, proto)
        hosts = [h for h, _ in hits]
        first_host, first = hits[0]
        observed = first.get("version") or first.get("banner")
        if proto == "tcp":
            proof = f"TCP handshake completed with {first_host}:{port}"
        else:
            proof = f"{first_host} answered a {service} request on UDP port {port}"
        if observed:
            proof += f" — service responded: {observed}"

        ctx.result.report(
            severity,
            f"{service} exposed on port {port}/{proto}",
            asset=first_host if len(hosts) == 1 else f"{len(hosts)} hosts",
            location=f"{first_host}:{port}/{proto}"
                     + (f" and {len(hosts) - 1} more" if len(hosts) > 1 else ""),
            detail=f"Port {port}/{proto} ({service}) is reachable from the internet "
                   f"on {len(hosts)} host(s). This service is meant for internal "
                   "use and is not normally published.",
            impact=reason + ".",
            evidence=proof,
            affected=[f"{h}:{port}/{proto}"
                      + (f" — {r.get('version') or r.get('banner')}"
                         if (r.get("version") or r.get("banner")) else "")
                      for h, r in hits[:50]],
            steps=_steps(first_host, port, proto),
            chakra="ABHIMANYU",
            tool=tool,
            remediation="Restrict the port to the networks that need it, or put "
                        "it behind a VPN. Confirm authentication is enabled "
                        "regardless of network position.",
        )
