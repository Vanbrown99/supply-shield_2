"""Network exposure checks, for hosts you own or are explicitly authorized to test.

What it does: TCP connect to a list of ports, read the service banner, perform a TLS handshake, and
send a few harmless read-only requests (HTTP HEAD/GET, Redis PING, memcached "stats"). It never
authenticates, brute-forces or exploits anything.

Each open port becomes a Finding (ecosystem "Network") whose "vulnerabilities" are either
configuration issues (Supply-Shield ids "SS-NET-…") or CVEs matched from the advertised version.
Version matches are hints: distributions backport fixes without changing the version string.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

from .models import Dependency, Finding, Vulnerability
from .cvss import severity_from_score

DEFAULT_PORTS = (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 512, 513, 514, 587, 636,
                 993, 995, 1433, 1521, 2375, 2376, 3306, 3389, 5432, 5900, 5984, 6379, 6443, 8000, 8080, 8081,
                 8443, 9000, 9090, 9200, 10250, 11211, 27017)
SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
            135: "msrpc", 139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
            512: "rexec", 513: "rlogin", 514: "rsh", 587: "smtp", 636: "ldaps", 993: "imaps", 995: "pop3s",
            1433: "mssql", 1521: "oracle", 2375: "docker", 2376: "docker-tls", 3306: "mysql", 3389: "rdp",
            5432: "postgresql", 5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "kubernetes", 8000: "http",
            8080: "http", 8081: "http", 8443: "https", 9000: "http", 9090: "http", 9200: "elasticsearch",
            10250: "kubelet", 11211: "memcached", 27017: "mongodb"}
TLS_PORTS = {443, 465, 636, 993, 995, 2376, 6443, 8443, 10250}
HTTP_PORTS = {80, 2375, 5984, 8000, 8080, 8081, 9000, 9090, 9200}
MAX_HOSTS = 256

# Exposure issues: (id, summary key, CVSS). Downgraded to "low" on loopback (reachable only locally).
EXPOSURE = {
    "telnet": ("SS-NET-TELNET", "net.telnet", 8.1),
    "rexec": ("SS-NET-RSERVICES", "net.rservices", 8.1), "rlogin": ("SS-NET-RSERVICES", "net.rservices", 8.1),
    "rsh": ("SS-NET-RSERVICES", "net.rservices", 8.1),
    "ftp": ("SS-NET-FTP", "net.ftp", 5.3),
    "smb": ("SS-NET-SMB", "net.smb", 6.5), "netbios": ("SS-NET-SMB", "net.smb", 6.5),
    "rdp": ("SS-NET-RDP", "net.rdp", 6.5), "vnc": ("SS-NET-VNC", "net.vnc", 7.5),
    "mysql": ("SS-NET-DB", "net.database", 6.5), "postgresql": ("SS-NET-DB", "net.database", 6.5),
    "mssql": ("SS-NET-DB", "net.database", 6.5), "oracle": ("SS-NET-DB", "net.database", 6.5),
    "mongodb": ("SS-NET-DB", "net.database", 6.5), "couchdb": ("SS-NET-DB", "net.database", 6.5),
    "redis": ("SS-NET-DB", "net.database", 6.5), "elasticsearch": ("SS-NET-DB", "net.database", 6.5),
    "memcached": ("SS-NET-DB", "net.database", 6.5),
}


def _vt(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", version))


def _between(v: str, low: str | None, high: str) -> bool:
    t = _vt(v)
    return (low is None or t >= _vt(low)) and t < _vt(high)


# Version rules: product -> [(predicate, CVE, CVSS, fixed version, reference)]
VERSION_RULES: dict[str, list[tuple[Any, str, float, str]]] = {
    "OpenSSH": [
        (lambda v: _between(v, "8.5p1", "9.8p1"), "CVE-2024-6387", 8.1, "9.8p1"),
        (lambda v: _between(v, None, "7.7"), "CVE-2018-15473", 5.3, "7.7"),
    ],
    "Apache httpd": [
        (lambda v: v == "2.4.49", "CVE-2021-41773", 7.5, "2.4.51"),
        (lambda v: v == "2.4.50", "CVE-2021-42013", 9.8, "2.4.51"),
    ],
    "nginx": [(lambda v: _between(v, "0.6.18", "1.20.1"), "CVE-2021-23017", 7.7, "1.20.1")],
    "vsftpd": [(lambda v: v == "2.3.4", "CVE-2011-2523", 9.8, "2.3.5")],
    "ProFTPD": [(lambda v: v == "1.3.5", "CVE-2015-3306", 9.8, "1.3.5a")],
    "Exim": [(lambda v: _between(v, "4.87", "4.92"), "CVE-2019-10149", 9.8, "4.92")],
}
_BANNERS = [
    (re.compile(r"^SSH-[\d.]+-OpenSSH_([\w.]+)(.*)"), "OpenSSH"),
    (re.compile(r"vsFTPd ([\d.]+)", re.I), "vsftpd"),
    (re.compile(r"ProFTPD ([\d.]+[a-z]?)", re.I), "ProFTPD"),
    (re.compile(r"Exim ([\d.]+)"), "Exim"),
]
_SERVER_HEADER = [(re.compile(r"Apache/([\d.]+)"), "Apache httpd"), (re.compile(r"nginx/([\d.]+)"), "nginx"),
                  (re.compile(r"Microsoft-IIS/([\d.]+)"), "IIS"), (re.compile(r"([\w.-]+)/([\d.]+)"), None)]


class NotAuthorized(Exception):
    pass


def expand_targets(specs: list[str]) -> list[str]:
    hosts: list[str] = []
    for spec in specs:
        if "/" in spec:
            net = ipaddress.ip_network(spec, strict=False)
            if net.num_addresses > MAX_HOSTS:
                raise ValueError(f"{spec}: more than {MAX_HOSTS} addresses")
            hosts += [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
        else:
            hosts.append(spec)
    if len(hosts) > MAX_HOSTS:
        raise ValueError(f"more than {MAX_HOSTS} hosts")
    return list(dict.fromkeys(hosts))


def parse_ports(spec: str | None) -> list[int]:
    if not spec:
        return list(DEFAULT_PORTS)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            ports |= set(range(max(1, a), min(65535, b) + 1))
        elif part:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


def is_loopback(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    return bool(infos) and all(ipaddress.ip_address(i[4][0].split("%")[0]).is_loopback for i in infos)


def check_authorization(hosts: list[str], authorized: bool) -> None:
    others = [h for h in hosts if not is_loopback(h)]
    if others and not authorized:
        raise NotAuthorized(", ".join(others[:5]))

# ------------------------------------------------------------------ probes


def _connect(host: str, port: int, timeout: float) -> socket.socket | None:
    try:
        return socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None


def _exchange(host: str, port: int, payload: bytes | None, timeout: float, tls: bool = False,
              limit: int = 4096) -> bytes:
    s = _connect(host, port, timeout)
    if s is None:
        return b""
    try:
        s.settimeout(timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)
        if payload:
            s.sendall(payload)
        data = b""
        while len(data) < limit:
            try:
                chunk = s.recv(limit - len(data))
            except (socket.timeout, TimeoutError):
                break  # the service keeps the connection open after answering: keep what we have
            if not chunk:
                break
            data += chunk
            if not payload:
                break  # banner: the first chunk is enough
        return data
    except (OSError, ssl.SSLError):
        return b""
    finally:
        s.close()


def _tls_info(host: str, port: int, timeout: float) -> dict | None:
    from cryptography import x509

    info: dict[str, Any] = {"verified": True, "error": None}
    s = _connect(host, port, timeout)
    if s is None:
        return None
    try:
        with ssl.create_default_context().wrap_socket(s, server_hostname=host) as t:
            info["version"] = t.version()
            der = t.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        info.update(verified=False, error=exc.verify_message or str(exc))
        s2 = _connect(host, port, timeout)
        if s2 is None:
            return None
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            with ctx.wrap_socket(s2, server_hostname=host) as t:
                info["version"] = t.version()
                der = t.getpeercert(binary_form=True)
        except (ssl.SSLError, OSError):
            return None
    except (ssl.SSLError, OSError):
        return None
    if der:
        cert = x509.load_der_x509_certificate(der)
        not_after = cert.not_valid_after_utc
        info["not_after"] = not_after.isoformat()
        info["days_left"] = (not_after - datetime.now(timezone.utc)).days
        info["self_signed"] = cert.issuer == cert.subject
    info["legacy"] = [name for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1))
                      if _accepts(host, port, ver, timeout)]
    return info


def _accepts(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool:
    s = _connect(host, port, timeout)
    if s is None:
        return False
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.minimum_version = ctx.maximum_version = version
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        with ctx.wrap_socket(s, server_hostname=host):
            return True
    except (ssl.SSLError, OSError, ValueError):
        return False
    finally:
        s.close()


def _http(host: str, port: int, timeout: float, tls: bool, path: str = "/", method: str = "HEAD") -> dict | None:
    req = (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: supply-shield\r\n"
           "Accept: */*\r\nConnection: close\r\n\r\n").encode()
    data = _exchange(host, port, req, timeout, tls=tls, limit=16384)
    text = data.decode("latin-1", "replace")
    m = re.match(r"HTTP/\d(?:\.\d)? (\d{3})", text)
    if not m:
        return None
    headers = {k.strip().lower(): v.strip() for k, _, v in
               (line.partition(":") for line in text.split("\r\n\r\n", 1)[0].split("\r\n")[1:]) if v}
    return {"status": int(m.group(1)), "server": headers.get("server", ""), "location": headers.get("location", ""),
            "body": text.split("\r\n\r\n", 1)[1][:4000] if "\r\n\r\n" in text else ""}


def probe_port(host: str, port: int, timeout: float = 1.5, service: str | None = None) -> dict | None:
    s = _connect(host, port, timeout)
    if s is None:
        return None
    banner = b""
    if port not in TLS_PORTS:
        try:
            s.settimeout(timeout)
            banner = s.recv(1024)
        except OSError:
            banner = b""
    s.close()
    info: dict[str, Any] = {"host": host, "port": port, "service": service or SERVICES.get(port, "unknown"),
                            "banner": banner.decode("latin-1", "replace").strip()[:200],
                            "product": None, "version": None, "tls": None, "http": None, "facts": []}
    text = info["banner"]
    for rx, product in _BANNERS:
        m = rx.search(text)
        if m:
            info["product"], info["version"] = product, m.group(1)
            if product == "OpenSSH":
                info["service"] = "ssh"
                if m.group(2).strip():
                    info["facts"].append("distro_build")  # e.g. "Ubuntu-3ubuntu0.10": fixes may be backported
            break
    if len(banner) > 5 and banner[4] == 10 and b"\0" in banner[5:]:  # MySQL/MariaDB handshake
        info["service"] = "mysql"
        version = banner[5:banner.index(b"\0", 5)].decode("latin-1", "replace")
        info["product"], info["version"] = ("MariaDB" if "MariaDB" in version else "MySQL"), version.split("-")[0]

    if info["service"] == "redis":
        reply = _exchange(host, port, b"PING\r\n", timeout)
        if reply.startswith(b"+PONG"):
            info["facts"].append("redis_noauth")
    elif info["service"] == "memcached":
        if _exchange(host, port, b"stats\r\n", timeout).startswith(b"STAT "):
            info["facts"].append("memcached_open")

    tls = None
    if port in TLS_PORTS or (not banner and port not in HTTP_PORTS):
        tls = _tls_info(host, port, timeout)
    info["tls"] = tls
    if not banner or port in HTTP_PORTS or tls:
        special = {2375: ("GET", "/version"), 9200: ("GET", "/"), 5984: ("GET", "/")}.get(port, ("HEAD", "/"))
        http = _http(host, port, timeout, tls=bool(tls), path=special[1], method=special[0])
        if http:
            info["http"] = http
            if info["service"] in ("unknown", "http", "https"):
                info["service"] = "https" if tls else "http"
            for rx, product in _SERVER_HEADER:
                m = rx.search(http["server"])
                if m and not info["product"]:
                    info["product"], info["version"] = (product, m.group(1)) if product else (m.group(1), m.group(2))
            body = http["body"]
            if port == 2375 and '"ApiVersion"' in body:
                info["service"] = "docker"
                info["facts"].append("docker_api_open")
            if "You Know, for Search" in body or '"cluster_name"' in body:
                info["service"] = "elasticsearch"
                info["facts"].append("elasticsearch_open")
    return info

# ------------------------------------------------------------------ findings


def _issue(vid: str, key: str, cvss: float, params: dict | None = None, fixed: str | None = None) -> Vulnerability:
    refs = [f"https://nvd.nist.gov/vuln/detail/{vid}"] if vid.startswith("CVE-") else []
    return Vulnerability(id=vid, summary=key, cvss_score=cvss, severity=severity_from_score(cvss),
                         fixed_versions=[fixed] if fixed else [], references=refs, summary_params=params or {})


def issues_for(info: dict, loopback: bool) -> list[Vulnerability]:
    out: list[Vulnerability] = []
    service, facts = info["service"], set(info["facts"])
    if "redis_noauth" in facts:
        out.append(_issue("SS-NET-REDIS-NOAUTH", "net.redis_noauth", 9.8))
    elif "docker_api_open" in facts:
        out.append(_issue("SS-NET-DOCKER-API", "net.docker_api", 10.0))
    elif "elasticsearch_open" in facts:
        out.append(_issue("SS-NET-ES-NOAUTH", "net.elasticsearch_open", 7.5))
    elif "memcached_open" in facts:
        out.append(_issue("SS-NET-MEMCACHED", "net.memcached_open", 7.5))
    elif service in EXPOSURE:
        vid, key, cvss = EXPOSURE[service]
        out.append(_issue(vid, key, 3.1 if loopback else cvss, {"service": service}))
    if loopback:
        for v in out:  # reachable only from this machine
            if v.cvss_score and v.id not in ("SS-NET-REDIS-NOAUTH", "SS-NET-DOCKER-API"):
                v.cvss_score = min(v.cvss_score, 3.1)
                v.severity = severity_from_score(v.cvss_score)

    http, tls = info.get("http"), info.get("tls")
    if http and not tls and not http["location"].startswith("https://") and service not in ("docker",):
        out.append(_issue("SS-NET-HTTP-CLEARTEXT", "net.http_cleartext", 2.0 if loopback else 3.7))
    if tls:
        days = tls.get("days_left")
        if days is not None and days < 0:
            out.append(_issue("SS-NET-TLS-EXPIRED", "net.tls_expired", 7.4, {"date": tls["not_after"][:10]}))
        elif days is not None and days < 30:
            out.append(_issue("SS-NET-TLS-EXPIRING", "net.tls_expiring", 3.1, {"days": days}))
        if not tls["verified"]:
            err = (tls.get("error") or "").lower()
            if "hostname" in err or "ip address mismatch" in err:
                out.append(_issue("SS-NET-TLS-HOSTNAME", "net.tls_hostname", 5.9))
            if tls.get("self_signed") or "self-signed" in err or "self signed" in err or "unable to get" in err:
                out.append(_issue("SS-NET-TLS-UNTRUSTED", "net.tls_untrusted", 5.9))
        if tls.get("legacy"):
            out.append(_issue("SS-NET-TLS-LEGACY", "net.tls_legacy", 5.3, {"versions": ", ".join(tls["legacy"])}))
    product, version = info.get("product"), info.get("version")
    for pred, cve, cvss, fixed in VERSION_RULES.get(product or "", []):
        if version and pred(version):
            params = {"product": product, "version": version}
            out.append(_issue(cve, "net.version_cve_backport" if "distro_build" in facts else "net.version_cve",
                              cvss, params, fixed))
    if http and http["server"] and re.search(r"\d", http["server"]):
        out.append(_issue("SS-NET-VERSION-DISCLOSURE", "net.version_disclosure", 2.0, {"server": http["server"]}))
    return out


def scan_network(targets: list[str], ports: list[int], timeout: float = 1.5, workers: int = 64,
                 services: dict[int, str] | None = None) -> tuple[list[Finding], list[dict]]:
    """Returns (findings, per-host notes). One finding per open port."""
    hosts = expand_targets(targets)
    pairs = [(h, p) for h in hosts for p in ports]
    loopback = {h: is_loopback(h) for h in hosts}

    def run(pair: tuple[str, int]) -> dict | None:
        return probe_port(pair[0], pair[1], timeout, (services or {}).get(pair[1]))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = [r for r in pool.map(run, pairs) if r]
    findings = []
    for info in results:
        label = info["product"] or info["service"]
        dep = Dependency(f"{info['host']}:{info['port']} {label}", info["version"], "Network", direct=True,
                         source=info["host"])
        findings.append(Finding(dependency=dep, vulnerabilities=issues_for(info, loopback[info["host"]])))
    notes = [{"host": h, "open_ports": sorted(r["port"] for r in results if r["host"] == h), "loopback": loopback[h]}
             for h in hosts]
    return findings, notes
