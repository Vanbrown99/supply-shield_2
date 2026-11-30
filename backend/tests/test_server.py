import datetime as dt
import io
import json
import socketserver
import sqlite3
import ssl
import struct
import tarfile
import threading

import pytest

from supply_shield import netscan
from supply_shield.config import Settings
from supply_shield.host import collect_host
from supply_shield.image import read_image
from supply_shield.models import Dependency, Finding
from supply_shield.osdist import deb_compare, os_ecosystem, os_ecosystem_from_distro, rpm_compare
from supply_shield.osv import OSVClient, to_vulnerability
from supply_shield.parsers import parse_files
from supply_shield.parsers.sbom import purl_to_dependency
from supply_shield.risk import RiskWeights, recommended_version, score_finding

DPKG = """Package: libssl3
Status: install ok installed
Source: openssl
Version: 3.0.9-1

Package: openssl
Status: install ok installed
Version: 3.0.9-1

Package: removed-pkg
Status: deinstall ok config-files
Version: 1.0

Package: libc6
Status: install ok installed
Source: glibc (2.36-9+deb12u3)
Version: 2.36-9+deb12u3+b1
Description: GNU C Library
 continuation line: not a field
"""
APK = "C:Q1abc=\nP:libcrypto3\nV:3.1.0-r0\no:openssl\n\nC:Q1def=\nP:busybox\nV:1.36.0-r9\no:busybox\n"
OS_DEBIAN = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n'


def by_name(res):
    return {d.name: d for d in res.deps}

# ------------------------------------------------------------------ OS identification and versions


@pytest.mark.parametrize("a,b,expected", [
    ("1.0~rc1-1", "1.0-1", -1), ("1:0.9-1", "2.0-1", 1), ("2.36-9+deb12u3", "2.36-9+deb12u10", -1),
    ("3.0.11-1~deb12u2", "3.0.11-1", -1), ("1.2.3-r4", "1.2.3-r10", -1), ("1.0", "1.0", 0),
])
def test_dpkg_ordering(a, b, expected):
    assert (deb_compare(a, b) > 0) - (deb_compare(a, b) < 0) == expected


@pytest.mark.parametrize("a,b,expected", [
    ("1:3.0.1-41.el9_0", "1:3.0.7-24.el9", -1), ("3.0.7-24.el9", "1:3.0.1-1.el9", -1),
    ("1.0~rc1-1", "1.0-1", -1), ("1.0a-1", "1.0-1", 1), ("7.76.1-43.el9", "7.76.1-43.el9", 0),
    ("2.0.10-1", "2.0.9-1", 1),
])
def test_rpm_ordering(a, b, expected):
    assert rpm_compare(a, b) == expected


def test_os_ecosystems():
    assert os_ecosystem("debian", "12") == "Debian:12"
    assert os_ecosystem("ubuntu", "22.04") == "Ubuntu:22.04"
    assert os_ecosystem("alpine", "3.18.4") == "Alpine:v3.18"
    assert os_ecosystem("rocky", "9.3") == "Rocky Linux:9"
    assert os_ecosystem("sles", "15.5") == "SUSE:Linux Enterprise Server 15 SP5"
    assert os_ecosystem("ol", "9.3") is None  # Oracle Linux: not in OSV
    assert os_ecosystem_from_distro("opensuse-leap-15.5") == "openSUSE:Leap 15.5"

# ------------------------------------------------------------------ OS package databases


def test_dpkg_and_apk_resolved_with_os_release():
    res = parse_files({"root/var/lib/dpkg/status": DPKG, "root/etc/os-release": OS_DEBIAN})
    deps = by_name(res)
    assert set(deps) == {"openssl", "glibc"}  # source packages; libssl3 + openssl merged; removed skipped
    assert deps["glibc"].version == "2.36-9+deb12u3" and deps["glibc"].ecosystem == "Debian:12"
    assert deps["openssl"].purl == "pkg:deb/debian/openssl@3.0.9-1"
    alpine = parse_files({"lib/apk/db/installed": APK,
                          "etc/os-release": "ID=alpine\nVERSION_ID=3.18.4\nNAME=Alpine\n"})
    assert {(d.name, d.ecosystem) for d in alpine.deps} == {("openssl", "Alpine:v3.18"), ("busybox", "Alpine:v3.18")}


def test_os_packages_without_or_with_unsupported_os_release():
    res = parse_files({"var/lib/dpkg/status": DPKG})
    assert res.deps == [] and res.skipped == [{"file": "var/lib/dpkg/status", "reason": "os_unknown"}]
    res = parse_files({"x/var/lib/dpkg/status": DPKG, "x/etc/os-release": 'ID="ol"\nVERSION_ID="9.3"\nNAME="Oracle"\n'})
    assert res.skipped == [{"file": "x/var/lib/dpkg/status", "reason": "os_unsupported", "os": "ol"}]
    renamed = parse_files({"status": DPKG, "os-release": OS_DEBIAN})  # recognized by content
    assert {d.ecosystem for d in renamed.deps} == {"Debian:12"}


def _rpm_blob(tags: dict[int, object]) -> bytes:
    entries, data = b"", b""
    for tag, value in tags.items():
        if isinstance(value, int):
            while len(data) % 4:
                data += b"\0"
            entries += struct.pack(">iiii", tag, 4, len(data), 1)
            data += struct.pack(">i", value)
        else:
            entries += struct.pack(">iiii", tag, 6, len(data), 1)
            data += value.encode() + b"\0"
    return struct.pack(">ii", len(tags), len(data)) + entries + data


def _rpmdb(packages: list[dict[int, object]], wal: bool = True) -> bytes:
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)")
    con.executemany("INSERT INTO Packages (blob) VALUES (?)", [(_rpm_blob(p),) for p in packages])
    con.commit()
    data = con.serialize()
    return data[:18] + b"\x02\x02" + data[20:] if wal else data  # rpm keeps its database in WAL mode


def test_rpmdb_sqlite():
    db = _rpmdb([{1000: "openssl-libs", 1001: "3.0.1", 1002: "41.el9_0", 1003: 1, 1044: "openssl-3.0.1-41.el9_0.src.rpm"},
                 {1000: "bash", 1001: "5.1.8", 1002: "9.el9", 1044: "bash-5.1.8-9.el9.src.rpm"},
                 {1000: "gpg-pubkey", 1001: "x", 1002: "y"}])
    res = parse_files({"var/lib/rpm/rpmdb.sqlite": db, "etc/os-release": 'ID="rocky"\nVERSION_ID="9.3"\nNAME="Rocky"\n'})
    deps = by_name(res)
    assert deps["openssl"].version == "1:3.0.1-41.el9_0" and deps["openssl"].ecosystem == "Rocky Linux:9"
    assert deps["bash"].version == "5.1.8-9.el9" and "gpg-pubkey" not in deps
    res = parse_files({"var/lib/rpm/Packages": b"\x00\x05\x31\x62BerkeleyDB"})
    assert res.skipped == [{"file": "var/lib/rpm/Packages", "reason": "rpm_bdb"}]


def test_os_purls_from_sboms_and_inventory():
    d = purl_to_dependency("pkg:deb/debian/libssl3@3.0.9-1?arch=amd64&upstream=openssl&distro=debian-12", True, False, "s")
    assert (d.name, d.version, d.ecosystem) == ("openssl", "3.0.9-1", "Debian:12")
    d = purl_to_dependency("pkg:rpm/redhat/openssl-libs@3.0.7-24.el9?epoch=1&upstream=openssl-3.0.7-24.el9.src.rpm"
                           "&distro=rhel-9.2", True, False, "s")
    assert (d.name, d.version, d.ecosystem) == ("openssl", "1:3.0.7-24.el9", "Red Hat")
    assert purl_to_dependency("pkg:rpm/oracle/bash@5.1?distro=ol-9", True, False, "s") is None
    inv = json.dumps({"supply_shield_inventory": 1, "packages": [{"purl": "pkg:pypi/requests@2.19.0"},
                                                                 {"purl": "pkg:apk/alpine/x@1?distro=alpine-3.18"},
                                                                 {"purl": "pkg:generic/thing@1"}]})
    res = parse_files({"anything.json": inv})
    assert {d.name for d in res.deps} == {"requests", "x"}
    assert {"file": "anything.json", "reason": "sbom_partial", "count": 1} in res.skipped


def test_osv_fix_and_urgency_are_read_from_the_scanned_release():
    dep = Dependency("util-linux", "2.41.5-0+deb13u1", "Debian:13")
    raw = {"id": "DEBIAN-CVE-1", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
           "affected": [{"package": {"name": "util-linux", "ecosystem": "Debian:13"},
                         "ranges": [{"events": [{"introduced": "0"}]}], "ecosystem_specific": {"urgency": "unimportant"}},
                        {"package": {"name": "util-linux", "ecosystem": "Debian:14"},
                         "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.42.4-1"}]}]}]}
    v = to_vulnerability(raw, dep)
    assert v.fixed_versions == [] and v.distro_urgency == "unimportant"  # the Debian 14 fix does not apply
    f = score_finding(Finding(dep, [v]), RiskWeights())
    assert f.risk_level == "medium" and "reason.distro_minor" in [r.code for r in f.reasons]
    ubuntu = to_vulnerability({"id": "U", "affected": [{"package": {"name": "x", "ecosystem": "Ubuntu:22.04:LTS"},
                                                        "ranges": [{"events": [{"fixed": "1.2-0ubuntu2"}]}]}]},
                              Dependency("x", "1.2-0ubuntu1", "Ubuntu:22.04"))
    assert ubuntu.fixed_versions == ["1.2-0ubuntu2"]


def test_recommended_version_uses_distribution_ordering():
    from supply_shield.models import Vulnerability
    f = Finding(Dependency("glibc", "2.36-9+deb12u3", "Debian:12"),
                [Vulnerability("A", fixed_versions=["2.36-9+deb12u4"]), Vulnerability("B", fixed_versions=["2.36-9+deb12u10"])])
    assert recommended_version(f) == "2.36-9+deb12u10"  # semver-style ordering would pick u4


def test_unknown_ecosystems_are_never_sent_to_osv():
    sent = []

    class Spy(OSVClient):
        def _request(self, method, path, body=None):
            sent.append(body)
            return {"results": [{} for _ in body["queries"]]}

    Spy().query_ids([Dependency("a", "1.0", "Network"), Dependency("b", "1.0", "os:deb"), Dependency("c", "1.0", "npm")])
    assert [q["package"]["ecosystem"] for q in sent[0]["queries"]] == ["npm"]

# ------------------------------------------------------------------ container images


def _layer(files: dict[str, bytes | None], symlinks: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data or b"")
            tf.addfile(info, io.BytesIO(data or b""))
        for name, target in (symlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tf.addfile(info)
    return buf.getvalue()


def _docker_save(layers: list[bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        names = []
        for i, data in enumerate(layers):
            names.append(f"l{i}/layer.tar")
            info = tarfile.TarInfo(names[-1])
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        manifest = json.dumps([{"Config": "c.json", "RepoTags": ["demo:1"], "Layers": names}]).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest)
        tf.addfile(info, io.BytesIO(manifest))
    return buf.getvalue()


def test_container_image_layers_and_whiteouts():
    base = _layer({"usr/lib/os-release": OS_DEBIAN.encode(), "var/lib/dpkg/status": DPKG.encode(),
                   "usr/lib/python3/dist-packages/requests-2.19.0.dist-info/METADATA": b"Name: requests\nVersion: 2.19.0\n",
                   "app/node_modules/lodash/package.json": b'{"name": "lodash", "version": "4.17.15"}',
                   "usr/lib/python3/dist-packages/removed-1.0.dist-info/METADATA": b"Name: removed\nVersion: 1.0\n"},
                  symlinks={"etc/os-release": "../usr/lib/os-release"})
    top = _layer({"usr/lib/python3/dist-packages/.wh.removed-1.0.dist-info": b"",
                  "app/package-lock.json": b'{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.15"}}}'})
    image = _docker_save([base, top])
    res = parse_files({"demo.tar": image})
    deps = {(d.ecosystem, d.name): d for d in res.deps}
    assert ("Debian:12", "openssl") in deps and ("PyPI", "requests") in deps
    assert ("npm", "lodash") in deps and ("PyPI", "removed") not in deps  # deleted by a whiteout
    with io.BytesIO(image) as f:
        inv = read_image(f, "demo")
    assert "demo!/app/package-lock.json" in inv.files and not inv.errors

# ------------------------------------------------------------------ host collection


def test_host_scan_of_a_mounted_root(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/os-release").write_text(OS_DEBIAN, encoding="utf-8")
    (tmp_path / "var/lib/dpkg").mkdir(parents=True)
    (tmp_path / "var/lib/dpkg/status").write_text(DPKG, encoding="utf-8")
    meta = tmp_path / "usr/local/lib/python3.11/site-packages/Django-3.2.0.dist-info"
    meta.mkdir(parents=True)
    (meta / "METADATA").write_text("Metadata-Version: 2.1\nName: Django\nVersion: 3.2.0\n", encoding="utf-8")
    node = tmp_path / "usr/lib/node_modules/npm/node_modules/semver"
    node.mkdir(parents=True)
    (node / "package.json").write_text('{"name": "semver", "version": "7.3.0"}', encoding="utf-8")
    files, notes = collect_host(tmp_path)
    assert notes == []
    deps = {(d.ecosystem, d.name): d.version for d in parse_files(files).deps}
    assert deps[("Debian:12", "openssl")] == "3.0.9-1"
    assert deps[("PyPI", "django")] == "3.2.0" and deps[("npm", "semver")] == "7.3.0"

# ------------------------------------------------------------------ network checks (local fake services)


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def _serve(handler, tls_context: ssl.SSLContext | None = None):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            sock = self.request
            try:
                if tls_context:
                    sock = tls_context.wrap_socket(sock, server_side=True)
                handler(sock)
            except (OSError, ssl.SSLError):
                pass

    srv = _Server(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _ssh(sock, banner=b"SSH-2.0-OpenSSH_8.9p1\r\n"):
    sock.sendall(banner)
    sock.settimeout(2)
    try:
        sock.recv(100)
    except OSError:
        pass


def _redis(sock):
    sock.settimeout(2)
    while True:
        data = sock.recv(1024)
        if not data:
            return
        sock.sendall(b"+PONG\r\n" if data.startswith(b"PING") else b"-ERR unknown command\r\n")


def _apache(sock):
    sock.settimeout(2)
    data = sock.recv(4096)
    if data.startswith((b"HEAD", b"GET")):
        sock.sendall(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Length: 0\r\n\r\n")


def _expired_tls_context(tmp_path) -> ssl.SSLContext:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - dt.timedelta(days=400)).not_valid_after(now - dt.timedelta(days=5))
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    return ctx


def test_network_checks_against_local_fake_services(tmp_path):
    servers = {"ssh": _serve(_ssh), "ssh_ubuntu": _serve(lambda s: _ssh(s, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n")),
               "redis": _serve(_redis), "apache": _serve(_apache),
               "tls": _serve(lambda s: s.recv(10), _expired_tls_context(tmp_path))}
    ports = {k: v[1] for k, v in servers.items()}
    try:
        findings, notes = netscan.scan_network(["127.0.0.1"], sorted(ports.values()), timeout=0.6,
                                               services={ports["redis"]: "redis"})
    finally:
        for srv, _ in servers.values():
            srv.shutdown()
            srv.server_close()
    by_port = {int(f.dependency.name.split()[0].split(":")[1]): {v.id: v for v in f.vulnerabilities} for f in findings}
    assert notes[0]["loopback"] and sorted(notes[0]["open_ports"]) == sorted(ports.values())
    assert "CVE-2024-6387" in by_port[ports["ssh"]] and by_port[ports["ssh"]]["CVE-2024-6387"].fixed_versions == ["9.8p1"]
    assert by_port[ports["ssh_ubuntu"]]["CVE-2024-6387"].summary == "net.version_cve_backport"
    assert by_port[ports["redis"]]["SS-NET-REDIS-NOAUTH"].cvss_score == 9.8  # not downgraded on loopback
    apache = by_port[ports["apache"]]
    assert {"CVE-2021-41773", "SS-NET-HTTP-CLEARTEXT", "SS-NET-VERSION-DISCLOSURE"} <= set(apache)
    tls = by_port[ports["tls"]]
    assert {"SS-NET-TLS-EXPIRED", "SS-NET-TLS-UNTRUSTED"} <= set(tls)
    assert tls["SS-NET-TLS-EXPIRED"].summary_params["date"] < dt.date.today().isoformat()


def test_network_target_rules():
    assert netscan.parse_ports("22, 80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert len(netscan.expand_targets(["192.0.2.0/30"])) == 2
    with pytest.raises(ValueError):
        netscan.expand_targets(["10.0.0.0/16"])
    netscan.check_authorization(["127.0.0.1", "localhost"], authorized=False)
    with pytest.raises(netscan.NotAuthorized):
        netscan.check_authorization(["192.0.2.10"], authorized=False)
    netscan.check_authorization(["192.0.2.10"], authorized=True)


def test_network_scan_report_export_and_import(client):
    from supply_shield.exporters import cyclonedx, sarif
    from supply_shield.scanner import assemble

    dep = Dependency("127.0.0.1:6379 redis", None, "Network", source="127.0.0.1")
    vuln = netscan._issue("SS-NET-REDIS-NOAUTH", "net.redis_noauth", 9.8)
    scan = assemble([Finding(dep, [vuln])], Settings(), "network:127.0.0.1", "network", "n/a")
    f = scan["findings"][0]
    assert f["risk_level"] == "critical" and [r["code"] for r in f["reasons"]] == ["reason.net_issues"]
    assert cyclonedx(scan)["components"] == []
    assert "helpUri" not in sarif(scan, "en")["runs"][0]["tool"]["driver"]["rules"][0]
    r = client.post("/api/scans/import", json=scan)
    assert r.status_code == 200 and client.get(f"/api/scans/{scan['id']}").json()["kind"] == "network"
    assert client.post("/api/scans/import", json={"id": "x"}).status_code == 422


def test_cli_net_scan_requires_authorization(capsys):
    from supply_shield.cli import main
    assert main(["net-scan", "192.0.2.10", "--lang", "en"]) == 2
    assert "--authorized" in capsys.readouterr().err
