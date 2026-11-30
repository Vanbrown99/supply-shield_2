"""Operating-system package databases and the Supply-Shield inventory format.

OS packages are parsed with a placeholder ecosystem ("os:deb", "os:apk", "os:rpm"); parse_files()
resolves it to an OSV ecosystem ("Debian:12", "Alpine:v3.18"...) from the os-release file of the
same filesystem root. Advisories are keyed by *source* package (openssl, not libssl3), which is the
name kept here.
"""

from __future__ import annotations

import json
import re
import sqlite3
import struct

from ..models import Dependency

# Path suffixes identifying a filesystem root (the part before them is the root).
OS_RELEASE_PATHS = ("etc/os-release", "usr/lib/os-release")
OS_DB_PATHS = ("var/lib/dpkg/status", "lib/apk/db/installed", "var/lib/rpm/rpmdb.sqlite",
               "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/packages")


def fs_root(path: str) -> str | None:
    p = path.replace("\\", "/")
    low = p.lower()
    for suffix in OS_RELEASE_PATHS + OS_DB_PATHS:
        if low == suffix or low.endswith("/" + suffix) or low.endswith("!/" + suffix):
            return p[: len(p) - len(suffix)]
    m = re.search(r"var/lib/dpkg/status\.d/[^/]+$", p)
    if m:
        return p[: m.start()]
    return None


def parse_os_release_file(content: str, source: str = "os-release") -> list[Dependency]:
    return []  # identification only: used by parse_files() to resolve OS ecosystems


def parse_dpkg_status(content: str, source: str = "var/lib/dpkg/status") -> list[Dependency]:
    out, seen = [], set()
    for stanza in re.split(r"\n\s*\n", content):
        fields: dict[str, str] = {}
        for line in stanza.splitlines():
            if line[:1] in (" ", "\t") or ":" not in line:
                continue
            k, _, v = line.partition(":")
            fields[k.strip()] = v.strip()
        status = fields.get("Status")
        if not fields.get("Package") or (status and not status.endswith(" installed")):
            continue
        name, version = fields["Package"], fields.get("Version")
        src = re.match(r"^(\S+)(?:\s+\(([^)]+)\))?", fields.get("Source", ""))
        if src:
            name = src.group(1)
            version = src.group(2) or version
        if version and (name, version) not in seen:
            seen.add((name, version))
            out.append(Dependency(name, version, "os:deb", direct=True, source=source))
    return out


def parse_apk_installed(content: str, source: str = "lib/apk/db/installed") -> list[Dependency]:
    out, seen = [], set()
    for stanza in re.split(r"\n\s*\n", content):
        fields: dict[str, str] = {}
        for line in stanza.splitlines():
            if len(line) > 2 and line[1] == ":":
                fields.setdefault(line[0], line[2:].strip())
        name, version = fields.get("o") or fields.get("P"), fields.get("V")
        if name and version and (name, version) not in seen:
            seen.add((name, version))
            out.append(Dependency(name, version, "os:apk", direct=True, source=source))
    return out


_RPM_TAGS = {1000: "name", 1001: "version", 1002: "release", 1003: "epoch", 1044: "sourcerpm"}


def _rpm_header(blob: bytes) -> dict[str, object]:
    """Decode the tags we need from an rpm header blob (index count, data size, entries, data)."""
    il, dl = struct.unpack(">ii", blob[:8])
    if not (0 < il < 100_000) or dl < 0:
        return {}
    start = 8 + 16 * il
    data = blob[start:start + dl]
    out: dict[str, object] = {}
    for k in range(il):
        tag, typ, off, _count = struct.unpack(">iiii", blob[8 + 16 * k: 24 + 16 * k])
        name = _RPM_TAGS.get(tag)
        if not name or off < 0 or off >= len(data):
            continue
        if typ in (6, 8, 9):  # STRING, STRING_ARRAY (first item), I18NSTRING
            end = data.find(b"\0", off)
            out[name] = data[off:end if end >= 0 else None].decode("utf-8", "replace")
        elif typ == 4 and off + 4 <= len(data):  # INT32
            out[name] = struct.unpack(">i", data[off:off + 4])[0]
    return out


def rpm_evr(epoch: object, version: str, release: str) -> str:
    evr = f"{version}-{release}" if release else version
    return f"{epoch}:{evr}" if epoch not in (None, "", 0, "0", "(none)") else evr


def rpm_source_name(sourcerpm: str | None, fallback: str) -> str:
    if not sourcerpm or sourcerpm == "(none)":
        return fallback
    base = re.sub(r"\.(?:no)?src\.rpm$", "", sourcerpm)
    parts = base.rsplit("-", 2)
    return parts[0] if len(parts) == 3 else fallback


def parse_rpmdb_sqlite(data: bytes, source: str = "var/lib/rpm/rpmdb.sqlite") -> list[Dependency]:
    if data[:16] == b"SQLite format 3\x00" and data[18:20] == b"\x02\x02":
        # WAL-mode database (the default for rpm): an in-memory copy must use the legacy journal format.
        data = data[:18] + b"\x01\x01" + data[20:]
    con = sqlite3.connect(":memory:")
    try:
        con.deserialize(data)
        rows = con.execute("SELECT blob FROM Packages").fetchall()
    finally:
        con.close()
    out, seen = [], set()
    for (blob,) in rows:
        h = _rpm_header(bytes(blob))
        name, version = h.get("name"), h.get("version")
        if not isinstance(name, str) or not isinstance(version, str) or name == "gpg-pubkey":
            continue
        evr = rpm_evr(h.get("epoch"), version, str(h.get("release") or ""))
        src = rpm_source_name(h.get("sourcerpm"), name)  # type: ignore[arg-type]
        if (src, evr) not in seen:
            seen.add((src, evr))
            out.append(Dependency(src, evr, "os:rpm", direct=True, source=source))
    return out


class UnsupportedDatabase(Exception):
    pass


def parse_rpm_bdb(data: bytes, source: str = "var/lib/rpm/Packages") -> list[Dependency]:
    raise UnsupportedDatabase("rpm_bdb")


def parse_inventory(content: str, source: str = "installed-packages.json") -> tuple[list[Dependency], int]:
    """{"supply_shield_inventory": 1, "packages": [{"purl": "pkg:...", "direct": true}, ...]}.

    Written by `supply-shield host-scan` and the container-image reader; usable by any tool.
    """
    from .sbom import purl_to_dependency

    data = json.loads(content)
    deps, unsupported = [], 0
    for p in data.get("packages") or []:
        dep = purl_to_dependency(p.get("purl", ""), bool(p.get("direct", True)), bool(p.get("dev", False)), source) \
            if isinstance(p, dict) else None
        if dep:
            deps.append(dep)
        else:
            unsupported += 1
    return deps, unsupported
