"""Inventory of the machine Supply-Shield runs on (or of a mounted filesystem with --root).

Read-only: package databases and package metadata are read from disk; the only command ever run is
`rpm -qa` (a query) when rpm's database is in the old BerkeleyDB format.
"""

from __future__ import annotations

import glob
import json
import os
import platform
import shutil
import site
import subprocess
from pathlib import Path

from .models import make_purl, normalize_name
from .osdist import parse_os_release
from .parsers.ospkg import OS_RELEASE_PATHS, rpm_evr

PREFIX = "host/"
# Real (case-sensitive) locations of the OS package databases.
_OS_DBS = ("var/lib/dpkg/status", "lib/apk/db/installed", "var/lib/rpm/rpmdb.sqlite",
           "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/Packages")
_PY_SITE_GLOBS = ("usr/lib/python3*/site-packages", "usr/lib/python3*/dist-packages", "usr/lib/python3/dist-packages",
                  "usr/local/lib/python3*/site-packages", "usr/local/lib/python3*/dist-packages",
                  "usr/lib64/python3*/site-packages", "opt/*/lib/python3*/site-packages",
                  "opt/*/venv/lib/python3*/site-packages")
_NODE_GLOBS = ("usr/lib/node_modules", "usr/local/lib/node_modules")


def _python_packages(dirs: list[Path]) -> list[dict]:
    out = []
    for d in dirs:
        for meta in list(d.glob("*.dist-info/METADATA")) + list(d.glob("*.egg-info/PKG-INFO")):
            try:
                head = meta.read_text(encoding="utf-8", errors="replace").split("\n\n", 1)[0]
            except OSError:
                continue
            fields = dict(line.split(":", 1) for line in head.splitlines() if ":" in line and not line[0].isspace())
            name, version = fields.get("Name", "").strip(), fields.get("Version", "").strip()
            if name and version:
                out.append({"purl": make_purl("PyPI", normalize_name("PyPI", name), version), "where": str(d)})
    return out


def _node_packages(dirs: list[Path]) -> list[dict]:
    out = []
    for d in dirs:
        for pj in d.rglob("package.json"):
            rel = pj.relative_to(d).parts
            # node_modules/<pkg>/package.json or node_modules/@scope/<pkg>/package.json (any depth)
            if not (len(rel) == 2 or (len(rel) == 3 and rel[0].startswith("@")) or
                    (len(rel) >= 4 and rel[-3] == "node_modules") or
                    (len(rel) >= 5 and rel[-4] == "node_modules" and rel[-3].startswith("@"))):
                continue
            try:
                pkg = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and isinstance(pkg.get("version"), str):
                out.append({"purl": make_purl("npm", pkg["name"], pkg["version"]), "where": str(d)})
    return out


def _rpm_query(os_info: dict[str, str]) -> list[dict]:
    if not shutil.which("rpm"):
        return []
    try:
        res = subprocess.run(["rpm", "-qa", "--qf", r"%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{SOURCERPM}\n"],
                             capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    distro = f"{os_info.get('ID', '')}-{os_info.get('VERSION_ID', '')}"
    out = []
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 5 or parts[0] == "gpg-pubkey":
            continue
        name, epoch, version, release, srpm = parts
        evr = rpm_evr(epoch if epoch != "0" else None, version, release)
        out.append({"purl": f"pkg:rpm/{os_info.get('ID', 'linux')}/{name}@{evr}?upstream={srpm}&distro={distro}"})
    return out


def collect_host(root: str | Path = "/", python: bool = True, node: bool = True) -> tuple[dict[str, str | bytes], list[str]]:
    """Return ({"host/<path>": content}, notes) for the OS packages and installed language packages."""
    root = Path(root)
    live = root.resolve() == Path("/").resolve() or (platform.system() == "Windows" and str(root) in ("/", "\\"))
    files: dict[str, str | bytes] = {}
    notes: list[str] = []
    for rel in OS_RELEASE_PATHS + _OS_DBS:
        p = root / rel
        if p.is_file():
            data = p.read_bytes()
            binary = rel.endswith((".sqlite", "Packages"))
            files[PREFIX + rel] = data if binary else data.decode("utf-8", "replace")
    for p in sorted((root / "var/lib/dpkg/status.d").glob("*")) if (root / "var/lib/dpkg/status.d").is_dir() else []:
        if p.is_file() and not p.name.endswith((".md5sums", ".list")):
            files[PREFIX + f"var/lib/dpkg/status.d/{p.name}"] = p.read_text(encoding="utf-8", errors="replace")

    os_text = next((files[PREFIX + r] for r in OS_RELEASE_PATHS if PREFIX + r in files), "")
    os_info = parse_os_release(os_text) if isinstance(os_text, str) else {}
    if not os_info:
        notes.append("no os-release found: OS packages cannot be identified"
                     + (" (Windows/macOS packages are not covered by OSV)" if platform.system() != "Linux" else ""))

    packages: list[dict] = []
    has_rpmdb = any(PREFIX + r in files for r in ("var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite"))
    if live and PREFIX + "var/lib/rpm/Packages" in files and not has_rpmdb:
        rpms = _rpm_query(os_info)
        if rpms:
            del files[PREFIX + "var/lib/rpm/Packages"]  # replaced by the query results
            packages += rpms

    if python:
        dirs = {Path(p) for g in _PY_SITE_GLOBS for p in glob.glob(str(root / g))}
        if live:
            dirs |= {Path(p) for p in site.getsitepackages() + [site.getusersitepackages()]}
        packages += _python_packages(sorted(d for d in dirs if d.is_dir()))
    if node:
        dirs = {Path(p) for g in _NODE_GLOBS for p in glob.glob(str(root / g))}
        if live and os.environ.get("APPDATA"):
            dirs.add(Path(os.environ["APPDATA"]) / "npm" / "node_modules")
        packages += _node_packages(sorted(d for d in dirs if d.is_dir()))

    if packages:
        unique = {p["purl"]: {"purl": p["purl"]} for p in packages}
        files[PREFIX + "installed-packages.json"] = json.dumps(
            {"supply_shield_inventory": 1, "source": "host", "packages": list(unique.values())})
    return files, notes
