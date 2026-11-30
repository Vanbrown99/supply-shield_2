"""Operating-system identification and version ordering (dpkg, rpm, apk)."""

from __future__ import annotations

import functools
import re
from typing import Callable

# os-release ID -> OSV ecosystem builder (verified against api.osv.dev; Oracle Linux is not in OSV).
_DEB = ("Debian", "Ubuntu")
_APK = ("Alpine", "Wolfi", "Chainguard")
_RPM = ("Rocky Linux", "AlmaLinux", "Red Hat", "openSUSE", "SUSE", "Azure Linux")
OS_PREFIXES = _DEB + _APK + _RPM


def parse_os_release(text: str) -> dict[str, str]:
    info = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line and not line.startswith("#"):
            k, _, v = line.partition("=")
            info[k.strip()] = v.strip().strip("\"'")
    return info


def os_ecosystem(os_id: str, version_id: str = "") -> str | None:
    """OSV ecosystem for an os-release ID/VERSION_ID pair, or None if OSV does not cover it."""
    os_id = (os_id or "").lower()
    parts = (version_id or "").split(".")
    major = parts[0] if parts and parts[0].isdigit() else ""
    minor = parts[1] if len(parts) > 1 and parts[1].isdigit() else ""
    if os_id == "debian" and major:
        return f"Debian:{major}"
    if os_id == "ubuntu" and major and minor:
        return f"Ubuntu:{major}.{minor}"
    if os_id == "alpine" and major and minor:
        return f"Alpine:v{major}.{minor}"
    if os_id == "rocky" and major:
        return f"Rocky Linux:{major}"
    if os_id == "almalinux" and major:
        return f"AlmaLinux:{major}"
    if os_id == "rhel":
        return "Red Hat"
    if os_id == "opensuse-leap" and major and minor:
        return f"openSUSE:Leap {major}.{minor}"
    if os_id == "sles" and major:
        return f"SUSE:Linux Enterprise Server {major}" + (f" SP{minor}" if minor and minor != "0" else "")
    if os_id == "wolfi":
        return "Wolfi"
    if os_id == "chainguard":
        return "Chainguard"
    if os_id == "azurelinux" and major:
        return f"Azure Linux:{major}"
    return None


def os_ecosystem_from_distro(distro: str) -> str | None:
    """PURL `distro` qualifier ("debian-12", "rhel-9.2", "opensuse-leap-15.5") -> OSV ecosystem."""
    m = re.match(r"^(.*?)-(\d[\w.]*)$", distro or "")
    if m:
        return os_ecosystem(m.group(1), m.group(2))
    return os_ecosystem(distro or "")


def is_os_ecosystem(ecosystem: str) -> bool:
    return ecosystem.split(":", 1)[0] in OS_PREFIXES


def family(ecosystem: str) -> str | None:
    prefix = ecosystem.split(":", 1)[0]
    if prefix in _DEB:
        return "deb"
    if prefix in _APK:
        return "apk"
    if prefix in _RPM:
        return "rpm"
    return None

# ------------------------------------------------------------------ dpkg version ordering (also used for apk)


def _order(c: str) -> int:
    if c == "~":
        return -1
    if not c or c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first_diff = 0
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _deb_split(v: str) -> tuple[int, str, str]:
    epoch, upstream_rev = (v.split(":", 1) if ":" in v else ("0", v))
    upstream, _, revision = upstream_rev.rpartition("-") if "-" in upstream_rev else (upstream_rev, "", "")
    return (int(epoch) if epoch.isdigit() else 0), upstream, revision


def deb_compare(a: str, b: str) -> int:
    ea, ua, ra = _deb_split(a)
    eb, ub, rb = _deb_split(b)
    if ea != eb:
        return ea - eb
    return _verrevcmp(ua, ub) or _verrevcmp(ra, rb)

# ------------------------------------------------------------------ rpm version ordering (rpmvercmp)


def _rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not a[i].isalnum() and a[i] not in "~^":
            i += 1
        while j < len(b) and not b[j].isalnum() and b[j] not in "~^":
            j += 1
        at, bt = (a[i] if i < len(a) else ""), (b[j] if j < len(b) else "")
        if at == "~" or bt == "~":
            if at != "~":
                return 1
            if bt != "~":
                return -1
            i, j = i + 1, j + 1
            continue
        if at == "^" or bt == "^":
            if not at:
                return -1
            if not bt:
                return 1
            if at != "^":
                return 1
            if bt != "^":
                return -1
            i, j = i + 1, j + 1
            continue
        if not at or not bt:
            break
        isnum = at.isdigit()
        si, sj = i, j
        pred: Callable[[str], bool] = str.isdigit if isnum else str.isalpha
        while i < len(a) and pred(a[i]):
            i += 1
        while j < len(b) and pred(b[j]):
            j += 1
        sa, sb = a[si:i], b[sj:j]
        if not sb:
            return 1 if isnum else -1  # numeric segments are newer than alphabetic ones
        if isnum:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return 1 if sa > sb else -1
    if i >= len(a) and j >= len(b):
        return 0
    return 1 if i < len(a) else -1


def _rpm_split(v: str) -> tuple[int, str, str]:
    epoch, vr = (v.split(":", 1) if ":" in v else ("0", v))
    version, _, release = vr.rpartition("-") if "-" in vr else (vr, "", "")
    return (int(epoch) if epoch.isdigit() else 0), version, release


def rpm_compare(a: str, b: str) -> int:
    ea, va, ra = _rpm_split(a)
    eb, vb, rb = _rpm_split(b)
    if ea != eb:
        return 1 if ea > eb else -1
    return _rpmvercmp(va, vb) or _rpmvercmp(ra, rb)


def sort_key(ecosystem: str) -> Callable[[str], object]:
    """Key function ordering versions the way the ecosystem's package manager does."""
    fam = family(ecosystem)
    if fam in ("deb", "apk"):
        return functools.cmp_to_key(deb_compare)
    if fam == "rpm":
        return functools.cmp_to_key(rpm_compare)
    from .risk import version_key
    return version_key
