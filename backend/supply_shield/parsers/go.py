from __future__ import annotations

import re

from ..models import Dependency

_LINE = re.compile(r"^(?P<mod>\S+)\s+(?P<ver>v\S+)(?P<rest>.*)$")


def parse_go_mod(content: str, source: str = "go.mod") -> list[Dependency]:
    deps: list[Dependency] = []
    in_require = False
    for raw in content.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("go ") and not in_require:
            # The Go toolchain itself (standard library) is a supply-chain component too.
            ver = line.split()[1]
            if re.fullmatch(r"\d+\.\d+(\.\d+)?", ver):
                ver = ver if ver.count(".") == 2 else ver + ".0"
                deps.append(Dependency("stdlib", ver, "Go", direct=True, source=source))
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line.startswith(")"):
            in_require = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_require:
            continue
        m = _LINE.match(line)
        if not m:
            continue
        version = m.group("ver")[1:]  # OSV Go versions have no "v" prefix
        indirect = "// indirect" in m.group("rest")
        deps.append(Dependency(m.group("mod"), version, "Go", direct=not indirect, source=source))
    return deps


def parse_go_sum(content: str, source: str = "go.sum") -> list[Dependency]:
    """Every downloaded module (lines without the /go.mod suffix); highest version wins, as with MVS."""
    from ..risk import version_key

    best: dict[str, str] = {}
    for line in content.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[1].endswith("/go.mod") or not parts[1].startswith("v"):
            continue
        mod, ver = parts[0], parts[1][1:]
        if mod not in best or version_key(ver) > version_key(best[mod]):
            best[mod] = ver
    return [Dependency(m, v, "Go", direct=True, source=source) for m, v in best.items()]
