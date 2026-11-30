from __future__ import annotations

import json
import re

from ..models import Dependency

_EXACT = re.compile(r"^v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$")
_LOOSE = re.compile(r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)")


def parse_package_lock(content: str, source: str = "package-lock.json") -> list[Dependency]:
    data = json.loads(content)
    deps: list[Dependency] = []
    packages = data.get("packages")
    if packages:  # lockfileVersion 2 / 3
        root = packages.get("", {})
        root_names = set()
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            root_names |= set(root.get(section) or {})
        for path, info in packages.items():
            if not path or info.get("link"):
                continue
            name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
            version = info.get("version")
            if not version:
                continue
            top_level = path.count("node_modules/") == 1
            direct = top_level and (name in root_names if root_names else True)
            deps.append(Dependency(name, version, "npm", direct=direct,
                                   dev=bool(info.get("dev") or info.get("devOptional")), source=source))
        return deps

    def walk(tree: dict, depth: int) -> None:  # lockfileVersion 1
        for name, info in (tree or {}).items():
            if info.get("version"):
                deps.append(Dependency(name, info["version"], "npm", direct=depth == 0,
                                       dev=bool(info.get("dev")), source=source))
            walk(info.get("dependencies", {}), depth + 1)

    walk(data.get("dependencies", {}), 0)
    return deps


def parse_package_json(content: str, source: str = "package.json") -> list[Dependency]:
    data = json.loads(content)
    deps: list[Dependency] = []
    for section, dev in (("dependencies", False), ("optionalDependencies", False),
                         ("peerDependencies", False), ("devDependencies", True)):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec).strip()
            exact = _EXACT.match(spec.lstrip("="))
            if exact:
                deps.append(Dependency(name, exact.group(1), "npm", True, dev, source, pinned=True))
                continue
            loose = _LOOSE.search(spec)
            # A range like ^1.2.3 is resolved to its lower bound as a best-effort approximation.
            deps.append(Dependency(name, loose.group(1) if loose else None, "npm", True, dev, source, pinned=False))
    return deps


def _spec_name(spec: str) -> str:
    spec = spec.strip().strip("\"'")
    at = spec.find("@", 1)
    return spec[:at] if at > 0 else spec


def parse_yarn_lock(content: str, source: str = "yarn.lock") -> list[Dependency]:
    """yarn.lock v1 and Berry (v2+). Direct/dev flags come from a sibling package.json."""
    deps: list[Dependency] = []
    seen: set[tuple[str, str]] = set()
    header: str | None = None
    version: str | None = None
    resolution = ""

    def flush() -> None:
        if not header or not version:
            return
        if any(p in resolution for p in ("@workspace:", "@link:", "@portal:", "@file:")):
            return
        name = _spec_name(header.split(",")[0])
        ver = version.strip().strip("\"'")
        if name and re.match(r"\d", ver) and (name, ver) not in seen:
            seen.add((name, ver))
            deps.append(Dependency(name, ver, "npm", direct=True, source=source))

    for raw in content.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            flush()
            header = raw.rstrip().rstrip(":")
            version, resolution = None, ""
            if header.startswith("__metadata"):
                header = None
            continue
        if header is None or raw.startswith("    "):
            continue
        m = re.match(r'^\s+(version|resolution):?\s+"?([^"]+?)"?\s*$', raw)
        if m:
            if m.group(1) == "version":
                version = m.group(2)
            else:
                resolution = m.group(2)
    flush()
    return deps


_YAML_KEY = re.compile(
    r"""^(?P<indent>\s*)(?:'(?P<sq>[^']*)'|"(?P<dq>[^"]*)"|(?P<key>[^\s'"#-][^:#]*?))\s*:(?:\s+(?P<val>.*))?$""")
_PNPM_SECTIONS = {"dependencies": False, "optionalDependencies": False, "devDependencies": True}


def _pnpm_key(key: str, major: int) -> tuple[str, str]:
    key = key.strip().lstrip("/")
    if major < 6:  # v5: /name/version_peer
        name, _, ver = key.rpartition("/")
        return name, ver.split("_")[0]
    key = re.sub(r"\(.*\)$", "", key)  # v6+: name@version(peer@x)
    at = key.rfind("@")
    return (key[:at], key[at + 1:]) if at > 0 else ("", "")


def parse_pnpm_lock(content: str, source: str = "pnpm-lock.yaml") -> list[Dependency]:
    """pnpm-lock.yaml v5, v6 and v9 (minimal YAML reader: only the keys we need)."""
    major = 6
    stack: list[tuple[int, str]] = []
    packages: dict[str, bool] = {}
    direct: dict[str, bool] = {}  # name -> dev-only

    def mark(name: str, dev: bool) -> None:
        direct[name] = (direct[name] and dev) if name in direct else dev

    for raw in content.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        m = _YAML_KEY.match(raw)
        if not m:
            continue
        indent = len(m.group("indent"))
        key = next(g for g in (m.group("sq"), m.group("dq"), m.group("key")) if g is not None)
        val = (m.group("val") or "").strip()
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, key))
        path = [k for _, k in stack]
        if path == ["lockfileVersion"]:
            mv = re.match(r"['\"]?(\d+)", val)
            major = int(mv.group(1)) if mv else 6
        elif len(path) == 2 and path[0] == "packages":
            packages.setdefault(key, False)
        elif len(path) == 3 and path[0] == "packages" and key == "dev":
            packages[path[1]] = val == "true"
        elif len(path) == 2 and path[0] in _PNPM_SECTIONS:
            mark(key, _PNPM_SECTIONS[path[0]])
        elif len(path) == 4 and path[0] == "importers" and path[2] in _PNPM_SECTIONS:
            mark(key, _PNPM_SECTIONS[path[2]])

    deps, seen = [], set()
    for key, dev in packages.items():
        name, ver = _pnpm_key(key, major)
        if not name or not re.match(r"\d", ver) or (name, ver) in seen:
            continue
        seen.add((name, ver))
        deps.append(Dependency(name, ver, "npm", direct=(name in direct) if direct else True,
                               dev=dev or direct.get(name, False), source=source))
    return deps
