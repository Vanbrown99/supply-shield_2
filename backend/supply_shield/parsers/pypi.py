from __future__ import annotations

import json
import re
import tomllib

from ..models import Dependency

_REQ = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>[^;#]*)"
)
_PIN = re.compile(r"^===?\s*([A-Za-z0-9._+!-]+)$")
_LOWER = re.compile(r"(?:>=|~=)\s*([A-Za-z0-9._+!-]+)")


def normalize_name(name: str) -> str:
    """PEP 503 normalization."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(content: str, source: str = "requirements.txt") -> list[Dependency]:
    deps: list[Dependency] = []
    lines: list[str] = []
    buf = ""
    for raw in content.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        lines.append(buf + line)
        buf = ""
    for line in lines:
        line = line.strip()
        if not line or line.startswith(("#", "-", "git+", "http://", "https://")) or "://" in line:
            continue
        m = _REQ.match(line)
        if not m:
            continue
        name = normalize_name(m.group("name"))
        spec = re.sub(r"\s+--hash=\S+", "", m.group("spec")).strip()
        pin = _PIN.match(spec)
        if pin:
            deps.append(Dependency(name, pin.group(1), "PyPI", source=source, pinned=True))
            continue
        lower = _LOWER.search(spec)
        deps.append(Dependency(name, lower.group(1) if lower else None, "PyPI", source=source, pinned=False))
    return deps


def parse_poetry_lock(content: str, source: str = "poetry.lock") -> list[Dependency]:
    data = tomllib.loads(content)
    deps = []
    for pkg in data.get("package", []):
        groups = pkg.get("groups") or [pkg.get("category", "main")]
        dev = all(g not in ("main",) for g in groups)
        # direct/transitive is refined from a sibling pyproject.toml when present
        deps.append(Dependency(normalize_name(pkg["name"]), pkg["version"], "PyPI",
                               direct=True, dev=dev, source=source))
    return deps


def parse_uv_lock(content: str, source: str = "uv.lock") -> list[Dependency]:
    data = tomllib.loads(content)
    deps = []
    for pkg in data.get("package", []):
        src = pkg.get("source") or {}
        if not pkg.get("version") or any(k in src for k in ("editable", "virtual", "directory", "path")):
            continue  # the project itself / local packages
        deps.append(Dependency(normalize_name(pkg["name"]), pkg["version"], "PyPI", direct=True, source=source))
    return deps


DEV_GROUPS = {"dev", "test", "tests", "testing", "lint", "docs", "doc", "typing", "develop", "development"}


def _poetry_spec(spec: object) -> tuple[str | None, bool] | None:
    if isinstance(spec, dict):
        if any(k in spec for k in ("path", "git", "url")):
            return None
        spec = spec.get("version", "*")
    if not isinstance(spec, str):
        return (None, False)
    exact = re.fullmatch(r"(?:==?)?\s*(\d[\w.!+-]*)", spec.strip())
    if exact:
        return exact.group(1), True
    low = re.search(r"(\d[\w.!+-]*)", spec)
    return (low.group(1) if low else None), False


def parse_pyproject(content: str, source: str = "pyproject.toml") -> list[Dependency]:
    """PEP 621 [project], PEP 735 [dependency-groups] and Poetry tables."""
    data = tomllib.loads(content)
    deps: list[Dependency] = []

    def add_reqs(reqs: object, dev: bool) -> None:
        for r in reqs if isinstance(reqs, list) else []:
            if isinstance(r, str):
                for d in parse_requirements(r, source):
                    d.dev = dev
                    deps.append(d)

    project = data.get("project") or {}
    add_reqs(project.get("dependencies"), False)
    for group, reqs in (project.get("optional-dependencies") or {}).items():
        add_reqs(reqs, group.lower() in DEV_GROUPS)
    for reqs in (data.get("dependency-groups") or {}).values():
        add_reqs(reqs, True)

    poetry = (data.get("tool") or {}).get("poetry") or {}

    def add_poetry(table: object, dev: bool) -> None:
        for name, spec in (table or {}).items() if isinstance(table, dict) else []:
            if name.lower() == "python":
                continue
            parsed = _poetry_spec(spec)
            if parsed is None:
                continue
            version, pinned = parsed
            deps.append(Dependency(normalize_name(name), version, "PyPI", direct=True, dev=dev,
                                   source=source, pinned=pinned))

    add_poetry(poetry.get("dependencies"), False)
    add_poetry(poetry.get("dev-dependencies"), True)
    for group, table in (poetry.get("group") or {}).items():
        add_poetry((table or {}).get("dependencies"), group != "main")
    return deps


def parse_pipfile_lock(content: str, source: str = "Pipfile.lock") -> list[Dependency]:
    data = json.loads(content)
    deps = []
    for section, dev in (("default", False), ("develop", True)):
        for name, info in (data.get(section) or {}).items():
            version = str(info.get("version", "")).lstrip("=") or None
            deps.append(Dependency(normalize_name(name), version, "PyPI", direct=True, dev=dev,
                                   source=source, pinned=version is not None))
    return deps
