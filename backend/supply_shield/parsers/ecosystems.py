"""Rust (crates.io), PHP (Packagist), Ruby (RubyGems) and .NET (NuGet)."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET

from ..models import Dependency

# ------------------------------------------------------------------ Rust


def parse_cargo_lock(content: str, source: str = "Cargo.lock") -> list[Dependency]:
    pkgs = tomllib.loads(content).get("package", [])
    roots = [p for p in pkgs if not p.get("source")]  # workspace members
    direct = {d.split()[0] for r in roots for d in r.get("dependencies", [])}
    return [Dependency(p["name"], p["version"], "crates.io", direct=(p["name"] in direct) if roots else True,
                       source=source)
            for p in pkgs if p.get("source") and p.get("version")]


def parse_cargo_toml(content: str, source: str = "Cargo.toml") -> list[Dependency]:
    """Names only: used to flag dev-dependencies of the matching Cargo.lock."""
    data = tomllib.loads(content)
    out: list[Dependency] = []

    def add(table: object, dev: bool) -> None:
        for name, spec in (table or {}).items() if isinstance(table, dict) else []:
            if isinstance(spec, dict):
                name = spec.get("package", name)
            out.append(Dependency(name, None, "crates.io", direct=True, dev=dev, source=source, pinned=False))

    add(data.get("dependencies"), False)
    add(data.get("build-dependencies"), False)  # build scripts run code: not "dev"
    add(data.get("dev-dependencies"), True)
    for target in (data.get("target") or {}).values():
        add(target.get("dependencies"), False)
        add(target.get("dev-dependencies"), True)
    add((data.get("workspace") or {}).get("dependencies"), False)
    return out

# ------------------------------------------------------------------ PHP


def _composer_version(v: object) -> str | None:
    v = str(v or "").lstrip("vV")
    return v if re.match(r"\d", v) else None


def parse_composer_lock(content: str, source: str = "composer.lock") -> list[Dependency]:
    data = json.loads(content)
    out = []
    for section, dev in (("packages", False), ("packages-dev", True)):
        for p in data.get(section) or []:
            if p.get("name"):
                v = _composer_version(p.get("version"))
                out.append(Dependency(p["name"].lower(), v, "Packagist", direct=True, dev=dev, source=source,
                                      pinned=v is not None))
    return out


def parse_composer_json(content: str, source: str = "composer.json") -> list[Dependency]:
    data = json.loads(content)
    return [Dependency(name.lower(), None, "Packagist", direct=True, dev=dev, source=source, pinned=False)
            for section, dev in (("require", False), ("require-dev", True))
            for name in (data.get(section) or {}) if "/" in name]  # skips php, ext-*, lib-*

# ------------------------------------------------------------------ Ruby

_PLATFORM = re.compile(r"-(?:x86|x64|x86_64|i386|i686|arm|arm64|aarch64|java|jruby|mingw|mswin|universal|"
                       r"darwin|linux|musl)[\w.-]*$")
_DEV_GROUPS = {"development", "test"}


def parse_gemfile_lock(content: str, source: str = "Gemfile.lock") -> list[Dependency]:
    specs: list[tuple[str, str]] = []
    direct: set[str] = set()
    section, in_specs = None, False
    for raw in content.splitlines():
        if not raw.strip():
            in_specs = False
            continue
        if not raw[0].isspace():
            section, in_specs = raw.strip(), False
            continue
        if section in ("GEM", "GIT") and raw.strip() == "specs:":
            in_specs = True
        elif in_specs:
            m = re.match(r"^ {4}([^\s(]+) \(([^)]+)\)\s*$", raw)
            if m:
                specs.append((m.group(1), _PLATFORM.sub("", m.group(2))))
        elif section == "DEPENDENCIES" and re.match(r"^ {2}\S", raw):
            direct.add(raw.split()[0].rstrip("!"))
    seen, out = set(), []
    for name, ver in specs:
        if (name, ver) not in seen:
            seen.add((name, ver))
            out.append(Dependency(name, ver, "RubyGems", direct=(name in direct) if direct else True, source=source))
    return out


def parse_gemfile(content: str, source: str = "Gemfile") -> list[Dependency]:
    """Names only: used to flag development/test gems of the matching Gemfile.lock."""
    out: list[Dependency] = []
    stack: list[bool] = []
    for raw in content.splitlines():
        line = raw.split("#", 1)[0].strip()
        if re.search(r"\bdo(\s*\|[^|]*\|)?$", line):
            g = re.match(r"^group\s+(.+?)\s+do\b", line)
            if g:
                names = {a or b for a, b in re.findall(r":(\w+)|['\"](\w+)['\"]", g.group(1))}
                stack.append(bool(names) and names <= _DEV_GROUPS)
            else:
                stack.append(stack[-1] if stack else False)
            continue
        if line == "end":
            if stack:
                stack.pop()
            continue
        m = re.match(r"""^gem\s+['"]([^'"]+)['"]""", line)
        if m:
            dev = (stack[-1] if stack else False) or bool(
                re.search(r"groups?\s*(?::|=>)\s*\[?\s*:(?:development|test)\b", line))
            out.append(Dependency(m.group(1), None, "RubyGems", direct=True, dev=dev, source=source, pinned=False))
    return out

# ------------------------------------------------------------------ .NET

_TEST_SDKS = {"microsoft.net.test.sdk", "xunit", "nunit", "mstest.testframework", "mstest"}


def _local(tag: object) -> str:
    return tag.split("}", 1)[-1] if isinstance(tag, str) else ""


def parse_nuget_lock(content: str, source: str = "packages.lock.json") -> list[Dependency]:
    data = json.loads(content)
    out = []
    for packages in (data.get("dependencies") or {}).values():
        for name, info in (packages or {}).items():
            if info.get("type") == "Project" or not info.get("resolved"):
                continue
            out.append(Dependency(name, info["resolved"], "NuGet", direct=info.get("type") == "Direct", source=source))
    return out


def _nuget_version(raw: str | None, props: dict[str, str]) -> tuple[str | None, bool]:
    if not raw:
        return None, False
    v = re.sub(r"\$\(([^)]+)\)", lambda m: props.get(m.group(1), m.group(0)), raw.strip())
    if "$(" in v:
        return None, False
    exact = re.fullmatch(r"\[\s*([^,\]\s]+)\s*\]", v)
    if exact:
        return exact.group(1), True
    if re.search(r"[\[\(,*]", v):
        low = re.search(r"\d[\w.-]*", v)
        return (low.group(0) if low else None), False
    return v, True


def parse_msbuild(content: str, source: str = "project.csproj") -> list[Dependency]:
    """*.csproj / *.fsproj / *.vbproj and Directory.Packages.props (central package management)."""
    root = ET.fromstring(content)
    props = {_local(p.tag): (p.text or "").strip()
             for pg in root.iter() if _local(pg.tag) == "PropertyGroup" for p in pg}
    refs = []
    for el in root.iter():
        if _local(el.tag) not in ("PackageReference", "PackageVersion", "GlobalPackageReference"):
            continue
        name = el.get("Include") or el.get("Update")
        if not name:
            continue
        child = {_local(c.tag): (c.text or "").strip() for c in el}
        version, pinned = _nuget_version(el.get("Version") or child.get("Version") or el.get("VersionOverride"), props)
        private = (el.get("PrivateAssets") or child.get("PrivateAssets") or "").lower() == "all"
        refs.append((name, version, pinned, private))
    is_test = props.get("IsTestProject", "").lower() == "true" or any(r[0].lower() in _TEST_SDKS for r in refs)
    return [Dependency(n, v, "NuGet", direct=True, dev=is_test or private, source=source, pinned=p)
            for n, v, p, private in refs]


def parse_packages_config(content: str, source: str = "packages.config") -> list[Dependency]:
    root = ET.fromstring(content)
    return [Dependency(p.get("id"), p.get("version"), "NuGet", direct=True,
                       dev=(p.get("developmentDependency") or "").lower() == "true", source=source)
            for p in root.iter() if _local(p.tag) == "package" and p.get("id") and p.get("version")]
