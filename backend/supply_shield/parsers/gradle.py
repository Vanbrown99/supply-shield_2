"""Gradle: build.gradle / build.gradle.kts, gradle.lockfile and version catalogs (libs.versions.toml)."""

from __future__ import annotations

import re
import tomllib

from ..models import Dependency

_CONF = (r"(?P<conf>\b(?:[a-zA-Z]*(?:[iI]mplementation|[aA]pi|[cC]ompileOnly|[rR]untimeOnly|[cC]ompile|"
         r"[aA]nnotationProcessor|[kK]apt|[kK]sp)|classpath))")
_STRING = re.compile(
    _CONF + r"""\s*\(?\s*(?:(?:platform|enforcedPlatform)\s*\(\s*)?["'](?P<g>[^"':\s$]+):(?P<a>[^"':\s]+)"""
    r"""(?::(?P<v>[^"'@:\s]+))?(?::[^"'@\s]*)?(?:@\w+)?["']""")
_MAP = re.compile(
    _CONF + r"""\s*\(?\s*group\s*[:=]\s*["'](?P<g>[^"']+)["']\s*,\s*name\s*[:=]\s*["'](?P<a>[^"']+)["']"""
    r"""(?:\s*,\s*version\s*[:=]\s*["'](?P<v>[^"']+)["'])?""")
_VAR = re.compile(r"""(?:extra\[\s*|set\(\s*)?["']?([A-Za-z_][\w.]*)["']?\s*\]?\s*(?:=|,)\s*["']([^"'$\s]+)["']""")
_REF = re.compile(r"\$\{?(?:[\w]+\.)*([A-Za-z_]\w*)\}?")

CONFIGURATION_PATTERN = _CONF


def _version(raw: str | None, variables: dict[str, str]) -> tuple[str | None, bool]:
    if not raw:
        return None, False
    v = _REF.sub(lambda m: variables.get(m.group(1), m.group(0)), raw)
    if "$" in v or "+" in v or v.startswith(("[", "(", "latest.")):
        low = re.search(r"\d[\w.-]*", v) if "$" not in v else None
        return (low.group(0).rstrip(".") if low else None), False
    return v, True


def parse_gradle(content: str, source: str = "build.gradle") -> list[Dependency]:
    variables = {m.group(1).split(".")[-1]: m.group(2) for m in _VAR.finditer(content)}
    deps: list[Dependency] = []
    for rx in (_STRING, _MAP):
        for m in rx.finditer(content):
            version, pinned = _version(m.group("v"), variables)
            dev = m.group("conf").lower().startswith(("test", "androidtest"))
            deps.append(Dependency(f"{m.group('g')}:{m.group('a')}", version, "Maven", direct=True, dev=dev,
                                   source=source, pinned=pinned))
    return deps


def parse_gradle_lockfile(content: str, source: str = "gradle.lockfile") -> list[Dependency]:
    deps = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        coord, _, confs = line.partition("=")
        parts = coord.split(":")
        if len(parts) < 3:
            continue
        names = [c.strip().lower() for c in confs.split(",") if c.strip()]
        dev = bool(names) and all(c.startswith("test") for c in names)
        deps.append(Dependency(f"{parts[0]}:{parts[1]}", parts[2], "Maven", direct=True, dev=dev, source=source))
    return deps


def parse_version_catalog(content: str, source: str = "libs.versions.toml") -> list[Dependency]:
    data = tomllib.loads(content)
    versions = {k: v for k, v in (data.get("versions") or {}).items() if isinstance(v, str)}
    deps = []
    for spec in (data.get("libraries") or {}).values():
        version = None
        if isinstance(spec, str):
            parts = spec.split(":")
            if len(parts) < 2:
                continue
            module, version = f"{parts[0]}:{parts[1]}", parts[2] if len(parts) > 2 else None
        elif isinstance(spec, dict):
            module = spec.get("module") or (f"{spec['group']}:{spec['name']}" if "group" in spec and "name" in spec
                                            else None)
            v = spec.get("version")
            if isinstance(v, dict):
                v = versions.get(v.get("ref", "")) or v.get("strictly") or v.get("require") or v.get("prefer")
            elif v is None and "version.ref" in spec:
                v = versions.get(spec["version.ref"])
            version = v if isinstance(v, str) else None
        else:
            continue
        if not module:
            continue
        pinned = bool(version) and not re.search(r"[\[\(+,]", version)
        deps.append(Dependency(module, version if pinned else None, "Maven", direct=True, source=source,
                               pinned=pinned))
    return deps
