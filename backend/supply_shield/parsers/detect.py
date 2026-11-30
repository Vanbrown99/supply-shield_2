"""Content sniffing: recognize a dependency file whatever its name (deps.txt, lock.json, bom-v2.json...)."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET

from .gradle import CONFIGURATION_PATTERN

# Extensions worth reading to sniff when the file name itself is not recognized.
SNIFF_EXTS = {".json", ".txt", ".in", ".lock", ".toml", ".yaml", ".yml", ".xml", ".mod", ".sum", ".gradle",
              ".kts", ".props", ".config", ".pip", ".locked", ".lockfile", ".cdx", ".spdx", ""}

_REQ = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*"
    r"(?P<op>(?:==|>=|<=|~=|!=|===|>|<)\s*[\w.*+!-]+(?:\s*,\s*(?:==|>=|<=|~=|!=|>|<)\s*[\w.*+!-]+)*)?"
    r"\s*(?:;.*)?(?:\s+--hash=\S+)*\s*(?:#.*)?$")
_GO_SUM = re.compile(r"^\S+ v\S+ h1:\S+$")
_GRADLE_LOCK = re.compile(r"^[\w.-]+:[\w.-]+:[\w.+-]+=[\w,]*$")


def _local(tag: object) -> str:
    return tag.split("}", 1)[-1] if isinstance(tag, str) else ""


def _sniff_json(text: str) -> str | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    if "supply_shield_inventory" in data:
        return "inventory"
    if data.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if "spdxVersion" in data:
        return "spdx"
    if "lockfileVersion" in data and ("packages" in data or "dependencies" in data):
        return "npm-lock"
    if "_meta" in data and ("default" in data or "develop" in data):
        return "pipfile-lock"
    if "content-hash" in data and isinstance(data.get("packages"), list):
        return "composer-lock"
    deps = data.get("dependencies")
    if isinstance(deps, dict) and deps and all(isinstance(v, dict) for v in deps.values()) and any(
            isinstance(x, dict) and "resolved" in x for v in deps.values() for x in v.values()):
        return "nuget-lock"
    if isinstance(data.get("require"), dict) and any("/" in k for k in data["require"]):
        return "composer-json"
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        v = data.get(key)
        if isinstance(v, dict) and v and all(isinstance(x, str) for x in v.values()):
            return "package-json"
    return None


def _sniff_xml(text: str) -> str | None:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    tag = _local(root.tag)
    tags = {_local(e.tag) for e in root.iter()}
    if tag == "project" and tags & {"modelVersion", "dependencies", "dependencyManagement"}:
        return "pom"
    if tag == "Project" and "PackageReference" in tags:
        return "msbuild"
    if tag == "Project" and "PackageVersion" in tags:
        return "msbuild"
    if tag == "packages" and any(_local(e.tag) == "package" and e.get("id") for e in root.iter()):
        return "packages-config"
    return None


def _sniff_toml(text: str) -> str | None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None
    pkgs = data.get("package")
    if isinstance(pkgs, list) and pkgs:
        meta = data.get("metadata") or {}
        if isinstance(meta, dict) and ("content-hash" in meta or "lock-version" in meta):
            return "poetry-lock"
        if "requires-python" in data or any(isinstance(p.get("source"), dict) for p in pkgs):
            return "uv-lock"
        if any(str(p.get("source", "")).startswith(("registry+", "git+")) or "checksum" in p for p in pkgs):
            return "cargo-lock"
    if isinstance(data.get("project"), dict) or "poetry" in (data.get("tool") or {}):
        return "pyproject"
    if isinstance(data.get("package"), dict) and ("dependencies" in data or "dev-dependencies" in data):
        return "cargo-toml"
    if isinstance(data.get("libraries"), dict):
        return "gradle-catalog"
    return None


def _majority(lines: list[str], rx: re.Pattern, ratio: float = 0.9) -> bool:
    return bool(lines) and sum(bool(rx.match(line)) for line in lines) >= ratio * len(lines)


def _sniff_text(text: str) -> str | None:
    head = text[:2000]
    if re.match(r"Package: \S+", text) and re.search(r"^Version: \S", text, re.M):
        return "dpkg-status"
    if re.match(r"C:Q", text) or (re.search(r"^P:\S", head, re.M) and re.search(r"^V:\S", head, re.M)
                                  and re.search(r"^[oA]:\S", head, re.M)):
        return "apk-installed"
    if re.search(r"^ID=\S", head, re.M) and re.search(r"^(NAME|PRETTY_NAME|VERSION_ID)=", head, re.M):
        return "os-release"
    if head.startswith("# yarn lockfile") or (re.search(r"^__metadata:", head, re.M)
                                              and re.search(r"^\s+version: ", text, re.M)):
        return "yarn-lock"
    if re.match(r"lockfileVersion:", text):
        return "pnpm-lock"
    if "Gradle generated file for dependency locking" in head:
        return "gradle-lock"
    if re.search(r"^module\s+\S+\s*$", text, re.M) and re.search(r"^(go\s+\d|require\b)", text, re.M):
        return "go-mod"
    if re.search(r"^GEM\s*$", text, re.M) and re.search(r"^ {2}specs:", text, re.M):
        return "gemfile-lock"
    if re.search(r"^\s*(\[\[package\]\]|\[(project|tool\.poetry|package|dependencies|versions|libraries)\])",
                 text, re.M):
        found = _sniff_toml(text)
        if found:
            return found
    if re.search(r"\bdependencies\s*\{", text) and re.search(CONFIGURATION_PATTERN + r"\s*\(?\s*['\"]", text):
        return "gradle"
    if re.search(r"""^\s*source\s+['"]https?://""", text, re.M) and re.search(r"""^\s*gem\s+['"]""", text, re.M):
        return "gemfile"
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith(("#", "//"))]
    if _majority(lines, _GO_SUM):
        return "go-sum"
    if _majority(lines, _GRADLE_LOCK):
        return "gradle-lock"
    reqs = [ln for ln in lines if not ln.startswith("-")]
    if reqs and _majority(reqs, _REQ) and sum(bool(_REQ.match(ln).group("op")) for ln in reqs
                                               if _REQ.match(ln)) >= max(1, len(reqs) / 2):
        return "requirements"
    return None


def sniff(text: str) -> str | None:
    """Return the format id of a dependency file recognized from its content, or None."""
    s = text.lstrip("\ufeff").lstrip()
    if not s:
        return None
    if s[0] in "{[":
        return _sniff_json(s)
    if s.startswith("<"):
        return _sniff_xml(s)
    return _sniff_text(s)
