"""Import of existing SBOMs: CycloneDX JSON and SPDX 2.x JSON. Components are mapped through their PURL."""

from __future__ import annotations

import json
from urllib.parse import unquote

from ..models import Dependency, normalize_name

PURL_TYPES = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "crates.io",
              "composer": "Packagist", "gem": "RubyGems", "nuget": "NuGet"}


def parse_purl(purl: str) -> tuple[str, str, str, str | None] | None:
    """pkg:type/namespace/name@version?qualifiers#subpath -> (type, namespace, name, version)."""
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    rest = purl[4:].split("#", 1)[0].split("?", 1)[0].lstrip("/")
    typ, _, path = rest.partition("/")
    version = None
    at = path.rfind("@")
    if at > path.rfind("/"):  # the version separator comes after the last path segment
        path, version = path[:at], unquote(path[at + 1:]) or None
    segs = [unquote(s) for s in path.split("/") if s]
    if not typ or not segs:
        return None
    return typ.lower(), "/".join(segs[:-1]), segs[-1], version


def purl_qualifiers(purl: str) -> dict[str, str]:
    if not isinstance(purl, str) or "?" not in purl:
        return {}
    query = purl.split("#", 1)[0].split("?", 1)[1]
    out = {}
    for pair in query.split("&"):
        k, _, v = pair.partition("=")
        if k:
            out[k.lower()] = unquote(v)
    return out


def _os_dependency(typ: str, ns: str, name: str, version: str | None, q: dict[str, str],
                   direct: bool, dev: bool, source: str) -> Dependency | None:
    from ..osdist import os_ecosystem, os_ecosystem_from_distro
    from .ospkg import rpm_source_name

    eco = os_ecosystem_from_distro(q["distro"]) if q.get("distro") else os_ecosystem(ns)
    if not eco or not version:
        return None
    upstream = q.get("upstream", "")
    if typ == "rpm":
        if q.get("epoch") and ":" not in version:
            version = f"{q['epoch']}:{version}"
        name = rpm_source_name(upstream, name) if upstream else name
    elif upstream:  # deb/apk: "openssl" or "openssl@3.0.9-1"
        up_name, _, up_version = upstream.partition("@")
        name, version = up_name or name, up_version or version
    return Dependency(name, version, eco, direct=direct, dev=dev, source=source)


def purl_to_dependency(purl: str, direct: bool, dev: bool, source: str) -> Dependency | None:
    parsed = parse_purl(purl)
    if not parsed:
        return None
    typ, ns, name, version = parsed
    if typ in ("deb", "apk", "rpm"):
        return _os_dependency(typ, ns, name, version, purl_qualifiers(purl), direct, dev, source)
    if typ not in PURL_TYPES:
        return None
    eco = PURL_TYPES[typ]
    if eco == "Maven":
        if not ns:
            return None
        full = f"{ns}:{name}"
    elif eco in ("npm", "Go", "Packagist"):
        full = f"{ns}/{name}" if ns else name
    elif eco == "PyPI":
        full = normalize_name(eco, name)
    else:
        full = name
    if eco == "Go" and version and version.startswith("v"):
        version = version[1:]
    return Dependency(full, version, eco, direct=direct, dev=dev, source=source, pinned=version is not None)


def parse_cyclonedx(content: str, source: str = "bom.json") -> tuple[list[Dependency], int]:
    data = json.loads(content)
    components: list[dict] = []

    def walk(items: object) -> None:
        for c in items if isinstance(items, list) else []:
            if isinstance(c, dict):
                components.append(c)
                walk(c.get("components"))

    walk(data.get("components"))
    root = ((data.get("metadata") or {}).get("component") or {}).get("bom-ref")
    direct_refs = None
    for d in data.get("dependencies") or []:
        if root and d.get("ref") == root:
            direct_refs = set(d.get("dependsOn") or [])

    deps, unsupported = [], 0
    for c in components:
        if c.get("type") in ("file", "operating-system", "device", "firmware", "data"):
            continue
        props = {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}
        if "supply-shield:direct" in props:
            direct = props["supply-shield:direct"] == "true"
        elif direct_refs is not None:
            direct = c.get("bom-ref") in direct_refs or c.get("purl") in direct_refs
        else:
            direct = True
        dep = purl_to_dependency(c.get("purl", ""), direct, c.get("scope") in ("optional", "excluded"), source)
        if dep:
            deps.append(dep)
        else:
            unsupported += 1
    return deps, unsupported


def parse_spdx(content: str, source: str = "sbom.spdx.json") -> tuple[list[Dependency], int]:
    data = json.loads(content)
    rels = [r for r in data.get("relationships") or [] if isinstance(r, dict)]
    roots = set(data.get("documentDescribes") or [])
    roots |= {r.get("relatedSpdxElement") for r in rels
              if r.get("spdxElementId") == "SPDXRef-DOCUMENT" and r.get("relationshipType") == "DESCRIBES"}
    direct_ids, dev_ids, linked = set(), set(), False
    for r in rels:
        kind, a, b = r.get("relationshipType"), r.get("spdxElementId"), r.get("relatedSpdxElement")
        if kind in ("DEPENDS_ON", "CONTAINS") and a in roots:
            direct_ids.add(b)
            linked = True
        elif kind in ("DEPENDENCY_OF", "CONTAINED_BY", "DEV_DEPENDENCY_OF", "TEST_DEPENDENCY_OF") and b in roots:
            direct_ids.add(a)
            linked = True
        if kind in ("DEV_DEPENDENCY_OF", "TEST_DEPENDENCY_OF"):
            dev_ids.add(a)

    deps, unsupported = [], 0
    for p in data.get("packages") or []:
        pid = p.get("SPDXID")
        if pid in roots:
            continue
        purls = [ref.get("referenceLocator") for ref in p.get("externalRefs") or []
                 if ref.get("referenceType") == "purl"]
        dep = purl_to_dependency(purls[0], (pid in direct_ids) if linked else True, pid in dev_ids, source) \
            if purls else None
        if dep:
            deps.append(dep)
        else:
            unsupported += 1
    return deps, unsupported
