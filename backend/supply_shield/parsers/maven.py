from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from ..models import Dependency

_PROP = re.compile(r"\$\{([^}]+)\}")


def _strip_ns(root: ET.Element) -> None:
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]


def parse_pom(content: str, source: str = "pom.xml") -> list[Dependency]:
    # defusedxml is not required: ElementTree in Python >= 3.7.1 does not expand external entities.
    root = ET.fromstring(content)
    _strip_ns(root)

    props: dict[str, str] = {}
    for key in ("version", "groupId", "artifactId"):
        val = root.findtext(key) or root.findtext(f"parent/{key}")
        if val:
            props[f"project.{key}"] = val.strip()
            props[f"pom.{key}"] = val.strip()
    properties = root.find("properties")
    for p in (list(properties) if properties is not None else []):
        if isinstance(p.tag, str) and p.text:
            props[p.tag] = p.text.strip()

    def resolve(value: str | None) -> str | None:
        if value is None:
            return None
        for _ in range(5):  # nested properties
            new = _PROP.sub(lambda m: props.get(m.group(1), m.group(0)), value)
            if new == value:
                break
            value = new
        return value.strip()

    managed: dict[str, str] = {}
    for dep in root.findall("dependencyManagement/dependencies/dependency"):
        g, a, v = (resolve(dep.findtext(k)) for k in ("groupId", "artifactId", "version"))
        if g and a and v:
            managed[f"{g}:{a}"] = v

    deps: list[Dependency] = []
    for dep in root.findall("dependencies/dependency") + root.findall("build/plugins/plugin"):
        g = resolve(dep.findtext("groupId")) or "org.apache.maven.plugins"
        a = resolve(dep.findtext("artifactId"))
        if not a:
            continue
        name = f"{g}:{a}"
        version = resolve(dep.findtext("version")) or managed.get(name)
        scope = (dep.findtext("scope") or "compile").strip()
        unresolved = version is None or "${" in version
        ranged = version is not None and version[:1] in "[("
        pinned = not (unresolved or ranged)
        deps.append(Dependency(name, version if pinned else None, "Maven", direct=True,
                               dev=scope in ("test", "provided") or dep.tag == "plugin",
                               source=source, pinned=pinned))
    return deps
