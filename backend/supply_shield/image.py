"""Container images: `docker save` archives and OCI image layouts.

Layers are replayed in order, honouring whiteouts (.wh.<name> deletes a file, .wh..wh..opq empties a
directory), so a package removed in a later layer is not reported. Only the files that matter are
kept, in memory:
  * OS package databases and os-release (dpkg, apk, rpm);
  * installed language packages: Python *.dist-info/METADATA, node_modules/*/package.json, Ruby
    *.gemspec, which are turned into a Supply-Shield inventory (exact installed versions);
  * jars/wars and lockfiles of the application.
"""

from __future__ import annotations

import io
import json
import posixpath
import re
import tarfile
from dataclasses import dataclass, field
from typing import IO

from .models import make_purl, normalize_name
from .parsers import archive, format_for_name
from .parsers.ospkg import OS_DB_PATHS, OS_RELEASE_PATHS

MAX_KEPT_FILE = 64 * 1024 * 1024
_PY_META = re.compile(r"(?:^|/)(?:site|dist)-packages/[^/]+\.(?:dist-info/METADATA|egg-info/PKG-INFO)$")
_NPM_PKG = re.compile(r"(?:^|/)node_modules/(?:@[^/]+/)?[^/]+/package\.json$")
_GEMSPEC = re.compile(r"(?:^|/)specifications/([^/]+)-(\d[^/-]*)\.gemspec$")
_LANG_DIRS = ("site-packages", "dist-packages", "node_modules")


@dataclass
class ImageInventory:
    files: dict[str, str | bytes] = field(default_factory=dict)
    errors: list[dict] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)


def _kind(path: str) -> str | None:
    low = path.lower()
    if low in OS_RELEASE_PATHS or low in OS_DB_PATHS or low.startswith("var/lib/dpkg/status.d/"):
        return "os"
    if _PY_META.search(path):
        return "pypi"
    if _NPM_PKG.search(path):
        return "npm"
    if _GEMSPEC.search(path):
        return "gem"
    if any(seg in _LANG_DIRS for seg in path.split("/")):
        return None
    if low.endswith((".jar", ".war", ".ear")):
        return "file"
    fmt = format_for_name(path)
    if fmt and not fmt.is_source and not archive.skipped_path(path) and not low.startswith(("usr/share/", "proc/")):
        return "file"
    return None


def looks_like_image(name: str, data: bytes) -> bool:
    if not name.lower().endswith((".tar", ".tar.gz", ".tgz")):
        return False
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            names = set()
            for i, m in enumerate(tf):
                names.add(m.name.lstrip("./"))
                if i > 2000:
                    break
    except (tarfile.TarError, EOFError, OSError):
        return False
    return "manifest.json" in names or ("oci-layout" in names and "index.json" in names)


def _read_json(tf: tarfile.TarFile, name: str) -> object:
    member = tf.getmember(name)
    f = tf.extractfile(member)
    return json.loads(f.read()) if f else None


def _layers(tf: tarfile.TarFile) -> list[str]:
    names = {m.name.lstrip("./"): m.name for m in tf.getmembers()}
    if "manifest.json" in names:
        manifest = _read_json(tf, names["manifest.json"])
        if isinstance(manifest, list) and manifest:
            return [names.get(layer, layer) for layer in manifest[0].get("Layers", [])]
    index = _read_json(tf, names["index.json"])

    def blob(digest: str) -> str:
        return names.get("blobs/" + digest.replace(":", "/"), "blobs/" + digest.replace(":", "/"))

    desc = (index or {}).get("manifests", [{}])[0]
    doc = _read_json(tf, blob(desc["digest"]))
    if isinstance(doc, dict) and "manifests" in doc:  # multi-platform index: prefer linux/amd64
        chosen = next((m for m in doc["manifests"] if (m.get("platform") or {}).get("architecture") == "amd64"),
                      doc["manifests"][0])
        doc = _read_json(tf, blob(chosen["digest"]))
    return [blob(layer["digest"]) for layer in (doc or {}).get("layers", [])]


def _normalize(name: str) -> str:
    return posixpath.normpath("/" + name).lstrip("/")


def _apply_layer(layer: IO[bytes], kept: dict[str, tuple[str, bytes]]) -> None:
    with tarfile.open(fileobj=layer, mode="r|*") as tf:
        for m in tf:
            path = _normalize(m.name)
            base, parent = posixpath.basename(path), posixpath.dirname(path)
            if base == ".wh..wh..opq":
                for k in [k for k in kept if k.startswith(parent + "/")]:
                    del kept[k]
                continue
            if base.startswith(".wh."):
                target = posixpath.join(parent, base[4:])
                for k in [k for k in kept if k == target or k.startswith(target + "/")]:
                    del kept[k]
                continue
            if not m.isfile():
                kept.pop(path, None)  # replaced by a directory or symlink
                continue
            kind = _kind(path)
            if kind and m.size <= MAX_KEPT_FILE:
                f = tf.extractfile(m)
                if f:
                    kept[path] = (kind, f.read())
            else:
                kept.pop(path, None)


def _inventory(kept: dict[str, tuple[str, bytes]]) -> list[dict]:
    packages: list[dict] = []
    for path, (kind, data) in kept.items():
        text = data.decode("utf-8", "replace")
        if kind == "pypi":
            head = text.split("\n\n", 1)[0]
            name = re.search(r"^Name:\s*(\S+)", head, re.M)
            version = re.search(r"^Version:\s*(\S+)", head, re.M)
            if name and version:
                packages.append({"purl": make_purl("PyPI", normalize_name("PyPI", name.group(1)), version.group(1))})
        elif kind == "npm":
            try:
                pkg = json.loads(text)
            except ValueError:
                continue
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and isinstance(pkg.get("version"), str):
                packages.append({"purl": make_purl("npm", pkg["name"], pkg["version"])})
        elif kind == "gem":
            m = _GEMSPEC.search(path)
            if m:
                packages.append({"purl": make_purl("RubyGems", m.group(1), m.group(2))})
    unique = {p["purl"]: p for p in packages}
    return list(unique.values())


def read_image(fileobj: IO[bytes], name: str = "image.tar") -> ImageInventory:
    """Flatten an image into {"<name>!/<path>": content} for parse_files()."""
    out = ImageInventory()
    kept: dict[str, tuple[str, bytes]] = {}
    try:
        with tarfile.open(fileobj=fileobj, mode="r:*") as tf:
            for layer in _layers(tf):
                member = tf.getmember(layer)
                f = tf.extractfile(member)
                if f:
                    _apply_layer(f, kept)
    except (tarfile.TarError, KeyError, ValueError, EOFError, OSError) as exc:
        out.errors.append({"file": name, "error": f"invalid container image: {exc}"})
        return out
    for path, (kind, data) in kept.items():
        if kind in ("os", "file"):
            low = path.lower()
            binary = low.endswith((".sqlite", "/packages", ".jar", ".war", ".ear", ".db"))
            out.files[f"{name}!/{path}"] = data if binary else data.decode("utf-8", "replace")
    packages = _inventory(kept)
    if packages:
        out.files[f"{name}!/installed-packages.json"] = json.dumps(
            {"supply_shield_inventory": 1, "source": "container-image", "packages": packages})
    return out
