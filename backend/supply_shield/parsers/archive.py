"""Archive expansion: project .zip / .tar.gz, Java .jar/.war/.ear/.aar, Python .whl, NuGet .nupkg.

Everything happens in memory (nothing is written to disk, so path traversal is impossible) and within
strict limits against decompression bombs.
"""

from __future__ import annotations

import io
import re
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Callable

from ..models import Dependency, normalize_name

ZIP_EXTS = (".zip", ".jar", ".war", ".ear", ".aar", ".whl", ".nupkg")
TAR_EXTS = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "target", "dist", "build", "vendor",
             "site-packages", ".tox", ".gradle", "obj", ".next", ".nuxt", "coverage", ".mypy_cache"}

MAX_DEPTH = 3                       # archive inside archive inside archive
MAX_MEMBERS = 20_000
MAX_TOTAL_BYTES = 256 * 1024 * 1024  # declared uncompressed size, all archives of one scan
MAX_MEMBER_BYTES = 20 * 1024 * 1024
MAX_NESTED_BYTES = 64 * 1024 * 1024

_POM_PROPERTIES = re.compile(r"(?:^|/)META-INF/maven/[^/]+/[^/]+/pom\.properties$")


def is_archive(name: str) -> bool:
    return name.lower().endswith(ZIP_EXTS + TAR_EXTS)


def skipped_path(path: str) -> bool:
    return any(seg in SKIP_DIRS for seg in PurePosixPath(path).parts[:-1])


@dataclass
class Expansion:
    texts: dict[str, str] = field(default_factory=dict)
    deps: list[Dependency] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    members: int = 0
    total: int = 0
    stopped: bool = False

    def take(self, archive: str, size: int) -> bool:
        self.members += 1
        self.total += max(0, size)
        if self.members > MAX_MEMBERS or self.total > MAX_TOTAL_BYTES:
            if not self.stopped:
                self.skipped.append({"file": archive, "reason": "archive_limit"})
            self.stopped = True
        return not self.stopped


def _properties(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith(("#", "!")):
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip()
    return out


def _metadata_dependency(member: str, data: bytes, source: str) -> Dependency | None:
    """Package identity embedded in binaries: Maven pom.properties, wheel METADATA, .nuspec."""
    text = data.decode("utf-8", "replace")
    low = member.lower()
    if _POM_PROPERTIES.search(member):
        p = _properties(text)
        if p.get("groupId") and p.get("artifactId") and p.get("version"):
            return Dependency(f"{p['groupId']}:{p['artifactId']}", p["version"], "Maven", source=source)
    elif low.endswith((".dist-info/metadata", ".egg-info/pkg-info")):
        head = text.split("\n\n", 1)[0]
        name = re.search(r"^Name:\s*(\S+)", head, re.M)
        version = re.search(r"^Version:\s*(\S+)", head, re.M)
        if name and version:
            return Dependency(normalize_name("PyPI", name.group(1)), version.group(1), "PyPI", source=source)
    elif low.endswith(".nuspec") and "/" not in member:
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return None
        meta = {el.tag.split("}")[-1]: (el.text or "").strip() for el in root.iter()}
        if meta.get("id") and meta.get("version"):
            return Dependency(meta["id"], meta["version"], "NuGet", source=source)
    return None


def _is_metadata(member: str) -> bool:
    low = member.lower()
    return bool(_POM_PROPERTIES.search(member)) or low.endswith(
        (".dist-info/metadata", ".egg-info/pkg-info")) or (low.endswith(".nuspec") and "/" not in member)


def _handle(out: Expansion, archive: str, member: str, size: int, read: Callable[[int], bytes | None],
            depth: int, wanted: Callable[[str], bool]) -> None:
    member = member.replace("\\", "/").lstrip("/")
    if skipped_path(member):
        return
    path = f"{archive}!/{member}"
    if is_archive(member):
        if depth + 1 > MAX_DEPTH:
            out.skipped.append({"file": path, "reason": "archive_limit"})
        elif size <= MAX_NESTED_BYTES:
            data = read(MAX_NESTED_BYTES)
            if data is not None:
                _expand(out, path, data, depth + 1, wanted)
    elif _is_metadata(member):
        data = read(1024 * 1024)
        dep = _metadata_dependency(member, data or b"", path)
        if dep:
            out.deps.append(dep)
    elif size <= MAX_MEMBER_BYTES and wanted(member):
        data = read(MAX_MEMBER_BYTES)
        if data is not None:
            try:
                out.texts[path] = data.decode("utf-8").lstrip("\ufeff")
            except UnicodeDecodeError:
                pass


def _expand(out: Expansion, name: str, data: bytes, depth: int, wanted: Callable[[str], bool]) -> None:
    low = name.lower()
    try:
        if low.endswith(ZIP_EXTS):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if not out.take(name, info.file_size):
                        return
                    if info.flag_bits & 0x1:
                        out.errors.append({"file": name, "error": "encrypted archive member skipped"})
                        continue

                    def read(limit: int, info: zipfile.ZipInfo = info) -> bytes | None:
                        with zf.open(info) as f:
                            chunk = f.read(limit + 1)
                        return chunk if len(chunk) <= limit else None

                    _handle(out, name, info.filename, info.file_size, read, depth, wanted)
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf:
                    if not m.isfile():
                        continue
                    if not out.take(name, m.size):
                        return

                    def read(limit: int, m: tarfile.TarInfo = m) -> bytes | None:
                        f = tf.extractfile(m)
                        chunk = f.read(limit + 1) if f else b""
                        return chunk if len(chunk) <= limit else None

                    _handle(out, name, m.name, m.size, read, depth, wanted)
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, RuntimeError, ValueError) as exc:
        out.errors.append({"file": name, "error": f"invalid archive: {exc}"})


def expand(name: str, data: bytes, wanted: Callable[[str], bool], state: Expansion | None = None) -> Expansion:
    """Expand one archive. Pass the same `state` for every archive of a scan so limits are global."""
    out = state or Expansion()
    _expand(out, name, data, 0, wanted)
    return out
