"""Dependency-file registry and the parsing pipeline.

parse_files() accepts {name: text | bytes}. For every file it:
  1. expands archives (zip/jar/war/whl/nupkg/tar.gz) in memory;
  2. identifies the format by file name, then by content (so renamed files are still recognized);
  3. pairs lockfiles with the manifest in the same directory (direct/dev flags, superseding);
  4. reports every file it does not use, with the reason, instead of dropping it silently.
"""

from __future__ import annotations

import io
import json
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import PurePosixPath
from typing import Callable, Mapping

from ..models import Dependency, normalize_name
from . import archive, ecosystems, go, gradle, maven, npm, ospkg, pypi, sbom, source
from .detect import SNIFF_EXTS, sniff


@dataclass(frozen=True)
class Format:
    id: str
    parse: Callable
    patterns: tuple[str, ...] = ()       # lower-case fnmatch patterns on the file name
    standalone: bool = True              # False: names only, a lockfile is needed for versions
    lockfile: str = ""                   # hint shown when a non-standalone manifest is alone
    supersedes: tuple[str, ...] = ()     # manifests (same directory) replaced by this lockfile
    manifests: tuple[str, ...] = ()      # manifests (same directory) giving direct/dev information
    direct_from_manifest: bool = False   # the lockfile itself does not know direct vs transitive
    is_source: bool = False
    path_patterns: tuple[str, ...] = ()  # lower-case fnmatch patterns on the whole path
    binary: bool = False                 # parsed from bytes (e.g. rpm's SQLite database)


FORMATS: tuple[Format, ...] = (
    # Operating systems (matched by path: these file names are too generic on their own)
    Format("os-release", ospkg.parse_os_release_file, ("os-release",),
           path_patterns=("*etc/os-release", "*usr/lib/os-release")),
    Format("dpkg-status", ospkg.parse_dpkg_status,
           path_patterns=("*var/lib/dpkg/status", "*var/lib/dpkg/status.d/*")),
    Format("apk-installed", ospkg.parse_apk_installed, path_patterns=("*lib/apk/db/installed",)),
    Format("rpmdb-sqlite", ospkg.parse_rpmdb_sqlite, ("rpmdb.sqlite",), binary=True),
    Format("rpm-bdb", ospkg.parse_rpm_bdb, path_patterns=("*var/lib/rpm/packages", "*var/lib/rpm/packages.db"),
           binary=True),
    Format("inventory", ospkg.parse_inventory, ("installed-packages.json", "*.inventory.json")),
    # npm
    Format("npm-lock", npm.parse_package_lock, ("package-lock.json", "npm-shrinkwrap.json"),
           supersedes=("package-json",)),
    Format("yarn-lock", npm.parse_yarn_lock, ("yarn.lock",), supersedes=("package-json",),
           manifests=("package-json",), direct_from_manifest=True),
    Format("pnpm-lock", npm.parse_pnpm_lock, ("pnpm-lock.yaml",), supersedes=("package-json",)),
    Format("package-json", npm.parse_package_json, ("package.json",)),
    # PyPI
    Format("poetry-lock", pypi.parse_poetry_lock, ("poetry.lock",), supersedes=("pyproject",),
           manifests=("pyproject",), direct_from_manifest=True),
    Format("uv-lock", pypi.parse_uv_lock, ("uv.lock",), supersedes=("pyproject",),
           manifests=("pyproject",), direct_from_manifest=True),
    Format("pipfile-lock", pypi.parse_pipfile_lock, ("pipfile.lock",)),
    Format("pyproject", pypi.parse_pyproject, ("pyproject.toml",)),
    Format("requirements", pypi.parse_requirements,
           ("requirements*.txt", "*requirements.txt", "requirements*.in", "constraints*.txt", "*.pip")),
    # Maven / Gradle
    Format("pom", maven.parse_pom, ("pom.xml", "*.pom")),
    Format("gradle-lock", gradle.parse_gradle_lockfile, ("*gradle.lockfile",), supersedes=("gradle",),
           manifests=("gradle",), direct_from_manifest=True),
    Format("gradle", gradle.parse_gradle, ("build.gradle", "build.gradle.kts")),
    Format("gradle-catalog", gradle.parse_version_catalog, ("*.versions.toml",)),
    # Go
    Format("go-mod", go.parse_go_mod, ("go.mod",)),
    Format("go-sum", go.parse_go_sum, ("go.sum",), manifests=("go-mod",), direct_from_manifest=True),
    # Rust, PHP, Ruby, .NET
    Format("cargo-lock", ecosystems.parse_cargo_lock, ("cargo.lock",), supersedes=("cargo-toml",),
           manifests=("cargo-toml",)),
    Format("cargo-toml", ecosystems.parse_cargo_toml, ("cargo.toml",), standalone=False, lockfile="Cargo.lock"),
    Format("composer-lock", ecosystems.parse_composer_lock, ("composer.lock",), supersedes=("composer-json",),
           manifests=("composer-json",), direct_from_manifest=True),
    Format("composer-json", ecosystems.parse_composer_json, ("composer.json",), standalone=False,
           lockfile="composer.lock"),
    Format("gemfile-lock", ecosystems.parse_gemfile_lock, ("gemfile.lock", "gems.locked"),
           supersedes=("gemfile",), manifests=("gemfile",)),
    Format("gemfile", ecosystems.parse_gemfile, ("gemfile", "gems.rb"), standalone=False, lockfile="Gemfile.lock"),
    Format("nuget-lock", ecosystems.parse_nuget_lock, ("packages.lock.json",),
           supersedes=("msbuild", "packages-config")),
    Format("msbuild", ecosystems.parse_msbuild,
           ("*.csproj", "*.fsproj", "*.vbproj", "directory.packages.props", "directory.build.props")),
    Format("packages-config", ecosystems.parse_packages_config, ("packages.config",)),
    # SBOMs (recognized by content: any JSON file)
    Format("cyclonedx", sbom.parse_cyclonedx, ("*.cdx.json", "*.cyclonedx.json", "bom.json")),
    Format("spdx", sbom.parse_spdx, ("*.spdx.json",)),
    # Source code
    Format("source-python", source.parse_python_source, ("*.py",), is_source=True),
    Format("source-js", source.parse_js_source,
           ("*.js", "*.mjs", "*.cjs", "*.jsx", "*.ts", "*.tsx", "*.mts", "*.cts", "*.vue", "*.svelte"),
           is_source=True),
    Format("source-go", source.parse_go_source, ("*.go",), is_source=True),
)
BY_ID = {f.id: f for f in FORMATS}
_SUPERSEDED_BY: dict[str, list[str]] = {}
for _f in FORMATS:
    for _m in _f.supersedes:
        _SUPERSEDED_BY.setdefault(_m, []).append(_f.id)

# Back-compat: plain name -> parser mapping (used by older callers and the docs).
PARSERS = {p: f.parse for f in FORMATS if not f.is_source for p in f.patterns if "*" not in p}


def _path(name: str) -> PurePosixPath:
    return PurePosixPath(name.replace("\\", "/"))


def format_for_name(name: str) -> Format | None:
    p = _path(name)
    base = p.name.lower()
    full = str(p).lower()
    if base.endswith((".min.js", ".d.ts", ".md5sums", ".list")):
        return None
    for f in FORMATS:
        if any(fnmatchcase(full, pat) for pat in f.path_patterns):
            return f
    for f in FORMATS:
        if any(fnmatchcase(base, pat) for pat in f.patterns):
            return f
    if p.parent.name.lower() == "requirements" and p.suffix.lower() in (".txt", ".in"):
        return BY_ID["requirements"]  # requirements/base.txt, requirements/dev.txt
    return None


def can_sniff(name: str) -> bool:
    return _path(name).suffix.lower() in SNIFF_EXTS


def detect(name: str, text: str) -> Format | None:
    """Identify a dependency file by name, otherwise by content."""
    fmt = format_for_name(name)
    if fmt and fmt.id not in ("cyclonedx", "spdx"):
        return fmt
    if fmt or can_sniff(name) or _path(name).name.lower() in ("status", "installed"):
        found = sniff(text)
        return BY_ID.get(found) if found else None
    return None


def detect_parser(filename: str):
    """Back-compat helper: parser for a file name (no content sniffing)."""
    fmt = format_for_name(filename)
    return fmt.parse if fmt and not fmt.is_source else None


def wanted_member(name: str) -> bool:
    return format_for_name(name) is not None or (can_sniff(name) and _path(name).suffix != "")


@dataclass
class ParseResult:
    deps: list[Dependency] = field(default_factory=list)
    parsed: list[str] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)

    def __iter__(self):  # allows `deps, parsed, errors, skipped = parse_files(...)`
        return iter((self.deps, self.parsed, self.errors, self.skipped))


def _merge(deps: list[Dependency]) -> list[Dependency]:
    """Deduplicate. Once a package is known with an exact (pinned) version, its range-only and
    unversioned mentions (e.g. "PyMySQL>=1.1" in pyproject.toml next to "PyMySQL==1.2.4" in
    requirements.txt, or a bare import) are constraints on it, not other installed versions."""
    pinned = {(d.ecosystem, normalize_name(d.ecosystem, d.name)) for d in deps if d.version and d.pinned}
    versioned = {(d.ecosystem, normalize_name(d.ecosystem, d.name)) for d in deps if d.version}
    out: list[Dependency] = []
    index: dict[str, Dependency] = {}
    for d in deps:
        nk = (d.ecosystem, normalize_name(d.ecosystem, d.name))
        if (d.version is None and nk in versioned) or (not d.pinned and nk in pinned):
            continue
        key = f"{d.ecosystem}:{normalize_name(d.ecosystem, d.name)}@{d.version or '*'}"
        e = index.get(key)
        if e is None:
            index[key] = d
            out.append(d)
            continue
        # keep the "most exposed" view: direct and non-dev win; a declared entry beats an inferred one
        e.direct = e.direct or d.direct
        e.dev = e.dev and d.dev
        e.inferred = e.inferred and d.inferred
    return out


def _local_names(names: list[str], texts: Mapping[str, str]) -> tuple[set[str], set[str], set[str]]:
    """Project-local modules, which source imports must not report as third-party packages."""
    py, go_mods, js = set(), set(), set()
    for name in names:
        p = _path(name.split("!/")[-1])
        py |= {normalize_name("PyPI", s) for s in p.parts[:-1]}
        if p.suffix == ".py":
            py.add(normalize_name("PyPI", p.stem))
    for name, text in texts.items():
        base = _path(name).name.lower()
        if base == "go.mod":
            m = re.search(r"^module\s+(\S+)", text, re.M)
            if m:
                go_mods.add(m.group(1))
        elif base == "package.json":
            try:
                pkg_name = json.loads(text).get("name")
            except (ValueError, AttributeError):
                pkg_name = None
            if isinstance(pkg_name, str):
                js.add(pkg_name.lower())
    return py, go_mods, js


def _resolve_os(deps: list[Dependency], classified: Mapping[str, Format], texts: Mapping[str, str],
                res: ParseResult) -> list[Dependency]:
    """Give OS packages their OSV ecosystem from the os-release of the same filesystem root."""
    from ..osdist import os_ecosystem, parse_os_release

    releases: dict[str, dict[str, str]] = {}
    for name, fmt in classified.items():
        if fmt.id == "os-release":
            root = ospkg.fs_root(name)
            releases[root if root is not None else ""] = parse_os_release(texts[name])
    out: list[Dependency] = []
    unresolved: dict[str, dict] = {}
    for d in deps:
        if not d.ecosystem.startswith("os:"):
            out.append(d)
            continue
        root = ospkg.fs_root(d.source)
        info = releases.get(root) if root is not None else None
        if info is None and len(releases) == 1:
            info = next(iter(releases.values()))
        eco = os_ecosystem(info.get("ID", ""), info.get("VERSION_ID", "")) if info else None
        if eco:
            d.ecosystem = eco
            out.append(d)
        elif d.source not in unresolved:
            unresolved[d.source] = ({"reason": "os_unsupported", "os": info.get("PRETTY_NAME") or info.get("ID", "?")}
                                    if info else {"reason": "os_unknown"})
    for src, entry in unresolved.items():
        res.skipped.append({"file": src, **entry})
    res.parsed = [p for p in res.parsed if p not in unresolved]
    return out


def parse_files(files: Mapping[str, str | bytes], source_imports: bool = True,
                quiet: set[str] | None = None) -> ParseResult:
    from .. import image

    res = ParseResult()
    quiet = set(quiet or ())
    texts: dict[str, str] = {}
    blobs: dict[str, bytes] = {}
    metadata: list[Dependency] = []
    state = archive.Expansion()

    # Container images (docker save / OCI layout) are flattened first: their files then follow
    # the normal pipeline (OS package databases, lockfiles, jars, installed-packages inventory).
    work: dict[str, str | bytes] = {}
    for name, content in files.items():
        if isinstance(content, bytes) and image.looks_like_image(name, content):
            inv = image.read_image(io.BytesIO(content), name)
            work.update(inv.files)
            quiet.update(inv.files)
            res.errors += inv.errors
            res.skipped += inv.skipped
            if not inv.files and not inv.errors:
                res.skipped.append({"file": name, "reason": "archive_empty"})
        else:
            work[name] = content

    for name, content in work.items():
        if isinstance(content, bytes):
            fmt = format_for_name(name)
            if fmt and fmt.binary:
                blobs[name] = content
                continue
            if archive.is_archive(name):
                before = (len(state.texts), len(state.deps), len(state.errors), len(state.skipped))
                archive.expand(name, content, wanted_member, state)
                new_texts = dict(list(state.texts.items())[before[0]:])
                texts.update(new_texts)
                quiet.update(new_texts)
                if len(state.deps) > before[1]:
                    res.parsed.append(name)
                if (len(state.texts), len(state.deps), len(state.errors), len(state.skipped)) == before:
                    res.skipped.append({"file": name, "reason": "archive_empty"})
                continue
            try:
                content = content.decode("utf-8")
            except UnicodeDecodeError:
                res.skipped.append({"file": name, "reason": "binary"})
                continue
        texts[name] = content.lstrip("\ufeff")
    metadata = list(state.deps)
    res.errors += state.errors
    res.skipped += state.skipped

    classified: dict[str, Format] = {}
    for name, text in texts.items():
        fmt = detect(name, text)
        if fmt is None:
            if name not in quiet:
                res.skipped.append({"file": name, "reason": "unsupported"})
        elif fmt.is_source and not source_imports:
            if name not in quiet:
                res.skipped.append({"file": name, "reason": "source_disabled"})
        else:
            classified[name] = fmt
    for name in blobs:
        classified[name] = format_for_name(name)  # type: ignore[assignment]

    def content_of(name: str) -> str | bytes:
        return blobs[name] if name in blobs else texts[name]

    by_dir: dict[str, dict[str, list[str]]] = {}
    for name, fmt in classified.items():
        by_dir.setdefault(str(_path(name).parent), {}).setdefault(fmt.id, []).append(name)

    cache: dict[str, list[Dependency]] = {}

    def parse_quietly(name: str) -> list[Dependency]:
        if name not in cache:
            try:
                out = classified[name].parse(texts[name], name)
                cache[name] = out[0] if isinstance(out, tuple) else out
            except Exception:
                cache[name] = []
        return cache[name]

    def manifest_info(directory: str, ids: tuple[str, ...]) -> dict[str, tuple[bool, bool]] | None:
        names = [n for fid in ids for n in by_dir.get(directory, {}).get(fid, [])]
        if not names:
            return None
        info: dict[str, tuple[bool, bool]] = {}
        for n in names:
            for d in parse_quietly(n):
                k = normalize_name(d.ecosystem, d.name)
                prev = info.get(k)
                info[k] = (d.direct or prev[0], d.dev and prev[1]) if prev else (d.direct, d.dev)
        return info

    deps: list[Dependency] = []
    for name, fmt in classified.items():
        directory = str(_path(name).parent)
        siblings = by_dir.get(directory, {})
        lock = next((n for lid in _SUPERSEDED_BY.get(fmt.id, []) for n in siblings.get(lid, [])), None)
        if lock:
            res.skipped.append({"file": name, "reason": "superseded", "by": _path(lock).name})
            continue
        if not fmt.standalone:
            res.skipped.append({"file": name, "reason": "lockfile_needed", "lock": fmt.lockfile})
            continue
        try:
            out = fmt.parse(content_of(name), name)
        except ospkg.UnsupportedDatabase as exc:
            res.skipped.append({"file": name, "reason": str(exc)})
            continue
        except Exception as exc:  # malformed files must not abort the whole scan
            res.errors.append({"file": name, "error": f"{exc.__class__.__name__}: {exc}"})
            continue
        found, unsupported = out if isinstance(out, tuple) else (out, 0)
        if unsupported:
            res.skipped.append({"file": name, "reason": "sbom_partial", "count": unsupported})
        if fmt.manifests:
            info = manifest_info(directory, fmt.manifests)
            if info is not None:
                for d in found:
                    i = info.get(normalize_name(d.ecosystem, d.name))
                    if fmt.direct_from_manifest:
                        d.direct = bool(i and i[0])
                    if i and i[1]:
                        d.dev = True
        res.parsed.append(name)
        deps += found

    deps = _resolve_os(deps, classified, texts, res)
    py_local, go_local, js_local = _local_names(list(files) + list(texts), texts)

    def is_local(d: Dependency) -> bool:
        if d.ecosystem == "PyPI":
            return d.name in py_local
        if d.ecosystem == "Go":
            return any(d.name == m or d.name.startswith(m + "/") or m.startswith(d.name + "/") for m in go_local)
        return d.ecosystem == "npm" and d.name.lower() in js_local

    deps = [d for d in deps if not (d.inferred and is_local(d))]
    res.deps = _merge(deps + metadata)
    return res
