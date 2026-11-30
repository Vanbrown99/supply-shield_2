"""Scan pipeline: parse -> resolve vulnerabilities (OSV) -> detect typosquats -> score -> gate."""

from __future__ import annotations

import fnmatch
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import typosquat
from .config import Settings
from .models import Finding, Vulnerability, level_rank
from .osv import Cache, OSVClient, OSVError, to_vulnerability
from .parsers import archive, can_sniff, format_for_name, parse_files
from .parsers.detect import sniff
from .risk import grade_for, project_index, score_finding

SKIP_DIRS = archive.SKIP_DIRS
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_SOURCE_BYTES = 1024 * 1024
MAX_SNIFF_BYTES = 5 * 1024 * 1024
MAX_ARCHIVE_BYTES = 200 * 1024 * 1024


def read_file(path: Path) -> str | bytes:
    """Archives, binary formats (and undecodable files) are returned as bytes, everything else as text."""
    data = path.read_bytes()
    fmt = format_for_name(path.name)
    if archive.is_archive(path.name) or (fmt and fmt.binary):
        return data
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data


def collect_files(root: str | Path, exclude: list[str] | None = None,
                  include_source: bool = True) -> dict[str, str | bytes]:
    """Find dependency files under `root` (or read `root` itself if it is a file).

    Files are recognized by name, archives by extension, and files with a generic extension
    (.json, .txt, .toml, .xml...) by content. `exclude` holds glob patterns matched against paths
    relative to `root` (e.g. "examples/*").
    """
    root = Path(root)
    if root.is_file():
        return {root.name: read_file(root)}
    patterns = exclude or []
    files: dict[str, str | bytes] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, pat) for pat in patterns):
                continue
            try:
                size = p.stat().st_size
            except OSError:
                continue
            if archive.is_archive(fn):
                if size <= MAX_ARCHIVE_BYTES:
                    files[rel] = p.read_bytes()
                continue
            fmt = format_for_name(rel)
            if fmt and fmt.binary:
                if size <= MAX_ARCHIVE_BYTES:
                    files[rel] = p.read_bytes()
            elif fmt:
                limit = MAX_SOURCE_BYTES if fmt.is_source else MAX_FILE_BYTES
                if (include_source or not fmt.is_source) and size <= limit:
                    files[rel] = p.read_text(encoding="utf-8", errors="replace")
            elif p.suffix and can_sniff(fn) and size <= MAX_SNIFF_BYTES:
                # Generic extensions are only kept when their content is a known dependency format,
                # so random JSON/YAML files of the repository are not reported as "unsupported".
                text = p.read_text(encoding="utf-8", errors="replace")
                if sniff(text):
                    files[rel] = text
    return files


def dedupe(vulns: list[Vulnerability]) -> list[Vulnerability]:
    """Merge advisories describing the same flaw (e.g. GHSA-x / PYSEC-y / GO-z aliases).

    The advisory with a CVSS score is kept; the others' ids are folded into its aliases.
    """
    vulns = sorted(vulns, key=lambda v: (v.cvss_score is None, not v.id.startswith("GHSA"), v.id))
    kept: list[Vulnerability] = []
    for v in vulns:
        ids = {v.id, *v.aliases}
        twin = next((k for k in kept if ids & {k.id, *k.aliases}), None)
        if twin is None:
            kept.append(v)
            continue
        twin.aliases = sorted(set(twin.aliases) | ids - {twin.id})
        twin.malicious = twin.malicious or v.malicious
        for fx in v.fixed_versions:
            if fx not in twin.fixed_versions:
                twin.fixed_versions.append(fx)
    return sorted(kept, key=lambda v: v.id)


def gate(findings: list[Finding], threshold: str) -> dict[str, Any]:
    failing = [f for f in findings
               if threshold != "none" and level_rank(f.risk_level) >= level_rank(threshold)]
    return {"threshold": threshold, "passed": not failing, "failing": len(failing)}


def scan_files(files: dict[str, str | bytes], settings: Settings, project: str = "project",
               client: OSVClient | None = None, cache: Cache | None = None,
               kind: str = "dependencies") -> dict[str, Any]:
    deps, parsed, errors, skipped = parse_files(files, source_imports=settings.source_imports)
    if not settings.include_dev:
        deps = [d for d in deps if not d.dev]

    findings = {d.key: Finding(dependency=d) for d in deps}
    osv_status = "offline"
    if not settings.offline and deps:
        client = client or OSVClient(settings.osv_url, cache=cache, ttl_hours=settings.cache_ttl_hours)
        try:
            ids_by_dep = client.query_ids(deps)
            raw, failed = client.get_vulns({i for ids in ids_by_dep.values() for i in ids})
            for d in deps:
                findings[d.key].vulnerabilities = dedupe([to_vulnerability(raw.get(i, {"id": i}), d)
                                                          for i in ids_by_dep.get(d.key, [])])
            osv_status = "ok"
            if failed:
                osv_status = "partial"
                errors.append({"file": "OSV", "error": "details unavailable for: " + ", ".join(failed)})
        except OSVError as exc:
            osv_status = "error"
            errors.append({"file": "OSV", "error": str(exc)})

    for f in findings.values():
        if settings.typosquat_detection:
            f.typosquat = typosquat.check(f.dependency.name, f.dependency.ecosystem)
    return assemble(list(findings.values()), settings, project, kind, osv_status, parsed, skipped, errors)


def assemble(findings: list[Finding], settings: Settings, project: str, kind: str, osv_status: str,
             parsed: list[str] | None = None, skipped: list[dict] | None = None,
             errors: list[dict] | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Score findings and build the scan report shared by every scan kind."""
    for f in findings:
        score_finding(f, settings.weights)
    ordered = sorted(findings, key=lambda f: (-f.risk_score, f.dependency.name))
    by_level = {lvl: 0 for lvl in ("critical", "high", "medium", "low", "none")}
    by_eco: dict[str, int] = {}
    for f in ordered:
        by_level[f.risk_level] += 1
        by_eco[f.dependency.ecosystem] = by_eco.get(f.dependency.ecosystem, 0) + 1
    index = project_index(ordered)

    return {
        "id": uuid.uuid4().hex[:12],
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "project": project,
        "kind": kind,
        "osv_status": osv_status,
        "parsed_files": parsed or [],
        "skipped_files": skipped or [],
        "errors": errors or [],
        **(extra or {}),
        "summary": {
            "dependencies": len(ordered),
            "direct": sum(f.dependency.direct for f in ordered),
            "inferred": sum(f.dependency.inferred for f in ordered),
            "vulnerable": sum(bool(f.vulnerabilities) for f in ordered),
            "vulnerabilities": len({v.id for f in ordered for v in f.vulnerabilities}),
            "typosquats": sum(bool(f.typosquat) for f in ordered),
            "malicious": sum(any(v.malicious for v in f.vulnerabilities) for f in ordered),
            "by_level": by_level,
            "by_ecosystem": by_eco,
            "risk_index": index,
            "grade": grade_for(index),
            "gate": gate(ordered, settings.fail_on),
        },
        "findings": [f.to_dict() for f in ordered],
    }
