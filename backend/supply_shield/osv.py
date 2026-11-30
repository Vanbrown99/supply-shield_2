"""Client for the OSV.dev vulnerability database (https://osv.dev), backed by the database cache."""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Iterable, Protocol

from . import __version__
from .cvss import LABEL_TO_SCORE, score_vector, severity_from_score
from .models import ECOSYSTEMS, Dependency, Vulnerability

BATCH_SIZE = 1000  # OSV querybatch limit


def osv_supported(ecosystem: str) -> bool:
    from .osdist import is_os_ecosystem
    return ecosystem in ECOSYSTEMS or is_os_ecosystem(ecosystem)


class OSVError(RuntimeError):
    pass


class Cache(Protocol):
    def cache_get_many(self, keys: Iterable[str], ttl_seconds: int) -> dict[str, Any]: ...
    def cache_put_many(self, items: dict[str, Any]) -> None: ...


class NullCache:
    def cache_get_many(self, keys: Iterable[str], ttl_seconds: int) -> dict[str, Any]:
        return {}

    def cache_put_many(self, items: dict[str, Any]) -> None:
        pass


class OSVClient:
    """Cache access happens in the calling thread only; worker threads just perform HTTP requests."""

    def __init__(self, base_url: str = "https://api.osv.dev", cache: Cache | None = None,
                 ttl_hours: int = 24, timeout: float = 30.0, workers: int = 16):
        self.base_url = base_url.rstrip("/")
        self.cache: Cache = cache or NullCache()
        self.ttl = ttl_hours * 3600
        self.timeout = timeout
        self.workers = workers

    def _request(self, method: str, path: str, body: Any = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base_url + path, data=data, method=method,
            headers={"Content-Type": "application/json", "User-Agent": f"supply-shield/{__version__}"},
        )
        last: Exception | None = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode())
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    return None
                last = exc
                if exc.code < 500 and exc.code != 429:
                    break
            except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
                last = exc
            time.sleep(0.5 * 2 ** attempt)
        raise OSVError(f"OSV request failed: {path}: {last}")

    def query_ids(self, deps: list[Dependency]) -> dict[str, list[str]]:
        """Returns {dependency.key: [vulnerability ids]} for deps with a known version.

        Ecosystems OSV does not know (e.g. network services) are left out: a single unknown
        ecosystem makes OSV reject the whole batch.
        """
        versioned = [d for d in deps if d.version and osv_supported(d.ecosystem)]
        cached = self.cache.cache_get_many(("q:" + d.key for d in versioned), self.ttl)
        result: dict[str, list[str]] = {d.key: cached["q:" + d.key] for d in versioned if "q:" + d.key in cached}
        pending = [d for d in versioned if d.key not in result]

        fresh: dict[str, Any] = {}
        for i in range(0, len(pending), BATCH_SIZE):
            chunk = pending[i:i + BATCH_SIZE]
            queries = [{"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
                       for d in chunk]
            resp = self._request("POST", "/v1/querybatch", {"queries": queries}) or {}
            for d, q, r in zip(chunk, queries, resp.get("results", [])):
                ids = [v["id"] for v in r.get("vulns", [])]
                token = r.get("next_page_token")
                while token:
                    page = self._request("POST", "/v1/query", {**q, "page_token": token}) or {}
                    ids += [v["id"] for v in page.get("vulns", [])]
                    token = page.get("next_page_token")
                result[d.key] = ids
                fresh["q:" + d.key] = ids
        if self.ttl:
            self.cache.cache_put_many(fresh)
        return result

    def get_vulns(self, ids: set[str]) -> tuple[dict[str, dict], list[str]]:
        """Fetch vulnerability details (cache first, then parallel HTTP). Returns (details by id, failed ids)."""
        cached = self.cache.cache_get_many(("v:" + i for i in ids), self.ttl)
        found = {i: cached["v:" + i] for i in ids if "v:" + i in cached}
        missing = sorted(set(ids) - set(found))

        def fetch(vuln_id: str) -> dict | None | OSVError:
            try:
                return self._request("GET", f"/v1/vulns/{vuln_id}")
            except OSVError as exc:
                return exc

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            results = list(pool.map(fetch, missing))
        fresh = {i: r for i, r in zip(missing, results) if isinstance(r, dict)}
        failed = [i for i, r in zip(missing, results) if isinstance(r, OSVError)]
        if self.ttl:
            self.cache.cache_put_many({"v:" + i: v for i, v in fresh.items()})
        return {**found, **fresh}, failed

def to_vulnerability(raw: dict, dep: Dependency) -> Vulnerability:
    score, vector = None, None
    severities = list(raw.get("severity") or [])
    for aff in raw.get("affected", []):
        severities += aff.get("severity") or []
    # Prefer v3 (exact), then v4, then v2.
    order = {"CVSS_V3": 0, "CVSS_V4": 1, "CVSS_V2": 2}
    for sev in sorted(severities, key=lambda s: order.get(s.get("type"), 9)):
        s = score_vector(sev.get("score", ""))
        if s is not None:
            score, vector = s, sev["score"]
            break
    if score is None:
        label = str((raw.get("database_specific") or {}).get("severity", "")).upper()
        for aff in raw.get("affected", []):
            label = label or str((aff.get("ecosystem_specific") or {}).get("severity", "")).upper()
        score = LABEL_TO_SCORE.get(label)

    malicious = raw.get("id", "").startswith("MAL-")
    if malicious:
        score = 10.0

    fixed: list[str] = []
    urgency = None
    for aff in raw.get("affected", []):
        pkg = aff.get("package") or {}
        if pkg.get("name") and pkg.get("name").lower() != dep.name.lower():
            continue
        # One advisory can cover several releases ("Debian:12", "Debian:13"...): only the block of the
        # scanned release tells whether, and in which version, *this* release is fixed.
        eco = pkg.get("ecosystem")
        if eco and not (eco == dep.ecosystem or eco.startswith(dep.ecosystem + ":")):
            continue
        urgency = urgency or str((aff.get("ecosystem_specific") or {}).get("urgency", "")).lower() or None
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev and ev["fixed"] not in fixed:
                    fixed.append(ev["fixed"])
    for sev in severities:
        if sev.get("type") == "Ubuntu" and str(sev.get("score", "")).lower() == "negligible":
            urgency = "unimportant"

    return Vulnerability(
        id=raw.get("id", ""),
        summary=raw.get("summary") or (raw.get("details") or "")[:240],
        aliases=raw.get("aliases") or [],
        cvss_score=score,
        cvss_vector=vector,
        severity=severity_from_score(score) if score is not None else "medium",
        fixed_versions=fixed,
        references=[r["url"] for r in raw.get("references", []) if r.get("url")][:8],
        published=raw.get("published"),
        malicious=malicious,
        distro_urgency=urgency,
    )
