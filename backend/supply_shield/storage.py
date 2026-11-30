"""Persistence layer (SQLAlchemy Core): scan history, per-package findings, risk trends and the OSV cache.

Backends:
  * MySQL 8 (Docker / production):  mysql+pymysql://user:pass@host:3306/supply_shield?charset=utf8mb4
  * SQLite (local and CI fallback):  sqlite:///path/to/history.db   (default: ~/.supply-shield/history.db)

Resolution: explicit URL > SUPPLY_SHIELD_DATABASE_URL > SUPPLY_SHIELD_DB_HOST/_USER/_PASSWORD/_NAME/_PORT
(MySQL) > SUPPLY_SHIELD_DB (SQLite path) > default SQLite file.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import (Boolean, Column, DateTime, Float, ForeignKey, Integer, MetaData, String, Table, Text,
                        create_engine, delete, func, insert, select, text)
from sqlalchemy.dialects import mysql
from sqlalchemy.engine import URL, Engine, make_url
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.pool import StaticPool

LongText = Text().with_variant(mysql.LONGTEXT(), "mysql")
TABLE_OPTS = {"mysql_charset": "utf8mb4", "mysql_collate": "utf8mb4_unicode_ci", "mysql_engine": "InnoDB"}

metadata = MetaData()

scans = Table(
    "scans", metadata,
    Column("id", String(32), primary_key=True),
    Column("project", String(200), nullable=False, index=True),
    Column("created_at", DateTime, nullable=False, index=True),
    Column("risk_index", Float, nullable=False),
    Column("grade", String(1), nullable=False),
    Column("dependencies", Integer, nullable=False),
    Column("vulnerable", Integer, nullable=False),
    Column("vulnerabilities", Integer, nullable=False),
    Column("typosquats", Integer, nullable=False),
    Column("malicious", Integer, nullable=False),
    Column("critical", Integer, nullable=False),
    Column("high", Integer, nullable=False),
    Column("medium", Integer, nullable=False),
    Column("low", Integer, nullable=False),
    Column("gate_threshold", String(10), nullable=False),
    Column("gate_passed", Boolean, nullable=False),
    Column("osv_status", String(10), nullable=False),
    Column("summary", LongText, nullable=False),
    Column("data", LongText, nullable=False),
    **TABLE_OPTS,
)

# One row per dependency of each scan: makes ad-hoc SQL (e.g. in MySQL Workbench) easy.
findings = Table(
    "scan_findings", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("scan_id", String(32), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("ecosystem", String(40), nullable=False),
    Column("name", String(300), nullable=False, index=True),
    Column("version", String(100)),
    Column("purl", String(500), nullable=False),
    Column("direct", Boolean, nullable=False),
    Column("dev", Boolean, nullable=False),
    Column("risk_score", Float, nullable=False),
    Column("risk_level", String(10), nullable=False, index=True),
    Column("vulnerabilities", Integer, nullable=False),
    Column("max_cvss", Float),
    Column("fix_version", String(100)),
    Column("typosquat_target", String(300)),
    Column("malicious", Boolean, nullable=False),
    **TABLE_OPTS,
)

osv_cache = Table(
    "osv_cache", metadata,
    Column("cache_key", String(64), primary_key=True),  # sha256 of the logical key
    Column("label", String(500), nullable=False),         # readable key, e.g. "v:GHSA-xxxx"
    Column("value", LongText, nullable=False),
    Column("fetched_at", DateTime, nullable=False, index=True),
    **TABLE_OPTS,
)

# Convenience views for SQL clients such as MySQL Workbench / Adminer.
VIEWS = {
    "v_project_trends": """
        SELECT project, created_at, risk_index, grade, dependencies, vulnerabilities,
               critical, high, medium, low, malicious, typosquats, gate_passed
        FROM scans""",
    "v_latest_risky_packages": """
        SELECT s.project, s.created_at, f.ecosystem, f.name, f.version, f.risk_score, f.risk_level,
               f.vulnerabilities, f.max_cvss, f.fix_version, f.direct, f.dev, f.typosquat_target, f.malicious
        FROM scan_findings f
        JOIN scans s ON s.id = f.scan_id
        WHERE f.risk_level <> 'none'
          AND s.created_at = (SELECT MAX(s2.created_at) FROM scans s2 WHERE s2.project = s.project)""",
}


def default_database_url() -> str:
    env = os.environ.get("SUPPLY_SHIELD_DATABASE_URL")
    if env:
        return env
    host = os.environ.get("SUPPLY_SHIELD_DB_HOST")
    if host:
        # Built from parts so that special characters in the password are escaped correctly.
        return URL.create(
            "mysql+pymysql",
            username=os.environ.get("SUPPLY_SHIELD_DB_USER", "shield"),
            password=os.environ.get("SUPPLY_SHIELD_DB_PASSWORD", ""),
            host=host,
            port=int(os.environ.get("SUPPLY_SHIELD_DB_PORT", "3306")),
            database=os.environ.get("SUPPLY_SHIELD_DB_NAME", "supply_shield"),
            query={"charset": "utf8mb4"},
        ).render_as_string(hide_password=False)
    legacy = os.environ.get("SUPPLY_SHIELD_DB")  # plain SQLite path
    path = Path(legacy) if legacy else Path.home() / ".supply-shield" / "history.db"
    return f"sqlite:///{path.as_posix()}"


def _normalize_url(url: str | Path | None) -> str:
    if url is None:
        return default_database_url()
    url = str(url)
    if url == ":memory:":
        return "sqlite://"
    if "://" not in url:
        return f"sqlite:///{Path(url).as_posix()}"
    return url


def _utc_naive(iso: str) -> datetime:
    dt = datetime.fromisoformat(iso)
    if dt.tzinfo:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _iso(dt: datetime) -> str:
    return dt.replace(tzinfo=timezone.utc).isoformat(timespec="seconds")


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


class Store:
    def __init__(self, url: str | Path | None = None, connect_retries: int = 1, retry_delay: float = 2.0):
        self.url = _normalize_url(url)
        self.engine = self._make_engine(self.url)
        for attempt in range(max(1, connect_retries)):
            try:
                self._create_schema()
                break
            except OperationalError as exc:
                if self._create_missing_database(exc):
                    self._create_schema()
                    break
                if attempt == connect_retries - 1:
                    raise
                time.sleep(retry_delay)

    def _create_missing_database(self, exc: OperationalError) -> bool:
        """MySQL error 1049 (unknown database): create it, when the account is allowed to."""
        if self.dialect != "mysql" or getattr(exc.orig, "args", [None])[0] != 1049:
            return False
        url = make_url(self.url)
        name = url.database
        if not name or not re.fullmatch(r"[A-Za-z0-9_$]+", name):
            return False
        server_url = URL.create(url.drivername, username=url.username, password=url.password, host=url.host,
                                port=url.port, query=url.query)  # same server, no database selected
        server = create_engine(server_url, pool_pre_ping=True)
        try:
            with server.begin() as conn:
                conn.execute(text(f"CREATE DATABASE IF NOT EXISTS `{name}` "
                                  "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"))
        except OperationalError:
            return False
        finally:
            server.dispose()
        return True

    @property
    def dialect(self) -> str:
        return self.engine.dialect.name

    @staticmethod
    def _make_engine(url: str) -> Engine:
        if url.startswith("sqlite"):
            if url == "sqlite://":
                return create_engine(url, connect_args={"check_same_thread": False}, poolclass=StaticPool)
            db_path = Path(url.split("sqlite:///", 1)[1])
            db_path.parent.mkdir(parents=True, exist_ok=True)
            return create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})
        return create_engine(url, pool_pre_ping=True, pool_recycle=3600, future=True)

    def _create_schema(self) -> None:
        metadata.create_all(self.engine)
        with self.engine.begin() as conn:
            if self.dialect == "mysql":
                # v1.1: OS ecosystems ("Rocky Linux:9", "openSUSE:Leap 15.5") outgrew VARCHAR(10).
                length = conn.execute(text(
                    "SELECT CHARACTER_MAXIMUM_LENGTH FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()"
                    " AND TABLE_NAME = 'scan_findings' AND COLUMN_NAME = 'ecosystem'")).scalar()
                if length is not None and length < 40:
                    conn.execute(text("ALTER TABLE scan_findings MODIFY ecosystem VARCHAR(40) NOT NULL"))
            for name, sql in VIEWS.items():
                if self.dialect == "mysql":
                    conn.execute(text(f"CREATE OR REPLACE VIEW {name} AS {sql}"))
                else:
                    conn.execute(text(f"DROP VIEW IF EXISTS {name}"))
                    conn.execute(text(f"CREATE VIEW {name} AS {sql}"))

    # ------------------------------------------------------------------ scans

    def save(self, scan: dict[str, Any]) -> None:
        s = scan["summary"]
        row = {
            "id": scan["id"], "project": scan["project"][:200], "created_at": _utc_naive(scan["created_at"]),
            "risk_index": s["risk_index"], "grade": s["grade"], "dependencies": s["dependencies"],
            "vulnerable": s["vulnerable"], "vulnerabilities": s["vulnerabilities"],
            "typosquats": s["typosquats"], "malicious": s["malicious"],
            **{lvl: s["by_level"].get(lvl, 0) for lvl in ("critical", "high", "medium", "low")},
            "gate_threshold": s["gate"]["threshold"], "gate_passed": s["gate"]["passed"],
            "osv_status": scan.get("osv_status", "ok"),
            "summary": json.dumps(s), "data": json.dumps(scan),
        }
        rows = []
        for f in scan["findings"]:
            d = f["dependency"]
            fix = next((r["params"].get("version") for r in f["reasons"] if r["code"] == "reason.fix_available"), None)
            scores = [v["cvss_score"] for v in f["vulnerabilities"] if v["cvss_score"] is not None]
            rows.append({
                "scan_id": scan["id"], "ecosystem": d["ecosystem"], "name": d["name"][:300],
                "version": (d["version"] or None) and d["version"][:100], "purl": d["purl"][:500],
                "direct": d["direct"], "dev": d["dev"], "risk_score": f["risk_score"], "risk_level": f["risk_level"],
                "vulnerabilities": len(f["vulnerabilities"]), "max_cvss": max(scores) if scores else None,
                "fix_version": fix, "typosquat_target": (f["typosquat"] or {}).get("target"),
                "malicious": any(v["malicious"] for v in f["vulnerabilities"]),
            })
        with self.engine.begin() as conn:
            conn.execute(delete(findings).where(findings.c.scan_id == scan["id"]))
            conn.execute(delete(scans).where(scans.c.id == scan["id"]))
            conn.execute(insert(scans), [row])
            if rows:
                conn.execute(insert(findings), rows)

    def list(self, limit: int = 50, project: str | None = None) -> list[dict[str, Any]]:
        q = select(scans.c.id, scans.c.created_at, scans.c.project, scans.c.summary)
        if project:
            q = q.where(scans.c.project == project)
        q = q.order_by(scans.c.created_at.desc()).limit(limit)
        with self.engine.connect() as conn:
            return [{"id": r.id, "created_at": _iso(r.created_at), "project": r.project,
                     "summary": json.loads(r.summary)} for r in conn.execute(q)]

    def get(self, scan_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            data = conn.execute(select(scans.c.data).where(scans.c.id == scan_id)).scalar()
        return json.loads(data) if data else None

    def delete(self, scan_id: str) -> bool:
        with self.engine.begin() as conn:
            conn.execute(delete(findings).where(findings.c.scan_id == scan_id))
            return conn.execute(delete(scans).where(scans.c.id == scan_id)).rowcount > 0

    # ------------------------------------------------------------------ trends

    def projects(self) -> list[dict[str, Any]]:
        latest = (select(scans.c.project, func.max(scans.c.created_at).label("last"), func.count().label("n"))
                  .group_by(scans.c.project).subquery())
        q = (select(latest.c.project, latest.c.last, latest.c.n, scans.c.risk_index, scans.c.grade)
             .join(scans, (scans.c.project == latest.c.project) & (scans.c.created_at == latest.c.last))
             .order_by(latest.c.last.desc()))
        out: dict[str, dict] = {}
        with self.engine.connect() as conn:
            for r in conn.execute(q):
                out.setdefault(r.project, {"project": r.project, "scans": r.n, "last_scan": _iso(r.last),
                                           "risk_index": r.risk_index, "grade": r.grade})
        return list(out.values())

    def trends(self, project: str, limit: int = 100) -> list[dict[str, Any]]:
        cols = [scans.c.id, scans.c.created_at, scans.c.risk_index, scans.c.grade, scans.c.dependencies,
                scans.c.vulnerabilities, scans.c.critical, scans.c.high, scans.c.medium, scans.c.low,
                scans.c.malicious, scans.c.typosquats, scans.c.gate_passed]
        q = select(*cols).where(scans.c.project == project).order_by(scans.c.created_at.desc()).limit(limit)
        with self.engine.connect() as conn:
            rows = list(conn.execute(q))
        return [{**r._asdict(), "created_at": _iso(r.created_at), "gate_passed": bool(r.gate_passed)}
                for r in reversed(rows)]

    # ------------------------------------------------------------------ OSV cache

    def cache_get_many(self, keys: Iterable[str], ttl_seconds: int) -> dict[str, Any]:
        keys = list(keys)
        if not keys or ttl_seconds <= 0:
            return {}
        by_hash = {_hash(k): k for k in keys}
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=ttl_seconds)
        found: dict[str, Any] = {}
        hashes = list(by_hash)
        with self.engine.connect() as conn:
            for i in range(0, len(hashes), 500):
                q = select(osv_cache.c.cache_key, osv_cache.c.value).where(
                    osv_cache.c.cache_key.in_(hashes[i:i + 500]), osv_cache.c.fetched_at >= cutoff)
                for r in conn.execute(q):
                    found[by_hash[r.cache_key]] = json.loads(r.value)
        return found

    def cache_put_many(self, items: dict[str, Any]) -> None:
        if not items:
            return
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        rows = [{"cache_key": _hash(k), "label": k[:500], "value": json.dumps(v), "fetched_at": now}
                for k, v in items.items()]
        try:
            with self.engine.begin() as conn:
                conn.execute(delete(osv_cache).where(osv_cache.c.cache_key.in_([r["cache_key"] for r in rows])))
                conn.execute(insert(osv_cache), rows)
        except IntegrityError:
            pass  # a concurrent scan cached the same entries first

    def cache_purge(self, older_than_seconds: int = 0) -> int:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=older_than_seconds)
        with self.engine.begin() as conn:
            return conn.execute(delete(osv_cache).where(osv_cache.c.fetched_at <= cutoff)).rowcount
