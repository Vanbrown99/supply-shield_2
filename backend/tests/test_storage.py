"""Persistence tests. They run on SQLite, and also on MySQL when SUPPLY_SHIELD_TEST_DATABASE_URL is set, e.g.
mysql+pymysql://shield:<password>@127.0.0.1:3306/supply_shield?charset=utf8mb4
"""

import os
import time
import uuid

import pytest
from sqlalchemy import text

from supply_shield.config import Settings
from supply_shield.models import Dependency
from supply_shield.osv import OSVClient
from supply_shield.scanner import scan_files
from supply_shield.storage import Store, default_database_url

BACKENDS = ["sqlite"] + (["mysql"] if os.environ.get("SUPPLY_SHIELD_TEST_DATABASE_URL") else [])


@pytest.fixture(params=BACKENDS)
def store(request, tmp_path):
    if request.param == "sqlite":
        yield Store(tmp_path / "t.db")
        return
    s = Store(os.environ["SUPPLY_SHIELD_TEST_DATABASE_URL"])
    yield s
    with s.engine.begin() as conn:  # leave the shared MySQL database clean
        conn.execute(text("DELETE FROM scan_findings WHERE scan_id LIKE 't%'"))
        conn.execute(text("DELETE FROM scans WHERE id LIKE 't%'"))
        conn.execute(text("DELETE FROM osv_cache WHERE label LIKE 'test:%'"))


def make_scan(fake_osv, npm_lock, project, when):
    scan = scan_files({"package-lock.json": npm_lock}, Settings(), project, client=fake_osv)
    scan["id"] = "t" + uuid.uuid4().hex[:11]
    scan["created_at"] = when
    return scan


def test_scan_roundtrip_and_findings_table(store, fake_osv, npm_lock):
    project = "p-" + uuid.uuid4().hex[:6]
    scan = make_scan(fake_osv, npm_lock, project, "2026-01-01T10:00:00+00:00")
    store.save(scan)
    assert store.get(scan["id"]) == scan
    assert store.list(project=project)[0]["created_at"] == "2026-01-01T10:00:00+00:00"
    with store.engine.connect() as conn:
        rows = conn.execute(text("SELECT name, risk_level, malicious, fix_version FROM scan_findings "
                                 "WHERE scan_id = :i ORDER BY risk_score DESC"), {"i": scan["id"]}).all()
        risky = conn.execute(text("SELECT name FROM v_latest_risky_packages WHERE project = :p"),
                             {"p": project}).scalars().all()
    assert len(rows) == len(scan["findings"])
    assert rows[0].name == "axois" and rows[0].malicious
    assert any(r.name == "lodash" and r.fix_version == "4.17.21" for r in rows)
    assert "axois" in risky and "jest" not in risky
    store.save(scan)  # re-saving the same id replaces instead of duplicating
    assert len(store.list(project=project)) == 1
    assert store.delete(scan["id"]) and store.get(scan["id"]) is None and not store.delete(scan["id"])


def test_projects_and_trends(store, fake_osv, npm_lock):
    project = "p-" + uuid.uuid4().hex[:6]
    for day in ("03", "01", "02"):
        store.save(make_scan(fake_osv, npm_lock, project, f"2026-02-{day}T08:00:00+00:00"))
    points = store.trends(project)
    assert [p["created_at"][:10] for p in points] == ["2026-02-01", "2026-02-02", "2026-02-03"]
    assert points[-1]["grade"] == "F" and points[-1]["malicious"] == 1 and points[-1]["gate_passed"] is False
    info = next(p for p in store.projects() if p["project"] == project)
    assert info["scans"] == 3 and info["last_scan"].startswith("2026-02-03")


def test_cache_ttl_and_purge(store):
    key = "test:" + uuid.uuid4().hex
    store.cache_put_many({key: {"ids": ["A"]}})
    assert store.cache_get_many([key, "test:missing"], ttl_seconds=60) == {key: {"ids": ["A"]}}
    assert store.cache_get_many([key], ttl_seconds=0) == {}
    store.cache_put_many({key: ["B"]})  # overwrite
    assert store.cache_get_many([key], 60)[key] == ["B"]
    time.sleep(2.1)  # MySQL DATETIME rounds to the second: wait well past a 1 s TTL
    assert store.cache_get_many([key], ttl_seconds=1) == {}


def test_osv_client_uses_database_cache(store):
    calls = []

    class CountingClient(OSVClient):
        def _request(self, method, path, body=None):
            calls.append(path)
            if path == "/v1/querybatch":
                return {"results": [{"vulns": [{"id": "TEST-1"}]}]}
            return {"id": "TEST-1", "summary": "x"}

    name = "pkg-" + uuid.uuid4().hex[:8]
    dep = Dependency(name, "1.0.0", "npm")
    for _ in range(2):
        client = CountingClient(cache=store, ttl_hours=1)
        ids = client.query_ids([dep])
        vulns, failed = client.get_vulns(set(ids[dep.key]))
        assert vulns["TEST-1"]["summary"] == "x" and not failed
    assert calls == ["/v1/querybatch", "/v1/vulns/TEST-1"], "second run must be served from the cache"
    with store.engine.begin() as conn:
        conn.execute(text("UPDATE osv_cache SET label = CONCAT('test:', label) WHERE label LIKE :l")
                     if store.dialect == "mysql" else
                     text("UPDATE osv_cache SET label = 'test:' || label WHERE label LIKE :l"), {"l": f"%{name}%"})
        conn.execute(text("UPDATE osv_cache SET label = 'test:v:TEST-1' WHERE label = 'v:TEST-1'"))


def test_long_os_ecosystem_names_are_stored(store):
    from supply_shield.scanner import assemble
    from supply_shield.models import Dependency, Finding
    scan = assemble([Finding(Dependency("openssl-3", "3.0.8-150500.5.8.1", "openSUSE:Leap 15.5"))], Settings(),
                    "p-" + uuid.uuid4().hex[:6], "host", "ok")
    scan["id"] = "t" + uuid.uuid4().hex[:11]
    store.save(scan)  # MySQL: requires the VARCHAR(40) migration of scan_findings.ecosystem
    with store.engine.connect() as conn:
        eco = conn.execute(text("SELECT ecosystem FROM scan_findings WHERE scan_id = :i"), {"i": scan["id"]}).scalar()
    assert eco == "openSUSE:Leap 15.5"


def test_missing_mysql_database_is_created():
    url = os.environ.get("SUPPLY_SHIELD_TEST_DATABASE_URL")
    if not url or not url.startswith("mysql"):
        pytest.skip("MySQL only")
    from sqlalchemy.engine import make_url
    name = "ss_autotest_" + uuid.uuid4().hex[:8]
    store = Store(make_url(url).set(database=name).render_as_string(hide_password=False))
    try:
        assert store.list() == [] and store.dialect == "mysql"
    finally:
        with store.engine.begin() as conn:
            conn.execute(text(f"DROP DATABASE `{name}`"))
        store.engine.dispose()


def test_database_url_resolution(monkeypatch, tmp_path):
    for var in ("SUPPLY_SHIELD_DATABASE_URL", "SUPPLY_SHIELD_DB_HOST", "SUPPLY_SHIELD_DB"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SUPPLY_SHIELD_DB", str(tmp_path / "x.db"))
    assert default_database_url().startswith("sqlite:///") and default_database_url().endswith("x.db")
    monkeypatch.setenv("SUPPLY_SHIELD_DB_HOST", "db")
    monkeypatch.setenv("SUPPLY_SHIELD_DB_PASSWORD", "p@ss:w/rd")
    url = default_database_url()
    assert url.startswith("mysql+pymysql://shield:p%40ss%3Aw%2Frd@db:3306/supply_shield")
    monkeypatch.setenv("SUPPLY_SHIELD_DATABASE_URL", "sqlite://")
    assert default_database_url() == "sqlite://"
