import json
from pathlib import Path

import pytest

from supply_shield.config import Settings

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


class FakeOSV:
    """In-memory stand-in for OSVClient so tests never hit the network."""

    def __init__(self, db: dict[str, list[dict]]):
        self.db = db  # "name@version" -> list of raw OSV records

    def query_ids(self, deps):
        return {d.key: [v["id"] for v in self.db.get(f"{d.name}@{d.version}", [])] for d in deps if d.version}

    def get_vulns(self, ids):
        allv = {v["id"]: v for vs in self.db.values() for v in vs}
        return {i: allv[i] for i in ids if i in allv}, []


def osv_record(vid, pkg, eco, vector=None, fixed=None, aliases=None):
    rec = {"id": vid, "summary": f"{vid} summary", "aliases": aliases or [],
           "affected": [{"package": {"name": pkg, "ecosystem": eco},
                         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]
                                     + ([{"fixed": fixed}] if fixed else [])}]}]}
    if vector:
        rec["severity"] = [{"type": "CVSS_V3", "score": vector}]
    return rec


CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8


@pytest.fixture
def fake_osv():
    return FakeOSV({
        "lodash@4.17.15": [osv_record("GHSA-lodash", "lodash", "npm", CRIT, "4.17.21", ["CVE-2021-23337"]),
                           osv_record("CVE-2021-23337", "lodash", "npm", None, "4.17.21")],
        "minimist@1.2.5": [osv_record("GHSA-mini", "minimist", "npm", CRIT, "1.2.6")],
        "axois@0.0.1": [{"id": "MAL-2025-1", "summary": "Malicious code in axois", "affected": []}],
    })


@pytest.fixture
def settings():
    return Settings()


@pytest.fixture
def client(tmp_path, fake_osv, monkeypatch):
    from fastapi.testclient import TestClient

    from supply_shield.api import create_app
    from supply_shield.storage import Store
    monkeypatch.delenv("SUPPLY_SHIELD_LANG", raising=False)
    monkeypatch.delenv("SUPPLY_SHIELD_CONFIG", raising=False)
    app = create_app(config_dir=tmp_path, store=Store(tmp_path / "h.db"), osv_client=fake_osv, dashboard_dir=None)
    return TestClient(app)


@pytest.fixture
def npm_lock():
    return (EXAMPLES / "npm" / "package-lock.json").read_text(encoding="utf-8")


def load_example(eco: str, name: str) -> str:
    return (EXAMPLES / eco / name).read_text(encoding="utf-8")


__all__ = ["json", "load_example", "osv_record", "FakeOSV", "CRIT"]
