import json
import re

import pytest
from fastapi.testclient import TestClient

from conftest import load_example

from supply_shield.api import create_app
from supply_shield.cli import main
from supply_shield.config import Settings, load_settings
from supply_shield.exporters import cyclonedx, sarif
from supply_shield.i18n import catalog, t
from supply_shield.scanner import scan_files
from supply_shield.storage import Store


def test_scan_pipeline_with_gate(fake_osv, settings, npm_lock):
    scan = scan_files({"package-lock.json": npm_lock}, settings, "demo", client=fake_osv)
    s = scan["summary"]
    assert scan["osv_status"] == "ok"
    assert s["malicious"] == 1 and s["typosquats"] == 1
    assert s["vulnerabilities"] == 3, "4 OSV records, CVE alias merged into its GHSA"
    assert scan["findings"][0]["dependency"]["name"] == "axois"
    assert s["grade"] == "F" and not s["gate"]["passed"]

    settings.fail_on = "none"
    assert scan_files({"package-lock.json": npm_lock}, settings, client=fake_osv)["summary"]["gate"]["passed"]


def test_offline_and_exclude_dev(npm_lock):
    s = Settings(offline=True, include_dev=False)
    scan = scan_files({"package-lock.json": npm_lock}, s)
    assert scan["osv_status"] == "offline"
    assert all(not f["dependency"]["dev"] for f in scan["findings"])
    assert scan["summary"]["typosquats"] == 1  # heuristics still run offline


def test_cyclonedx_and_sarif(fake_osv, settings, npm_lock):
    scan = scan_files({"package-lock.json": npm_lock}, settings, "demo", client=fake_osv)
    bom = cyclonedx(scan)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    purls = {c["purl"] for c in bom["components"]}
    assert "pkg:npm/lodash@4.17.15" in purls
    assert {v["id"] for v in bom["vulnerabilities"]} >= {"GHSA-lodash", "MAL-2025-1"}
    lodash = next(v for v in bom["vulnerabilities"] if v["id"] == "GHSA-lodash")
    assert lodash["ratings"][0]["score"] == 9.8 and lodash["affects"] == [{"ref": "pkg:npm/lodash@4.17.15"}]

    fr = sarif(scan, "fr")["runs"][0]["results"]
    en = sarif(scan, "en")["runs"][0]["results"]
    assert "risque critique" in fr[0]["message"]["text"]
    assert "critical risk" in en[0]["message"]["text"]


def test_catalogs_are_complete_and_placeholders_match():
    fr, en = catalog("fr"), catalog("en")
    assert fr.keys() == en.keys()
    ph = re.compile(r"\{(\w+)\}")
    for k in fr:
        assert set(ph.findall(fr[k])) == set(ph.findall(en[k])), k
        # catches accents lost to a wrong encoding ("Vuln?rabilit?s")
        assert not re.search(r"(?:^|\w)\?\w", fr[k] + " " + en[k]), k
    assert t("level.high", "en") == "high" and t("level.high", "fr") == "élevé"
    assert t("level.high", "de") == "élevé", "unsupported language falls back to the default (fr)"


def test_language_setting_resolution(tmp_path, monkeypatch):
    (tmp_path / "supply-shield.json").write_text('{"language": "en"}', encoding="utf-8")
    monkeypatch.delenv("SUPPLY_SHIELD_LANG", raising=False)
    monkeypatch.delenv("SUPPLY_SHIELD_CONFIG", raising=False)
    assert load_settings(tmp_path).language == "en"
    assert load_settings(tmp_path, language="fr").language == "fr"
    monkeypatch.setenv("SUPPLY_SHIELD_LANG", "fr-FR")
    assert load_settings(tmp_path).language == "fr"
    with pytest.raises(ValueError):
        Settings().update({"fail_on": "bogus"})


def test_cli_language_and_exit_codes(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("SUPPLY_SHIELD_LANG", raising=False)
    monkeypatch.delenv("SUPPLY_SHIELD_CONFIG", raising=False)
    monkeypatch.setenv("SUPPLY_SHIELD_DATABASE_URL", f"sqlite:///{(tmp_path / 'cli.db').as_posix()}")
    (tmp_path / "requirements.txt").write_text("reqeusts==1.0.0\n", encoding="utf-8")
    cfg = ["--config-dir", str(tmp_path)]

    assert main(cfg + ["config", "--set", "language=en", "--set", "fail_on=medium"]) == 0
    assert json.loads((tmp_path / "supply-shield.json").read_text())["language"] == "en"
    capsys.readouterr()

    assert main(cfg + ["scan", str(tmp_path), "--offline", "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "CI gate failed" in out and "popular package" in out

    assert main(cfg + ["scan", str(tmp_path), "--offline", "--no-color", "--lang", "fr"]) == 1
    assert "Barrière CI échouée" in capsys.readouterr().out

    (tmp_path / "notes.txt").write_text("just notes", encoding="utf-8")
    assert main(cfg + ["scan", str(tmp_path / "notes.txt"), "--offline", "--no-color", "--lang", "en"]) == 0
    assert "Ignored files (1)" in capsys.readouterr().out

    sbom = tmp_path / "bom.json"
    assert main(cfg + ["scan", str(tmp_path), "--offline", "--fail-on", "critical", "--sbom", str(sbom)]) == 0
    assert json.loads(sbom.read_text())["bomFormat"] == "CycloneDX"
    assert main(cfg + ["scan", str(tmp_path / "missing")]) == 2


def test_collect_files_exclude_and_skip_dirs(tmp_path):
    from supply_shield.scanner import collect_files
    for rel in ("app/go.mod", "examples/x/go.mod", "node_modules/a/package.json"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("module x\n", encoding="utf-8")
    assert set(collect_files(tmp_path, ["examples/*"])) == {"app/go.mod"}




def test_api_settings_roundtrip(client, tmp_path):
    assert client.get("/api/settings").json()["language"] == "fr"
    r = client.put("/api/settings", json={"language": "en", "weights": {"dev_factor": 0.5}})
    assert r.status_code == 200 and r.json()["weights"]["dev_factor"] == 0.5
    assert json.loads((tmp_path / "supply-shield.json").read_text())["language"] == "en"
    assert client.put("/api/settings", json={"fail_on": "nope"}).status_code == 422
    assert client.get("/api/i18n/en").json()["nav.scan"] == "Scan"
    assert client.get("/api/i18n/xx").status_code == 404


def test_api_scan_history_and_exports(client, npm_lock):
    r = client.post("/api/scan", json={"project": "demo", "files": [
        {"name": "package-lock.json", "content": npm_lock},
        {"name": "go.mod", "content": load_example("go", "go.mod")}]})
    assert r.status_code == 200
    scan = r.json()
    assert set(scan["summary"]["by_ecosystem"]) == {"npm", "Go"}
    assert client.get("/api/scans").json()[0]["id"] == scan["id"]
    assert client.get("/api/projects").json()[0]["project"] == "demo"
    assert client.get("/api/trends?project=demo").json()[0]["id"] == scan["id"]
    assert client.get("/api/health").json()["database"] == "sqlite"
    assert client.get(f"/api/scans/{scan['id']}/sbom").json()["bomFormat"] == "CycloneDX"
    assert client.get(f"/api/scans/{scan['id']}/sarif?lang=en").json()["version"] == "2.1.0"
    assert client.delete(f"/api/scans/{scan['id']}").status_code == 200
    assert client.get(f"/api/scans/{scan['id']}").status_code == 404


def test_api_rejects_unsupported_input(client):
    assert client.post("/api/scan", json={"files": []}).status_code == 422
    assert client.post("/api/scan", json={"files": [{"name": "a.md", "content": "x"}]}).status_code == 422
