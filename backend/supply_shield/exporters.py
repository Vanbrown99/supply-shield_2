"""Exporters: CycloneDX 1.5 SBOM (with VEX-style vulnerabilities) and SARIF 2.1.0 for CI."""

from __future__ import annotations

import uuid
from typing import Any

from . import __version__
from .i18n import t

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "none": "none"}


def cyclonedx(scan: dict[str, Any]) -> dict[str, Any]:
    components, vulns = [], []
    for f in scan["findings"]:
        d = f["dependency"]
        if d["ecosystem"] == "Network":
            continue  # services found by network checks are not software components
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": d["purl"],
            "name": d["name"],
            "purl": d["purl"],
            "scope": "optional" if d["dev"] else "required",
            "properties": [
                {"name": "supply-shield:ecosystem", "value": d["ecosystem"]},
                {"name": "supply-shield:direct", "value": str(d["direct"]).lower()},
                {"name": "supply-shield:risk-score", "value": str(f["risk_score"])},
                {"name": "supply-shield:risk-level", "value": f["risk_level"]},
            ],
        }
        if d["version"]:
            comp["version"] = d["version"]
        if d["ecosystem"] == "Maven" and ":" in d["name"]:
            comp["group"], comp["name"] = d["name"].split(":", 1)
        components.append(comp)
        for v in f["vulnerabilities"]:
            rating: dict[str, Any] = {"severity": v["severity"], "source": {"name": "OSV"}}
            if v["cvss_score"] is not None:
                rating["score"] = v["cvss_score"]
            if v["cvss_vector"]:
                rating["vector"] = v["cvss_vector"]
                rating["method"] = ("CVSSv4" if v["cvss_vector"].startswith("CVSS:4")
                                    else "CVSSv31" if v["cvss_vector"].startswith("CVSS:3") else "CVSSv2")
            entry: dict[str, Any] = {
                "bom-ref": f"{v['id']}@{d['purl']}",
                "id": v["id"],
                "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{v['id']}"},
                "ratings": [rating],
                "description": v["summary"],
                "affects": [{"ref": d["purl"]}],
            }
            if v["fixed_versions"]:
                entry["recommendation"] = "Upgrade to " + ", ".join(v["fixed_versions"])
            if v["aliases"]:
                entry["references"] = [{"id": a, "source": {"name": "alias"}} for a in v["aliases"]]
            vulns.append(entry)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": scan["created_at"],
            "tools": {"components": [{"type": "application", "name": "supply-shield", "version": __version__}]},
            "component": {"type": "application", "name": scan["project"], "bom-ref": "root"},
        },
        "components": components,
        "dependencies": [{"ref": "root", "dependsOn": [c["bom-ref"] for c in components
                                                         if any(p["name"] == "supply-shield:direct"
                                                                and p["value"] == "true"
                                                                for p in c["properties"])]}],
        "vulnerabilities": vulns,
    }


def sarif(scan: dict[str, Any], lang: str) -> dict[str, Any]:
    rules: dict[str, dict] = {}
    results = []
    for f in scan["findings"]:
        if f["risk_level"] == "none":
            continue
        d = f["dependency"]
        ids = [v["id"] for v in f["vulnerabilities"]] or (["TYPOSQUAT"] if f["typosquat"] else ["UNPINNED"])
        for rid in ids:
            rules.setdefault(rid, {"id": rid, "helpUri": f"https://osv.dev/vulnerability/{rid}"
                                   if rid not in ("TYPOSQUAT", "UNPINNED") and not rid.startswith("SS-") else None})
            results.append({
                "ruleId": rid,
                "level": SARIF_LEVEL[f["risk_level"]],
                "message": {"text": t("sarif.message", lang, name=d["name"], version=d["version"] or "*",
                                      score=f["risk_score"], level=t(f"level.{f['risk_level']}", lang))},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": d["source"] or "."}}}],
                "properties": {"risk-score": f["risk_score"], "purl": d["purl"]},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Supply-Shield", "version": __version__,
                                "rules": [{k: v for k, v in r.items() if v} for r in rules.values()]}},
            "results": results,
        }],
    }
