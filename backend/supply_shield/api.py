"""REST API (FastAPI) that also serves the built web dashboard."""

from __future__ import annotations

import base64
import binascii
import json
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .config import load_settings, save_settings
from .exporters import cyclonedx, sarif
from .i18n import SUPPORTED_LANGUAGES, catalog, normalize_language
from .scanner import scan_files
from .storage import Store

DASHBOARD_DIST = Path(__file__).resolve().parents[2] / "dashboard" / "dist"
MAX_FILES = 2000
MAX_TOTAL_CHARS = 150_000_000


class ManifestFile(BaseModel):
    name: str = Field(max_length=1000)
    content: str
    # Text files are sent as-is; archives and other binary files as base64.
    encoding: Literal["utf-8", "base64"] = "utf-8"


class ScanRequest(BaseModel):
    project: str = Field(default="project", max_length=200)
    files: list[ManifestFile]
    save: bool = True


def create_app(config_dir: str | Path | None = None, store: Store | None = None,
               osv_client: Any = None, dashboard_dir: Path | None = DASHBOARD_DIST) -> FastAPI:
    app = FastAPI(title="Supply-Shield API", version=__version__)
    db = store or Store()

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__, "database": db.dialect}

    @app.get("/api/settings")
    def get_settings() -> dict:
        return load_settings(config_dir).to_dict()

    @app.put("/api/settings")
    def put_settings(body: dict[str, Any]) -> dict:
        s = load_settings(config_dir)
        try:
            s.update(body)
        except (ValueError, TypeError) as exc:
            raise HTTPException(422, str(exc))
        save_settings(s, config_dir)
        return s.to_dict()

    @app.get("/api/i18n/{lang}")
    def get_catalog(lang: str) -> dict:
        if lang not in SUPPORTED_LANGUAGES:
            raise HTTPException(404, "unsupported language")
        return catalog(lang)

    @app.post("/api/scan")
    def scan(req: ScanRequest) -> dict:
        if not req.files or len(req.files) > MAX_FILES:
            raise HTTPException(422, f"between 1 and {MAX_FILES} files are required")
        if sum(len(f.content) for f in req.files) > MAX_TOTAL_CHARS:
            raise HTTPException(413, "files too large")
        files: dict[str, str | bytes] = {}
        for f in req.files:
            if f.encoding == "base64":
                try:
                    files[f.name] = base64.b64decode(f.content, validate=True)
                except (binascii.Error, ValueError):
                    raise HTTPException(422, f"invalid base64 content: {f.name}")
            else:
                files[f.name] = f.content
        result = scan_files(files, load_settings(config_dir), project=req.project, client=osv_client, cache=db)
        if not result["parsed_files"] and not result["findings"]:
            ignored = ", ".join(s["file"] for s in result["skipped_files"][:10])
            raise HTTPException(422, "no supported dependency file found" + (f" (ignored: {ignored})" if ignored else ""))
        if req.save:
            db.save(result)
        return result

    @app.get("/api/scans")
    def list_scans(limit: int = 50, project: str | None = None) -> list[dict]:
        return db.list(min(max(limit, 1), 500), project)

    @app.post("/api/scans/import")
    def import_scan(scan: dict[str, Any]) -> dict:
        """Store a report produced elsewhere (e.g. `supply-shield net-scan --push`)."""
        required = {"id": str, "created_at": str, "project": str, "summary": dict, "findings": list}
        if any(not isinstance(scan.get(k), typ) for k, typ in required.items()) or \
                not isinstance(scan["summary"].get("gate"), dict) or "risk_index" not in scan["summary"]:
            raise HTTPException(422, "not a Supply-Shield scan report")
        if len(json.dumps(scan)) > MAX_TOTAL_CHARS:
            raise HTTPException(413, "report too large")
        scan["project"] = scan["project"][:200]
        try:
            db.save(scan)
        except (KeyError, TypeError, ValueError) as exc:
            raise HTTPException(422, f"incomplete scan report: {exc}")
        return scan

    @app.get("/api/projects")
    def list_projects() -> list[dict]:
        return db.projects()

    @app.get("/api/trends")
    def trends(project: str, limit: int = 100) -> list[dict]:
        return db.trends(project, min(max(limit, 1), 1000))

    def _get(scan_id: str) -> dict:
        scan_ = db.get(scan_id)
        if not scan_:
            raise HTTPException(404, "scan not found")
        return scan_

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str) -> dict:
        return _get(scan_id)

    @app.delete("/api/scans/{scan_id}")
    def delete_scan(scan_id: str) -> dict:
        if not db.delete(scan_id):
            raise HTTPException(404, "scan not found")
        return {"deleted": scan_id}

    @app.get("/api/scans/{scan_id}/sbom")
    def get_sbom(scan_id: str) -> dict:
        return cyclonedx(_get(scan_id))

    @app.get("/api/scans/{scan_id}/sarif")
    def get_sarif(scan_id: str, lang: str | None = None) -> dict:
        return sarif(_get(scan_id), normalize_language(lang or load_settings(config_dir).language))

    if dashboard_dir and (dashboard_dir / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=dashboard_dir / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str) -> FileResponse:
            if path.startswith("api/"):
                raise HTTPException(404)
            return FileResponse(dashboard_dir / "index.html")

    return app
