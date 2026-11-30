"""Command line interface. Exit codes: 0 = gate passed, 1 = gate failed, 2 = usage/scan error."""

from __future__ import annotations

import argparse
import base64
import json
import socket
import sys
from pathlib import Path

from . import __version__
from .config import load_settings, save_settings
from .exporters import cyclonedx, sarif
from .i18n import SUPPORTED_LANGUAGES, t
from .models import LEVELS
from .scanner import collect_files, scan_files

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "none": "\033[32m"}
RESET = "\033[0m"


def reason_text(reason: dict, lang: str) -> str:
    params = dict(reason["params"])
    if "technique" in params:
        params["technique"] = t(f"technique.{params['technique']}", lang)
    return t(reason["code"], lang, **params)


def skip_text(skipped: dict, lang: str) -> str:
    return t(f"skip.{skipped['reason']}", lang, **{k: v for k, v in skipped.items() if k not in ("file", "reason")})


def render_table(scan: dict, lang: str, color: bool, show_all: bool) -> str:
    s = scan["summary"]
    network = scan.get("kind") == "network"
    labels = (("summary.services", "summary.services_with_issues", "summary.issues") if network
              else ("summary.dependencies", "summary.vulnerable", "summary.vulnerabilities"))
    out = [
        "",
        f"  Supply-Shield {__version__} — {t('cli.report_title', lang)}: {scan['project']}",
        "  " + "─" * 70,
        f"  {t(labels[0], lang)}: {s['dependencies']}   "
        f"{t(labels[1], lang)}: {s['vulnerable']}   "
        f"{t(labels[2], lang)}: {s['vulnerabilities']}"
        + ("" if network else f"   {t('summary.typosquats', lang)}: {s['typosquats']}"),
        f"  {t('summary.risk_index', lang)}: {s['risk_index']}/100   {t('summary.grade', lang)}: {s['grade']}",
        "",
    ]
    rows = [f for f in scan["findings"] if show_all or f["risk_level"] != "none"]
    if not rows:
        out.append("  " + t("cli.no_findings", lang))
    for f in rows:
        d, lvl = f["dependency"], f["risk_level"]
        label = t(f"level.{lvl}", lang).upper()
        label = f"{COLORS[lvl]}{label:<9}{RESET}" if color else f"{label:<9}"
        ident = f"{d['name']} {d['version']}".rstrip() if d["ecosystem"] == "Network" else \
            f"{d['name']}@{d['version'] or '*'}"
        out.append(f"  {label} {f['risk_score']:>5}  [{d['ecosystem']}] {ident}")
        for r in f["reasons"]:
            out.append(f"      · {reason_text(r, lang)}")
        for v in f["vulnerabilities"][:5]:
            summary = t(v["summary"], lang, **(v.get("summary_params") or {}))
            out.append(f"      - {v['id']} ({v['cvss_score'] if v['cvss_score'] is not None else '?'}) {summary[:90]}")
        if len(f["vulnerabilities"]) > 5:
            out.append("      " + t("cli.more_vulns", lang, count=len(f["vulnerabilities"]) - 5))
    for e in scan["errors"]:
        out.append(f"  ! {t('cli.error', lang)} {e['file']}: {e['error']}")
    skipped = scan.get("skipped_files") or []
    if skipped:
        out.append("")
        out.append("  " + t("cli.skipped_title", lang, count=len(skipped)))
        for item in skipped[:30]:
            out.append(f"    - {item['file']}: {skip_text(item, lang)}")
        if len(skipped) > 30:
            out.append("    " + t("cli.more_vulns", lang, count=len(skipped) - 30))
    g = s["gate"]
    out.append("")
    if g["threshold"] == "none":
        out.append("  " + t("gate.disabled", lang))
    elif g["passed"]:
        out.append("  ✔ " + t("gate.passed", lang, threshold=t(f"level.{g['threshold']}", lang)))
    else:
        out.append("  ✖ " + t("gate.failed", lang, count=g["failing"], threshold=t(f"level.{g['threshold']}", lang)))
    return "\n".join(out) + "\n"


def cmd_scan(args: argparse.Namespace) -> int:
    settings = load_settings(args.config_dir, language=args.lang, fail_on=args.fail_on,
                             offline=True if args.offline else None,
                             include_dev=False if args.no_dev else None,
                             source_imports=False if args.no_source else None)
    lang = settings.language
    target = Path(args.path)
    if not target.exists():
        print(t("cli.path_missing", lang, path=args.path), file=sys.stderr)
        return 2
    files = collect_files(target, args.exclude, include_source=settings.source_imports)
    if not files:
        print(t("cli.no_manifest", lang, path=args.path), file=sys.stderr)
        return 2
    return _run_files(files, settings, args, args.project or target.resolve().name, "dependencies")


def _open_store(lang: str):
    try:
        from .storage import Store
        return Store()
    except Exception as exc:  # database unavailable: scan anyway, without cache/history
        print(t("cli.db_unavailable", lang, error=exc.__class__.__name__), file=sys.stderr)
        return None


def _post(url: str, path: str, body: dict) -> dict:
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url.rstrip("/") + path, json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=900) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"{exc.code} {exc.read().decode('utf-8', 'replace')[:300]}") from exc


def _run_files(files: dict, settings, args: argparse.Namespace, project: str, kind: str,
               extra_errors: list[dict] | None = None) -> int:
    """Scan collected files locally, or send them to a Supply-Shield server (--push)."""
    if getattr(args, "push", None):
        payload = [{"name": n, "encoding": "base64", "content": base64.b64encode(c).decode()} if isinstance(c, bytes)
                   else {"name": n, "encoding": "utf-8", "content": c} for n, c in files.items()]
        try:
            scan = _post(args.push, "/api/scan", {"project": project, "files": payload, "save": True})
        except (OSError, RuntimeError) as exc:
            print(t("cli.push_failed", settings.language, url=args.push, error=exc), file=sys.stderr)
            return 2
        return _emit(scan, settings, args, None)
    store = _open_store(settings.language)
    scan = scan_files(files, settings, project=project, cache=store, kind=kind)
    scan["errors"] += extra_errors or []
    return _emit(scan, settings, args, store)


def _emit(scan: dict, settings, args: argparse.Namespace, store) -> int:
    lang = settings.language
    if getattr(args, "save", False) and store:
        store.save(scan)
    if args.sbom:
        Path(args.sbom).write_text(json.dumps(cyclonedx(scan), indent=2), encoding="utf-8")
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(sarif(scan, lang), indent=2), encoding="utf-8")

    if args.format == "json":
        text = json.dumps(scan, indent=2, ensure_ascii=False)
    elif args.format == "sbom":
        text = json.dumps(cyclonedx(scan), indent=2)
    elif args.format == "sarif":
        text = json.dumps(sarif(scan, lang), indent=2)
    else:
        text = render_table(scan, lang, color=sys.stdout.isatty() and not args.no_color, show_all=args.all)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0 if scan["summary"]["gate"]["passed"] else 1


def _common_settings(args: argparse.Namespace, **extra):
    return load_settings(args.config_dir, language=args.lang, fail_on=args.fail_on,
                         offline=True if getattr(args, "offline", False) else None, **extra)


def cmd_host(args: argparse.Namespace) -> int:
    from .host import collect_host

    settings = _common_settings(args)
    files, notes = collect_host(args.root, python=not args.no_python, node=not args.no_node)
    for p in args.path or []:
        for rel, content in collect_files(p, None, include_source=False).items():
            files[f"app:{Path(p).resolve().name}/{rel}"] = content
    for note in notes:
        print("! " + note, file=sys.stderr)
    if not files:
        print(t("cli.host_nothing", settings.language), file=sys.stderr)
        return 2
    return _run_files(files, settings, args, args.project or f"host:{socket.gethostname()}", "host")


def cmd_image(args: argparse.Namespace) -> int:
    import subprocess
    import tempfile

    from .image import read_image

    settings = _common_settings(args)
    lang = settings.language
    path, tmp = Path(args.image), None
    if not path.is_file():  # an image name: export it with `docker save`
        tmp = Path(tempfile.mkdtemp()) / "image.tar"
        try:
            subprocess.run(["docker", "save", "-o", str(tmp), args.image], check=True, capture_output=True, timeout=900)
        except (OSError, subprocess.SubprocessError) as exc:
            err = getattr(exc, "stderr", b"") or b""
            print(t("cli.image_failed", lang, image=args.image, error=err.decode("utf-8", "replace").strip() or exc),
                  file=sys.stderr)
            return 2
        path = tmp
    try:
        name = Path(args.image).name if not tmp else args.image.replace("/", "_").replace(":", "_")
        with path.open("rb") as f:
            inv = read_image(f, name)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)
            tmp.parent.rmdir()
    if not inv.files:
        for e in inv.errors:
            print(f"! {e['file']}: {e['error']}", file=sys.stderr)
        print(t("cli.image_empty", lang, image=args.image), file=sys.stderr)
        return 2
    return _run_files(inv.files, settings, args, args.project or f"image:{args.image}", "image", inv.errors)


def cmd_net(args: argparse.Namespace) -> int:
    from .netscan import NotAuthorized, check_authorization, expand_targets, parse_ports, scan_network
    from .scanner import assemble

    settings = _common_settings(args)
    lang = settings.language
    try:
        hosts = expand_targets(args.targets)
        ports = parse_ports(args.ports)
        check_authorization(hosts, args.authorized)
    except NotAuthorized as exc:
        print(t("cli.net_not_authorized", lang, hosts=exc), file=sys.stderr)
        return 2
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    findings, notes = scan_network(hosts, ports, timeout=args.timeout)
    scan = assemble(findings, settings, args.project or "network:" + ",".join(args.targets)[:180], "network",
                    "n/a", extra={"network": {"targets": args.targets, "ports": len(ports), "hosts": notes}})
    store = None
    if args.push:
        try:
            scan = _post(args.push, "/api/scans/import", scan)
        except (OSError, RuntimeError) as exc:
            print(t("cli.push_failed", lang, url=args.push, error=exc), file=sys.stderr)
            return 2
    elif args.save:
        store = _open_store(lang)
    return _emit(scan, settings, args, store)


def cmd_config(args: argparse.Namespace) -> int:
    settings = load_settings(args.config_dir)
    if args.set:
        updates: dict = {}
        for item in args.set:
            key, _, value = item.partition("=")
            if value.lower() in ("true", "false"):
                updates[key] = value.lower() == "true"
            elif value.isdigit():
                updates[key] = int(value)
            else:
                updates[key] = value
        try:
            settings.update(updates)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 2
        path = save_settings(settings, args.config_dir)
        print(t("cli.config_saved", settings.language, path=path))
    print(json.dumps(settings.to_dict(), indent=2, ensure_ascii=False))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api import create_app
    from .storage import Store
    # Containers may start before the database is ready: retry for about a minute.
    store = Store(connect_retries=30, retry_delay=2.0)
    uvicorn.run(create_app(config_dir=args.config_dir, store=store), host=args.host, port=args.port)
    return 0


def cmd_cache(args: argparse.Namespace) -> int:
    from .storage import Store
    settings = load_settings(args.config_dir)
    removed = Store().cache_purge(0 if args.all else settings.cache_ttl_hours * 3600)
    print(t("cli.cache_purged", settings.language, count=removed))
    return 0


def _output_args(s: argparse.ArgumentParser, offline: bool = True) -> None:
    s.add_argument("--lang", choices=SUPPORTED_LANGUAGES)
    s.add_argument("--fail-on", choices=LEVELS, help="CI gate threshold ('none' disables the gate)")
    s.add_argument("--format", choices=("table", "json", "sbom", "sarif"), default="table")
    s.add_argument("--output", "-o")
    s.add_argument("--sbom", help="also write a CycloneDX SBOM to this file")
    s.add_argument("--sarif", help="also write a SARIF report to this file")
    s.add_argument("--project")
    if offline:
        s.add_argument("--offline", action="store_true", help="skip OSV lookups")
    s.add_argument("--all", action="store_true", help="also list items without findings")
    s.add_argument("--no-color", action="store_true")
    s.add_argument("--save", action="store_true", help="store the scan in the dashboard history")
    s.add_argument("--push", metavar="URL",
                   help="send the results to a Supply-Shield server (e.g. http://127.0.0.1:8000) instead")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="supply-shield",
                                description="Software supply chain vulnerability detection & risk assessment")
    p.add_argument("--version", action="version", version=f"supply-shield {__version__}")
    p.add_argument("--config-dir", default=None, help="directory containing supply-shield.json")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a project directory, file or archive")
    s.add_argument("path", nargs="?", default=".")
    _output_args(s)
    s.add_argument("--exclude", action="append", metavar="GLOB",
                   help="skip manifests whose relative path matches (repeatable), e.g. 'examples/*'")
    s.add_argument("--no-dev", action="store_true", help="ignore dev/test dependencies")
    s.add_argument("--no-source", action="store_true", help="do not infer dependencies from source-code imports")
    s.set_defaults(func=cmd_scan)

    h = sub.add_parser("host-scan", help="scan this machine: OS packages and installed Python/Node packages")
    h.add_argument("--root", default="/", help="filesystem root to inspect (e.g. a mounted disk or snapshot)")
    h.add_argument("--path", action="append", metavar="DIR", help="also scan an application directory (repeatable)")
    h.add_argument("--no-python", action="store_true")
    h.add_argument("--no-node", action="store_true")
    _output_args(h)
    h.set_defaults(func=cmd_host)

    i = sub.add_parser("image", help="scan a container image (name, via `docker save`, or a saved .tar)")
    i.add_argument("image")
    _output_args(i)
    i.set_defaults(func=cmd_image)

    n = sub.add_parser("net-scan", help="check exposed network services of hosts you are authorized to test")
    n.add_argument("targets", nargs="+", help="hostnames, IPs or CIDR ranges (max 256 addresses)")
    n.add_argument("--ports", help="e.g. '22,80,443,8000-8100' (default: common service ports)")
    n.add_argument("--timeout", type=float, default=1.5)
    n.add_argument("--authorized", action="store_true",
                   help="confirm you own or are authorized to test the targets (required beyond localhost)")
    _output_args(n, offline=False)
    n.set_defaults(func=cmd_net)

    c = sub.add_parser("config", help="show or change project settings (e.g. --set language=en)")
    c.add_argument("--set", action="append", metavar="KEY=VALUE")
    c.set_defaults(func=cmd_config)

    v = sub.add_parser("serve", help="start the API and web dashboard")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8000)
    v.set_defaults(func=cmd_serve)

    k = sub.add_parser("cache-purge", help="delete expired OSV cache entries (--all: everything)")
    k.add_argument("--all", action="store_true")
    k.set_defaults(func=cmd_cache)
    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    return args.func(args)
