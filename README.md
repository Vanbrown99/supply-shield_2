# Supply-Shield

**FR** · Plateforme intelligente de détection des vulnérabilités et d'évaluation des risques de la chaîne d'approvisionnement logicielle.
**EN** · Intelligent software supply chain vulnerability detection and risk assessment platform.

| | |
|---|---|
| Écosystèmes / Ecosystems | npm, PyPI, Maven/Gradle, Go, Rust (crates.io), PHP (Packagist), Ruby (RubyGems), .NET (NuGet) + Linux OS packages (Debian, Ubuntu, Alpine, RHEL family, SUSE…) — see below |
| Base de vulnérabilités / Vulnerability DB | [OSV.dev](https://osv.dev) (GHSA, PYSEC, GO, RUSTSEC, NVD aliases, **MAL-** malicious packages) |
| Sorties / Outputs | Console, JSON, **CycloneDX 1.5 SBOM**, **SARIF 2.1.0** |
| Interfaces | CLI (CI gate), REST API (FastAPI), web dashboard (TypeScript/Vite) |
| Base de données / Database | **MySQL** (your own server, e.g. localhost:3307 — or the bundled MySQL 8.4 container) — scan history, per-package findings, risk trends, OSV cache · SQLite fallback for local/CI use |
| Déploiement / Deployment | **Docker** multi-stage image + `docker compose` (app + MySQL + Adminer) |
| Langues / Languages | Français 🇫🇷 / English 🇬🇧, configurable per project |

Documentation de conception complète : [docs/conception.md](docs/conception.md).

### Fichiers acceptés / What you can scan

Vous pouvez déposer **n'importe quel fichier ou dossier** ; Supply-Shield en extrait ce qu'il contient réellement et **liste chaque fichier ignoré avec la raison**. Une recherche de CVE exige *écosystème + nom + version exacte* : seuls les fichiers qui fournissent ce triplet donnent une analyse complète.
You can drop **any file or folder**; Supply-Shield uses what it can and **lists every ignored file with the reason**. A CVE lookup needs *ecosystem + name + exact version*, so only files providing that give a full analysis.

| Source | Fichiers / Files | Résultat / Result |
|---|---|---|
| Lockfiles & manifests | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `package.json` · `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock` · `pom.xml`, `build.gradle(.kts)`, `gradle.lockfile`, `libs.versions.toml` · `go.mod`, `go.sum` · `Cargo.lock` · `composer.lock` · `Gemfile.lock` · `packages.lock.json`, `*.csproj`, `Directory.Packages.props`, `packages.config` | Full analysis |
| Renamed files / Fichiers renommés | `deps.txt`, `lock.json`, `my-pom.xml`… | Recognized **by content** |
| SBOMs | CycloneDX JSON, SPDX 2.x JSON (from Syft, Trivy, cdxgen…) | Full analysis via PURLs |
| Archives | `.zip`, `.tar.gz`/`.tgz`, `.jar`/`.war`/`.ear` (embedded `pom.properties`, nested jars), `.whl`, `.nupkg` | Opened in memory, contents analysed |
| Source code | `.py`, `.js`/`.ts`/`.jsx`/`.tsx`, `.go` | Imported package **names only**: typosquat check, no CVE lookup (toggle: `source_imports`, `--no-source`) |
| Manifests without versions | `Cargo.toml`, `composer.json`, `Gemfile` alone | Ignored with "add the lockfile" |
| Anything else | images, binaries, docs… | Listed as ignored |

### Serveurs, images, réseau / Servers, images, network

| Commande / Command | Ce qui est analysé / What is checked |
|---|---|
| `supply-shield host-scan` (run **on** the server) | OS packages (dpkg, apk, rpm) → OSV for Debian, Ubuntu, Alpine, Rocky, AlmaLinux, RHEL, SUSE/openSUSE, Wolfi/Chainguard, Azure Linux · installed Python (`site-packages`) and global Node packages · `--path DIR` adds application folders · `--root /mnt/disk` inspects a mounted filesystem. Read-only. |
| `supply-shield image NAME` (or a `docker save` `.tar`) | Same, inside a container image: layers replayed with whiteouts, OS packages, installed Python/Node/Ruby packages, jars and lockfiles |
| `supply-shield net-scan HOSTS --authorized` | Exposed services of hosts **you own or are authorized to test**: open ports, banners/versions (OpenSSH, Apache, nginx, FTP, Exim… known CVEs), unauthenticated Redis/Docker API/Elasticsearch/memcached, cleartext HTTP/Telnet/FTP, exposed databases/SMB/RDP/VNC, TLS (expired, untrusted, wrong host name, TLS 1.0/1.1). No exploitation or brute force; only localhost works without `--authorized`; max 256 addresses. |

```bash
supply-shield host-scan --push http://dashboard:8000          # results stored in the dashboard history
supply-shield image nginx:alpine --sbom image.cdx.json
supply-shield net-scan 10.0.0.5 10.0.0.6 --ports 22,80,443,3306 --authorized --push http://127.0.0.1:8000
docker compose run --rm --no-deps app host-scan --push http://app:8000   # scan a container from the stack
```

Limites / Limits: Oracle Linux and Windows/macOS system packages are not in OSV (reported as ignored); distributions backport fixes without changing version strings, so version-based network findings are hints to confirm with `host-scan`.

---

## 🐳 Docker + MySQL (recommandé / recommended)

L'application utilise **votre serveur MySQL existant** (par ex. l'instance locale de MySQL Workbench), réglé dans `.env` ; la base `supply_shield` est créée automatiquement.
The app uses **your existing MySQL server** (e.g. MySQL Workbench's local instance), configured in `.env`; the `supply_shield` database is created automatically.

```powershell
Copy-Item .env.example .env        # DB_HOST / DB_PORT / DB_USER / DB_PASSWORD (default: localhost:3307, root, no password)
docker compose up -d --build
```

| `.env` | Défaut / Default | Rôle / Purpose |
|---|---|---|
| `DB_HOST` | `host.docker.internal` | This computer, seen from the containers |
| `DB_PORT` | `3307` | Port of your MySQL server |
| `DB_USER` / `DB_PASSWORD` | `root` / *(empty)* | Account used by the app (needs `CREATE` for the automatic database creation) |
| `DB_NAME` | `supply_shield` | Database name |

| Service | URL | Rôle / Purpose |
|---|---|---|
| `app` | http://127.0.0.1:8000 | Tableau de bord + API / dashboard + API |
| `adminer` | http://127.0.0.1:8081 | Interface web MySQL / MySQL web UI (server prefilled from `.env`) |
| `db` *(optional)* | `127.0.0.1:3306` | Bundled MySQL 8.4, only with `docker compose --profile bundled-db up -d` — then set `DB_HOST=db`, `DB_PORT=3306`, `DB_USER=shield`, `DB_PASSWORD=<MYSQL_PASSWORD>` |

**MySQL Workbench** : la connexion qui pointe vers ce serveur (ex. *Local instance* : `localhost`, port `3307`, `root`) affiche directement le schéma `supply_shield`. / Your existing connection to that server shows the `supply_shield` schema directly.
Requêtes prêtes à l'emploi / ready-made queries: [docker/mysql/workbench-queries.sql](docker/mysql/workbench-queries.sql) (trends, current risky packages, packages shared across projects, malicious/typosquats, risk delta, cache usage).

| Table / View | Contenu / Content |
|---|---|
| `scans` | One row per scan: project, date, risk index, grade, counts by level, CI gate, full JSON report |
| `scan_findings` | One row per dependency per scan: ecosystem, name, version, score, level, CVSS max, fix version, typosquat target, malicious |
| `osv_cache` | OSV responses (TTL `cache_ttl_hours`), replaces the former disk cache |
| `v_project_trends` | Risk evolution per project |
| `v_latest_risky_packages` | Risky packages of each project's latest scan |

Scanner un dossier avec l'image / scan a folder with the image:

```powershell
docker run --rm -v "${PWD}:/workspace" supply-shield:latest scan /workspace --exclude "examples/*"
```

Paramètres (langue incluse) dans le volume `app-data` (`/data/supply-shield.json`), modifiables depuis la page *Paramètres*.
Les données sont dans votre serveur MySQL : `docker compose down` n'y touche pas. Avec le MySQL intégré, `docker compose down -v` **supprime** sa base.
The data lives in your MySQL server: `docker compose down` does not touch it. With the bundled MySQL, `docker compose down -v` **deletes** its database.

---

## 🇫🇷 Démarrage rapide (sans Docker, SQLite)

Prérequis : Python ≥ 3.11, Node.js ≥ 18 (uniquement pour construire le tableau de bord).

```powershell
# 1. Backend
cd backend
py -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt

# 2. Tableau de bord (une seule fois)
cd ..\dashboard
npm install
npm run build

# 3. Lancer la plateforme -> http://127.0.0.1:8000
cd ..\backend
.\.venv\Scripts\python -m supply_shield --config-dir .. serve
```

### Ligne de commande / barrière CI

```powershell
python -m supply_shield scan ..\examples                     # rapport console
python -m supply_shield scan . --fail-on critical            # code 1 si un paquet est critique
python -m supply_shield scan . --sbom sbom.cdx.json --sarif out.sarif
python -m supply_shield scan . --format json -o rapport.json
python -m supply_shield scan . --offline --exclude "examples/*"
```

Codes de sortie : `0` barrière franchie · `1` barrière échouée · `2` erreur d'utilisation.
Un workflow GitHub Actions prêt à l'emploi est fourni : [.github/workflows/supply-shield.yml](.github/workflows/supply-shield.yml).

### Langue et paramètres du projet

Les paramètres sont stockés dans `supply-shield.json` à la racine du projet et partagés par le tableau de bord, la CLI et l'API.

- **Tableau de bord** : boutons `FR | EN` dans l'en-tête, ou page *Paramètres*.
- **CLI** : `python -m supply_shield config --set language=en` (persistant) ou `scan --lang fr` (ponctuel).
- **Variable d'environnement** : `SUPPLY_SHIELD_LANG=en` (prioritaire sur le fichier, utile en CI).

Priorité : option CLI > `SUPPLY_SHIELD_LANG` > `supply-shield.json` > défaut (`fr`).

---

## 🇬🇧 Quick start (without Docker, SQLite)

Requirements: Python ≥ 3.11, Node.js ≥ 18 (only to build the dashboard).

```bash
cd backend && python -m venv .venv && .venv/bin/pip install -r requirements.txt
cd ../dashboard && npm install && npm run build
cd ../backend && .venv/bin/python -m supply_shield --config-dir .. serve   # http://127.0.0.1:8000
```

```bash
python -m supply_shield scan path/to/project --fail-on high --sbom sbom.cdx.json --sarif out.sarif
python -m supply_shield config --set language=en --set fail_on=critical
```

Exit codes: `0` gate passed · `1` gate failed · `2` usage error.

**Language**: switch with the `FR | EN` buttons in the dashboard header, the *Settings* page, `config --set language=en`, `scan --lang en`, or `SUPPLY_SHIELD_LANG=en`. The choice is persisted in `supply-shield.json` and applies to the dashboard, CLI output and SARIF reports.

---

## Développement / Development

```powershell
cd backend;   .\.venv\Scripts\pip install -r requirements-dev.txt
              .\.venv\Scripts\python -m pytest            # 113 tests on SQLite (+1 MySQL-only skipped; OSV mocked, network checks use local fake services)
# + MySQL variants of the storage tests, against the Docker database:
$env:SUPPLY_SHIELD_TEST_DATABASE_URL = "mysql+pymysql://root:@127.0.0.1:3307/supply_shield?charset=utf8mb4"
              .\.venv\Scripts\python -m pytest            # 119 tests
cd dashboard; npm run dev                                 # Vite dev server on :5173, proxies /api to :8000
```

| Variable | Rôle / Purpose |
|---|---|
| `SUPPLY_SHIELD_LANG` | Force language (`fr`/`en`) |
| `SUPPLY_SHIELD_CONFIG` | Path to the settings file |
| `SUPPLY_SHIELD_DATABASE_URL` | SQLAlchemy URL, e.g. `mysql+pymysql://user:pass@host:3306/supply_shield?charset=utf8mb4` |
| `SUPPLY_SHIELD_DB_HOST` / `_PORT` / `_NAME` / `_USER` / `_PASSWORD` | MySQL connection by parts (used by Docker Compose; passwords are escaped safely) |
| `SUPPLY_SHIELD_DB` | SQLite file path for the fallback (default `~/.supply-shield/history.db`) |

Sans base configurée, la CLI utilise SQLite ; si la base est injoignable, l'analyse continue sans cache ni historique (utile en CI).
Without a configured database the CLI uses SQLite; if the database is unreachable the scan still runs, without cache or history.
`python -m supply_shield cache-purge [--all]` removes expired (or all) OSV cache entries.

```
backend/supply_shield/   parsers/ (npm, pypi, maven, gradle, go, ecosystems, sbom, source, archive, detect) osv.py cvss.py typosquat.py risk.py scanner.py storage.py exporters.py api.py cli.py locales/
dashboard/src/           main.ts files.ts i18n.ts api.ts types.ts style.css
docker/mysql/            workbench-queries.sql
Dockerfile, docker-compose.yml, .env.example
examples/                manifestes vulnérables de démonstration / deliberately vulnerable demo manifests
docs/conception.md       dossier de conception (FR)
```
