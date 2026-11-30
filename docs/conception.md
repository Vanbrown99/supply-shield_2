# Conception et implémentation de Supply-Shield
## Une plateforme intelligente de détection des vulnérabilités et d'évaluation des risques de la chaîne d'approvisionnement logicielle

---

## Sommaire

1. [Introduction et contexte](#1-introduction-et-contexte)
2. [Analyse des besoins](#2-analyse-des-besoins)
3. [Architecture générale](#3-architecture-générale)
4. [Conception détaillée](#4-conception-détaillée)
5. [Internationalisation et paramètres du projet](#5-internationalisation-et-paramètres-du-projet)
6. [Sécurité de la plateforme](#6-sécurité-de-la-plateforme)
7. [Implémentation](#7-implémentation)
8. [Tests et validation](#8-tests-et-validation)
9. [Résultats expérimentaux](#9-résultats-expérimentaux)
10. [Limites et perspectives](#10-limites-et-perspectives)
11. [Conclusion](#11-conclusion)
12. [Annexes](#annexes)

---

## 1. Introduction et contexte

### 1.1 La chaîne d'approvisionnement logicielle

Une application moderne contient typiquement 70 à 90 % de code tiers : bibliothèques open source récupérées depuis des registres publics (npm, PyPI, Maven Central, proxy Go). Chacune de ces dépendances, ainsi que leurs dépendances *transitives*, fait partie de la **chaîne d'approvisionnement logicielle** (*software supply chain*). Sa compromission permet à un attaquant d'atteindre simultanément des milliers d'organisations.

### 1.2 Incidents marquants

| Année | Incident | Vecteur | Enseignement |
|---|---|---|---|
| 2018 | `event-stream` (npm) | Prise de contrôle d'un paquet abandonné, ajout de `flatmap-stream` malveillant | Les dépendances transitives sont une surface d'attaque |
| 2020 | SolarWinds Orion | Compromission de la chaîne de build | Besoin de traçabilité (SBOM) |
| 2021 | `ua-parser-js`, `coa`, `rc` (npm) | Comptes mainteneurs détournés | Une version précise devient malveillante |
| 2021 | Log4Shell (CVE-2021-44228) | Vulnérabilité critique (CVSS 10) dans `log4j-core` | Identifier *où* un composant est utilisé, rapidement |
| 2022+ | Campagnes de typosquatting PyPI/npm (`colourama`, `axois`…) | Noms imitant des paquets populaires | La détection ne peut pas reposer uniquement sur les CVE |
| 2024 | `xz-utils` (CVE-2024-3094) | Porte dérobée insérée par un mainteneur | Importance de la veille continue |

### 1.3 Cadre réglementaire et normatif

- **OWASP Top 10 (A06:2021)** : *Vulnerable and Outdated Components*.
- **Executive Order 14028 (États-Unis)** et **Cyber Resilience Act (Union européenne)** : obligation de fournir un **SBOM** (*Software Bill of Materials*) et de gérer les vulnérabilités tout au long du cycle de vie.
- **Formats standard** : CycloneDX (OWASP) pour les SBOM, SARIF (OASIS) pour les résultats d'analyse, PURL pour l'identification des paquets, CVSS (FIRST) pour la sévérité.

### 1.4 Problématique

Les outils existants se limitent souvent à une liste de CVE par paquet, sans hiérarchisation. Un projet typique produit des centaines d'alertes (275 vulnérabilités uniques sur nos seuls exemples, cf. §9), ce qui provoque une fatigue d'alerte. **Supply-Shield** répond à trois questions :

1. *Quels composants j'utilise ?* → inventaire multi-écosystème et SBOM CycloneDX ;
2. *Lesquels sont dangereux ?* → vulnérabilités connues (OSV), paquets malveillants, typosquatting ;
3. *Par quoi commencer ?* → **score de risque explicable** qui tient compte du contexte (dépendance directe ou transitive, dev/test, existence d'un correctif), plus une barrière CI configurable.

---

## 2. Analyse des besoins

### 2.1 Exigences fonctionnelles

| ID | Exigence | Réalisation |
|---|---|---|
| F1 | Analyser les dépendances de 8 écosystèmes, quel que soit le nom ou l'emballage des fichiers | `parsers/` : 29 formats (npm, PyPI, Maven/Gradle, Go, crates.io, Packagist, RubyGems, NuGet), reconnaissance par le contenu, archives, SBOM CycloneDX/SPDX, imports du code source ; fichiers ignorés justifiés |
| F2 | Interroger une base de vulnérabilités à jour | Client OSV.dev (`osv.py`), lot de 1000 requêtes, cache en base de données |
| F3 | Calculer la sévérité normalisée | Calculateur CVSS v2, v3.x (exact) et v4 (approché) |
| F4 | Détecter les paquets malveillants et le typosquatting | Avis OSV `MAL-*`, heuristiques `typosquat.py` |
| F5 | Évaluer et hiérarchiser le risque | Modèle multifacteur explicable (`risk.py`) |
| F6 | Générer un SBOM | CycloneDX 1.5 JSON avec section `vulnerabilities` |
| F7 | S'intégrer à l'intégration continue | CLI avec codes de sortie, SARIF, workflow GitHub Actions |
| F8 | Proposer un tableau de bord web | SPA TypeScript servie par FastAPI |
| F9 | Conserver l'historique et suivre l'évolution du risque | **MySQL 8.4** (SQLite en repli) : tables `scans`, `scan_findings`, vues de tendances (`storage.py`), vue *Tendances* |
| F10 | Interface bilingue configurable | Catalogues FR/EN partagés, paramètre `language` du projet |
| F11 | Déploiement reproductible | Image **Docker** multi-étapes, `docker compose` (application + MySQL + Adminer) |
| F12 | Analyser les serveurs | Paquets système Linux (OSV), `host-scan`, images de conteneur, contrôle des services réseau exposés (`net-scan`) — §4.12 |

### 2.2 Exigences non fonctionnelles

- **Explicabilité** : chaque score est accompagné de ses justifications (codes de raison traduisibles).
- **Performance** : requêtes OSV groupées, téléchargement parallèle des avis (8 fils), cache avec durée de vie configurable.
- **Robustesse** : un manifeste invalide ou une panne partielle d'OSV ne fait pas échouer l'analyse (dégradation contrôlée, statut `partial`).
- **Portabilité** : Python ≥ 3.11 sans dépendance native ; le tableau de bord n'utilise aucune bibliothèque d'exécution.
- **Sécurité** : la plateforme traite des données non fiables (manifestes, textes d'avis) et doit s'en protéger (§6).

### 2.3 Cas d'utilisation

```mermaid
flowchart LR
  Dev([Développeur]) -->|dépose des manifestes| UC1[Analyser un projet]
  Dev --> UC2[Consulter les détails et correctifs]
  Dev --> UC3[Exporter SBOM / SARIF / JSON]
  RSSI([Responsable sécurité]) --> UC4[Régler seuils et pondérations]
  RSSI --> UC5[Suivre l'historique]
  CI([Pipeline CI]) -->|supply-shield scan| UC6[Bloquer une fusion risquée]
  Tous([Tout utilisateur]) --> UC7[Choisir la langue FR/EN]
```

---

## 3. Architecture générale

### 3.1 Choix « hybride » Python + Node.js/TypeScript

| Couche | Technologie | Justification |
|---|---|---|
| Moteur d'analyse, CLI, API | **Python 3** + FastAPI | Le moteur d'analyse (parseurs, CVSS, risque, typosquatting) n'utilise que la bibliothèque standard (`tomllib`, `xml`, `urllib`), ce qui réduit sa propre surface d'attaque. FastAPI fournit validation (Pydantic) et documentation OpenAPI. |
| Persistance | **MySQL 8.4** via SQLAlchemy Core + PyMySQL ; SQLite en repli | Base relationnelle standard, consultable avec MySQL Workbench, indépendante du code. SQLAlchemy Core permet un schéma unique pour les deux moteurs, sans ORM lourd. PyMySQL est un pilote 100 % Python, sans compilation. |
| Tableau de bord | **TypeScript** + Vite | Typage strict des modèles échangés, bundle d'environ 36 Ko sans framework, build rapide. |
| Déploiement | **Docker** + Compose | Image multi-étapes (build Node puis exécution Python), pile complète en une commande. |
| Contrat commun | JSON (REST) + catalogues i18n JSON | Les **mêmes fichiers** de traduction sont importés par Python et par TypeScript. |

### 3.2 Vue d'ensemble

```mermaid
flowchart TB
  subgraph Clients
    UI[Tableau de bord<br/>TypeScript / Vite]
    CLI[CLI supply-shield<br/>barrière CI]
  end
  subgraph Backend Python
    API[API REST FastAPI]
    SC[Orchestrateur<br/>scanner.py]
    P[Parseurs<br/>npm · PyPI · Maven · Go]
    O[Client OSV]
    CV[CVSS v2/v3/v4]
    T[Détection<br/>typosquatting]
    R[Moteur de risque]
    X[Exporteurs<br/>CycloneDX · SARIF]
    ST[Persistance<br/>storage.py]
    CFG[(supply-shield.json)]
    I18N[(locales fr.json / en.json)]
  end
  DB[(MySQL 8.4<br/>scans · scan_findings<br/>osv_cache · vues)]
  OSV[(api.osv.dev)]
  WB([MySQL Workbench<br/>Adminer])
  UI -- HTTP/JSON --> API
  CLI --> SC
  API --> SC
  SC --> P --> SC
  SC --> O --> OSV
  O <-->|cache| ST
  O --> CV
  SC --> T
  SC --> R
  API --> X
  CLI --> X
  API --> ST
  CLI --> ST
  ST --> DB
  WB --> DB
  API --> CFG
  CLI --> CFG
  UI -. import au build .-> I18N
  CLI --> I18N
```

### 3.3 Déploiement

```mermaid
flowchart LR
  subgraph Hôte["Poste / serveur (ports liés à 127.0.0.1)"]
    B([Navigateur]) -->|:8000| APP
    WB([MySQL Workbench<br/>Local instance]) -->|localhost:3307| DBC
    B -->|:8081| ADM
    DBC[(MySQL de l'hôte<br/>:3307, base supply_shield)]
    subgraph Compose["docker compose — projet supply-shield"]
      APP[app<br/>supply-shield:latest<br/>FastAPI + tableau de bord<br/>utilisateur non-root]
      ADM[adminer]
      OPT[(db — optionnel<br/>profil bundled-db<br/>mysql:8.4)]
    end
    APP -->|PyMySQL via host.docker.internal| DBC
    ADM --> DBC
    V2[(volume app-data<br/>supply-shield.json)] --- APP
  end
  APP -->|HTTPS| OSV[(api.osv.dev)]
```

La base est par défaut **le serveur MySQL déjà présent sur le poste** (celui de MySQL Workbench), joint depuis les conteneurs par `host.docker.internal` ; les paramètres (`DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`) sont dans `.env`, et la base `supply_shield` est créée au premier démarrage si le compte en a le droit. Un conteneur MySQL 8.4 reste disponible pour les postes qui n'en ont pas (`--profile bundled-db`).

La CLI garde un mode autonome : en CI, sans serveur MySQL, elle utilise un fichier SQLite local. Si la base configurée est injoignable, l'analyse s'exécute quand même, sans cache ni historique. La barrière CI ne dépend donc jamais de la disponibilité de la base.

### 3.4 Pipeline d'analyse

```mermaid
sequenceDiagram
  participant C as Client (CLI / UI)
  participant S as Scanner
  participant P as Parseurs
  participant O as OSV.dev
  participant R as Moteur de risque
  C->>S: fichiers {nom: contenu}, paramètres
  S->>P: détection du format, analyse
  P-->>S: dépendances (nom, version, écosystème, directe, dev, figée)
  S->>O: POST /v1/querybatch (≤ 1000 requêtes)
  O-->>S: identifiants d'avis par dépendance
  S->>O: GET /v1/vulns/{id} (parallèle, mis en cache)
  O-->>S: avis complets (CVSS, plages corrigées, alias)
  S->>S: conversion, déduplication des alias
  S->>R: typosquatting + score par paquet
  R-->>S: score, niveau, raisons
  S-->>C: résumé, indice projet, note A–F, barrière CI, constats
```

---

## 4. Conception détaillée

### 4.1 Modèle de données

```mermaid
classDiagram
  class Dependency {
    name: str
    version: str?
    ecosystem: npm|PyPI|Maven|Go
    direct: bool
    dev: bool
    pinned: bool
    source: str
    purl()
  }
  class Vulnerability {
    id: str
    aliases: list
    cvss_score: float?
    cvss_vector: str?
    severity: Level
    fixed_versions: list
    malicious: bool
  }
  class Finding {
    risk_score: 0..100
    risk_level: Level
    typosquat: dict?
  }
  class Reason {
    code: str
    params: dict
  }
  Finding "1" --> "1" Dependency
  Finding "1" --> "*" Vulnerability
  Finding "1" --> "*" Reason
```

Les identifiants de paquets suivent la spécification **PURL** (`pkg:npm/lodash@4.17.15`, `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`, `pkg:golang/github.com/gin-gonic/gin@v1.6.0`), ce qui garantit l'interopérabilité du SBOM.

Un `Reason` est un **code** accompagné de paramètres, et non une phrase. C'est ce qui permet de traduire les explications dans la langue choisie, côté CLI comme côté tableau de bord (§5).

### 4.2 Fichiers analysés

Supply-Shield ne peut pas analyser « n'importe quel fichier » : interroger une base de vulnérabilités exige un triplet **écosystème + nom + version exacte**. Seuls les fichiers qui déclarent ou embarquent ce triplet permettent une recherche de CVE. Les autres sources (code, archives sans métadonnées) n'apportent au mieux que des noms. La plateforme accepte donc tout fichier en entrée, en tire ce qu'il contient réellement, et **justifie** chaque fichier qu'elle n'utilise pas.

#### 4.2.1 Manifestes et lockfiles (29 formats, 8 écosystèmes)

| Écosystème (OSV) | Fichier | Particularités traitées |
|---|---|---|
| npm | `package-lock.json` v1 | Arbre `dependencies` récursif ; profondeur 0 = directe |
| npm | `package-lock.json` v2/v3, `npm-shrinkwrap.json` | Clés `node_modules/a/node_modules/b` ; un paquet *hissé* (hoisted) n'est direct que s'il est déclaré par la racine ; `dev`/`devOptional` |
| npm | `yarn.lock` v1 et Berry (v2+) | Clés multiples `"a@^1", "a@^1.2"`, protocole `npm:`, entrées `workspace:`/`link:`/`file:` exclues ; directe/dev d'après le `package.json` voisin |
| npm | `pnpm-lock.yaml` v5, v6, v9 | Lecteur YAML minimal (clés et indentation) ; formats de clés `/nom/version_pair`, `/nom@version(pair)`, `nom@version` ; section `importers` (v9) ; `dev: true` |
| npm | `package.json` | Plages (`^1.2.3`) ramenées à la borne basse et marquées **non figées** ; remplacé par le lockfile du même dossier |
| PyPI | `requirements*.txt`, `requirements/*.txt`, `constraints*.txt`, `*.pip` | Normalisation PEP 503, extras, marqueurs, continuations `\`, `--hash`, `-r`/`-e`/URL ignorés |
| PyPI | `pyproject.toml` | PEP 621 (`dependencies`, `optional-dependencies` ; groupes `dev`/`test`/`docs`… = dev), PEP 735 (`dependency-groups`), Poetry (`tool.poetry.*`, groupes) ; dépendances `path`/`git`/`url` exclues |
| PyPI | `poetry.lock`, `uv.lock`, `Pipfile.lock` | TOML/JSON ; paquets *editable*/*virtual* (le projet lui-même) exclus ; directe d'après `pyproject.toml` |
| Maven | `pom.xml`, `*.pom` | Espaces de noms, propriétés `${…}` imbriquées, `dependencyManagement`, portée `test`/`provided` = dev, plugins ; plages = non figées |
| Maven | `build.gradle`, `build.gradle.kts` | Notations `"g:a:v"`, `group:/name:/version:`, `platform(...)`, variables `$v`/`${v}` (`ext`, `def`, `val`, `extra[...]`), `test*`/`androidTest*` = dev, `1.+`/`latest.` = non figées |
| Maven | `gradle.lockfile`, `libs.versions.toml` | Lockfile Gradle (configurations `test*` = dev) ; catalogue de versions (`version.ref`, `strictly`/`require`) |
| Go | `go.mod`, `go.sum` | `// indirect` = transitive, `+incompatible`, toolchain → `stdlib` ; `go.sum` ajoute les modules transitifs téléchargés (lignes sans `/go.mod`, version maximale retenue comme le fait MVS) |
| crates.io | `Cargo.lock` (+ `Cargo.toml`) | Membres du workspace (sans `source`) exclus ; leurs dépendances = directes ; `dev-dependencies` du `Cargo.toml` = dev |
| Packagist | `composer.lock` (+ `composer.json`) | `packages-dev` = dev ; préfixe `v` retiré ; `php`/`ext-*` ignorés |
| RubyGems | `Gemfile.lock` (+ `Gemfile`) | Sections `GEM`/`GIT` ; suffixes de plateforme (`-x86_64-linux`, `-java`…) retirés ; `DEPENDENCIES` = directes ; blocs `group :development, :test` = dev |
| NuGet | `packages.lock.json`, `*.csproj`/`*.fsproj`/`*.vbproj`, `Directory.Packages.props`, `packages.config` | Types `Direct`/`Transitive`/`Project` ; propriétés `$(Var)`, version exacte `[1.2.3]`, gestion centralisée des versions ; projet de test (`IsTestProject`, `Microsoft.NET.Test.Sdk`, xunit…) ou `PrivateAssets="all"` = dev |

**Appariement lockfile ↔ manifeste.** Chaque format déclare les manifestes qu'il *remplace* et ceux dont il tire l'information directe/dev, **dans le même dossier**. Par exemple, `yarn.lock` remplace `package.json` mais lui emprunte la liste des dépendances directes, que le lockfile ne contient pas. `Cargo.toml`, `composer.json` et `Gemfile` ne déclarent que des contraintes : seuls, ils sont signalés « ajoutez le lockfile » plutôt qu'analysés avec des versions approximatives.

#### 4.2.2 Reconnaissance par le contenu

Un fichier au nom inconnu mais d'extension générique (`.json`, `.txt`, `.toml`, `.xml`, `.yaml`, `.lock`, `.mod`…) est identifié **par son contenu**, de façon ordonnée et conservatrice :

- **JSON** : `bomFormat: CycloneDX`, `spdxVersion`, `lockfileVersion`, `_meta` (Pipfile.lock), `content-hash` (composer.lock), structure NuGet, puis dictionnaires `dependencies` de chaînes (package.json) ;
- **XML** : racine `project` avec `modelVersion` (POM), `Project` avec `PackageReference` (MSBuild), `packages/package[@id]` ;
- **TOML** : métadonnées distinctives de `poetry.lock`, `uv.lock` (`requires-python`), `Cargo.lock` (`source = "registry+…"`, `checksum`), `pyproject`, `Cargo.toml`, catalogues Gradle ;
- **Texte** : en-têtes yarn/pnpm/Gradle, `module` + `go`/`require` (go.mod), section `GEM` + `specs:`, puis des formes ligne à ligne où **au moins 90 %** des lignes doivent respecter la grammaire (`go.sum`, `gradle.lockfile`, `requirements` avec au moins la moitié de lignes versionnées).

Un fichier de notes ou un `tsconfig.json` n'est donc jamais confondu avec un manifeste. Lors du parcours d'un dossier par la CLI, seuls les fichiers reconnus sont retenus, pour ne pas signaler chaque JSON du dépôt comme « ignoré ».

#### 4.2.3 Archives et binaires

| Type | Traitement |
|---|---|
| `.zip`, `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`, `.tar.xz` | Extraction **en mémoire** ; chaque membre suit le même pipeline (nom puis contenu). Le chemin d'origine est conservé (`projet.zip!/app/requirements.txt`) pour l'appariement par dossier et la traçabilité. |
| `.jar`, `.war`, `.ear`, `.aar` | Lecture de `META-INF/maven/<g>/<a>/pom.properties` (coordonnées exactes du composant) ; les JAR imbriqués (`WEB-INF/lib`, `BOOT-INF/lib`) sont parcourus récursivement |
| `.whl` / `.egg-info` | `*.dist-info/METADATA` ou `PKG-INFO` (Name, Version) |
| `.nupkg` | `.nuspec` racine (id, version) |

Protection contre les bombes de décompression : profondeur d'imbrication ≤ 3, ≤ 20 000 membres et ≤ 256 Mo décompressés au total par analyse (tailles déclarées), ≤ 20 Mo par membre texte, ≤ 64 Mo par archive imbriquée, lecture plafonnée même si l'en-tête ment. Les membres chiffrés et les archives corrompues sont signalés en erreur. Rien n'étant écrit sur disque, le *zip-slip* est impossible. Les dossiers `node_modules`, `target`, `build`… à l'intérieur des archives sont ignorés, comme sur disque.

#### 4.2.4 Import de SBOM existants

Les SBOM **CycloneDX JSON** (composants imbriqués, graphe `dependencies` depuis le composant racine pour la distinction directe/transitive, `scope: optional|excluded` = dev) et **SPDX 2.x JSON** (`documentDescribes`, relations `DEPENDS_ON`/`CONTAINS`/`DEPENDENCY_OF`, `DEV_`/`TEST_DEPENDENCY_OF`) sont convertis via leur **PURL** (`pkg:npm`, `pypi`, `maven`, `golang`, `cargo`, `composer`, `gem`, `nuget`). Les composants d'autres types (paquets système `deb`/`rpm`/`apk`, images…) sont comptés et signalés, sans être interprétés. Supply-Shield peut ainsi réévaluer le SBOM produit par un autre outil (Syft, Trivy, cdxgen…), ou un SBOM qu'il a lui-même exporté, avec des CVE plus récentes.

#### 4.2.5 Imports du code source

Les fichiers `.py`, `.js`/`.mjs`/`.cjs`/`.jsx`/`.ts`/`.tsx`/`.vue`/`.svelte` et `.go` sont analysés pour en extraire les **paquets importés** :

- **Python** : arbre syntaxique (`ast`), avec repli par expressions régulières si le fichier ne compile pas ; bibliothèque standard exclue (`sys.stdlib_module_names`) ; correspondance nom d'import → distribution PyPI (`yaml`→`pyyaml`, `PIL`→`pillow`, `sklearn`→`scikit-learn`, `google.cloud.x`→`google-cloud-x`…) ;
- **JavaScript/TypeScript** : `import … from`, `import()`, `require()`, `export … from` ; commentaires retirés ; modules intégrés de Node, chemins relatifs, alias (`@/`, `~`) exclus ; sous-chemins ramenés au paquet (`lodash/fp` → `lodash`, `@babel/core/lib/x` → `@babel/core`) ;
- **Go** : imports simples et en bloc ; bibliothèque standard exclue ; chemin ramené au module (`golang.org/x/net/html` → `golang.org/x/net`, suffixe de version majeure `/v2` conservé).

Les modules **locaux** sont écartés : noms de fichiers et de dossiers du projet (Python), chemin `module` des `go.mod` (Go), champ `name` des `package.json` (espaces de travail npm). Les fichiers de test (`test_*.py`, `*_test.go`, `*.spec.ts`, dossiers `tests/`…) marquent leurs imports comme dev.

Un import ne donne **jamais de version** : la dépendance est marquée `inferred`, n'est pas soumise à OSV ni à la pénalité « version non figée », et reçoit un score nul sauf **signal de typosquatting** (`import reqeusts`). Dès que le même paquet est déclaré dans un manifeste, l'entrée déduite disparaît au profit de la déclaration. Ce mode, désactivable (`source_imports`, `--no-source`), sert surtout à détecter les squats et les dépendances absentes de tout manifeste.

#### 4.2.6 Fusion et fichiers ignorés

- **Fusion** : un même paquet présent dans plusieurs fichiers est fusionné en retenant la vue la plus exposée (directe et non-dev l'emportent ; une déclaration l'emporte sur une déduction).
- **Contraintes vs versions installées** : dès qu'un paquet est connu avec une version **exacte**, ses mentions sous forme de plage (`PyMySQL>=1.1` dans `pyproject.toml` à côté de `PyMySQL==1.2.4` dans `requirements.txt`) sont considérées comme des contraintes et écartées. Sans cette règle, l'auto-analyse de Supply-Shield signalait à tort des CVE sur les *bornes minimales* de son `pyproject.toml` (note D au lieu de A).
- **Tolérance aux erreurs** : une exception de parseur est consignée dans `errors` sans interrompre l'analyse ; le BOM UTF-8 est supprimé.
- **Aucun abandon silencieux** : chaque fichier non exploité figure dans `skipped_files` avec un motif traduisible (code + paramètres, comme les justifications de score) :

| Motif | Signification |
|---|---|
| `unsupported` | Ni le nom ni le contenu ne correspondent à un format connu |
| `binary` | Fichier binaire qui n'est pas une archive prise en charge |
| `superseded` | Manifeste remplacé par le lockfile du même dossier (`by`) |
| `lockfile_needed` | Manifeste sans versions exactes : générer le lockfile (`lock`) |
| `source_disabled` | Code source, mais l'analyse des imports est désactivée |
| `archive_limit` / `archive_empty` | Limite de sécurité atteinte / archive sans fichier ni métadonnées exploitables |
| `sbom_partial` | Composants de SBOM sans PURL pris en charge (`count`) |

Ces motifs sont affichés dans un panneau « Fichiers ignorés » du tableau de bord et en fin de rapport CLI. Si aucun fichier n'est exploitable, l'API répond 422 en citant les fichiers ignorés.

### 4.3 Intégration d'OSV.dev

OSV agrège GitHub Security Advisories, PyPA (PYSEC), Go Vulnerability DB, RustSec, et surtout la base **OpenSSF Malicious Packages** (préfixe `MAL-`), indispensable pour détecter les paquets malveillants qui n'ont pas de CVE.

1. **Interrogation groupée** `POST /v1/querybatch` (≤ 1000 paquets par requête), avec gestion de la pagination `next_page_token`.
2. **Détails** `GET /v1/vulns/{id}` en parallèle (`ThreadPoolExecutor`, 8 fils).
3. **Cache en base de données** (table `osv_cache`, clé SHA-256 de la requête logique, TTL configurable, 24 h par défaut). Les lectures et écritures se font **par lots**, dans le fil appelant ; les fils de travail ne font que des requêtes HTTP. Le cache est partagé entre toutes les analyses et tous les utilisateurs de l'instance. Une seconde analyse du même projet ne fait aucun appel réseau (42 s → 0,6 s, §9.2).
4. **Résilience** : 3 tentatives avec repli exponentiel sur les erreurs 5xx/429 et les erreurs de transport. Si le détail d'un avis reste indisponible, l'avis est **conservé** avec une sévérité par défaut « moyenne » plutôt que d'être ignoré, et le statut passe à `partial`. On ne perd jamais une alerte silencieusement.

**Extraction des versions corrigées** : seuls les blocs `affected` dont le nom de paquet correspond sont pris en compte (un avis peut concerner plusieurs paquets).

**Déduplication des alias** : un même défaut est souvent publié sous plusieurs identifiants (GHSA, PYSEC, GO, CVE). Les avis dont les ensembles `{id} ∪ aliases` se recoupent sont fusionnés. On conserve celui qui possède un score CVSS, de préférence le GHSA. Sur les exemples, cela ramène 333 enregistrements bruts à **275 vulnérabilités uniques** (−17 %).

### 4.4 Calcul CVSS

| Version | Méthode |
|---|---|
| CVSS 3.0 / 3.1 | Implémentation **exacte** de la spécification FIRST (sous-scores d'impact et d'exploitabilité, portée modifiée, fonction `Roundup` à 5 décimales). Validée sur les vecteurs de référence (9.8, 10.0, 5.9, 5.4, 0.0). |
| CVSS 2.0 | Formule officielle (AV/AC/Au, facteur f(impact) = 1.176). |
| CVSS 4.0 | **Approximation** : l'algorithme officiel repose sur une table de 270 macro-vecteurs. Supply-Shield projette les métriques v4 sur les équations v3.1 (AT:P ⇒ AC:H ; impact sur systèmes « subséquents » ⇒ portée modifiée, en prenant le maximum entre impacts vulnérable et subséquent). L'écart reste d'environ ±1 point, suffisant pour hiérarchiser. |
| Sans vecteur | Libellé `database_specific.severity` (CRITICAL 9.5, HIGH 8.0, MODERATE 5.5, LOW 2.5) |
| Avis `MAL-*` | 10.0 |

Ordre de préférence : v3 (exact) > v4 > v2 > libellé.

### 4.5 Détection du typosquatting

Pour chaque écosystème, Supply-Shield embarque une liste de paquets très populaires (~100 pour npm et PyPI, ~30 pour Maven et Go). Un nom **absent** de la liste est suspect s'il est proche d'un nom populaire selon l'une des techniques suivantes :

| Technique | Règle | Similarité | Exemple détecté |
|---|---|---|---|
| Homoglyphes / séparateurs | Égalité après suppression de `-_.` et substitution `0→o, 1→l, i→l, 3→e, 4→a, 5→s, 7→t` | 0,95 | `l0dash` → `lodash` |
| Distance d'édition | Damerau-Levenshtein (transpositions = 1) ≤ 1 si longueur < 7, ≤ 2 sinon, longueur ≥ 4 | 1 − d / longueur | `axois` → `axios`, `colourama` → `colorama`, `reqeusts` → `requests` |
| Espace de noms | Même artefact/dépôt sous un autre `groupId` (Maven) ou propriétaire (Go) | 0,75 | `com.evil:log4j-core`, `github.com/evil/gin` |
| Affixe de langage | Ajout de `python-`, `py`, `-js`, `node-`, `2`, `3`… | 0,65 | `python-requests` |

Mesures contre les faux positifs :

- les paquets npm **scopés** (`@babel/core`) sont ignorés, car l'espace de noms appartient à son propriétaire ;
- les paquets du **même** groupe Maven ou propriétaire Go ne sont jamais comparés entre eux ;
- les suffixes génériques (`-core`, `-cli`, `-utils`) ont été retirés après qu'une auto-analyse a signalé à tort `pydantic-core` (§9.4).

Les heuristiques fonctionnent **hors ligne** et complètent la base `MAL-` d'OSV : elles signalent aussi les squats récents, pas encore référencés.

### 4.6 Modèle de risque explicable

#### Score d'un paquet (0–100)

```
si un avis MAL-* existe :            score = 100 (critique), arrêt
base   = 10 × CVSS_max                                  (0..100)
       + min(10, 2 × (nb_vulnérabilités − 1))            accumulation
base  ×= 0,85   si dépendance transitive                 exposition indirecte
base  ×= 0,60   si dépendance de dev/test uniquement     non livrée en production
base  ×= 1,15   si aucun correctif publié                remédiation impossible
score  = base + similarité_typosquat × 60                signal de compromission
             + 10 si version non figée                   incertitude
score  = borne(score, 0, 100)
```

Tous les coefficients sont **paramétrables** (`weights` dans `supply-shield.json` ou page *Paramètres*).

| Niveau | Seuil |
|---|---|
| critique | ≥ 90 |
| élevé | ≥ 70 |
| moyen | ≥ 40 |
| faible | > 0 |
| aucun | 0 |

Exemples (pondérations par défaut) :

| Situation | Calcul | Score | Niveau |
|---|---|---|---|
| CVSS 9.8, directe, corrigeable | 98 | 98,0 | critique |
| CVSS 9.8, transitive (`minimist`) | 98 × 0,85 | 83,3 | élevé |
| CVSS 9.8, dev uniquement | 98 × 0,6 | 58,8 | moyen |
| CVSS 7.0, sans correctif | 70 × 1,15 | 80,5 | élevé |
| Aucune CVE, typosquat (0,8), non figée | 0,8 × 60 + 10 | 58,0 | moyen |
| Avis `MAL-*` (`axois`) | — | 100 | critique |

Chaque terme appliqué produit un `Reason`, par exemple : *« 8 vulnérabilité(s) connue(s), CVSS maximal 10 (GHSA-jfh8-c2jp-5v3q) »*, *« Dépendance transitive : exposition réduite (×0.85) »*, *« Correctif disponible : mettre à jour vers 2.25.4 »*.

#### Version corrective recommandée

Pour chaque vulnérabilité, on retient la plus petite version corrigée **strictement supérieure** à la version installée. Cela évite de recommander un correctif d'une branche antérieure (`minimist` 1.2.5 : 1.2.6 et non 0.2.4). La recommandation est la plus grande de ces versions, c'est-à-dire la première qui corrige *toutes* les vulnérabilités. La comparaison gère les pré-versions (`1.0.0-rc1 < 1.0.0`) et les métadonnées de build (`+incompatible`).

#### Indice de risque du projet et note

```
indice = 0,7 × score_max + 0,3 × moyenne(5 meilleurs scores)
indice = 100 si au moins un paquet malveillant connu est présent
note   = A (< 10) · B (< 40) · C (< 70) · D (< 90) · F (≥ 90)
```

Le maximum domine, parce qu'une seule dépendance critique suffit à compromettre une application. La moyenne du top 5 distingue un projet qui a *un* problème d'un projet qui en a *plusieurs*.

### 4.7 Barrière CI

`fail_on ∈ {low, medium, high, critical, none}`. L'analyse échoue (code de sortie 1) si au moins un paquet atteint ce niveau ; `none` désactive la barrière. Comme la barrière porte sur le **score contextualisé** et non sur le CVSS brut, une CVE critique dans une dépendance de test ne bloque pas une livraison avec le seuil « élevé ». La même CVE dans une dépendance directe de production la bloque.

### 4.8 Exports

- **CycloneDX 1.5** : `metadata` (outil, horodatage, composant racine), `components` (PURL, `group` Maven, `scope` required/optional, propriétés `supply-shield:risk-score|risk-level|direct|ecosystem`), graphe `dependencies` (racine → dépendances directes), `vulnerabilities` (notes CVSS avec méthode et vecteur, `affects`, `recommendation`, alias).
- **SARIF 2.1.0** : une règle par avis et un résultat par couple paquet/avis. Les niveaux `error`/`warning`/`note` sont dérivés du niveau de risque. Le message est **localisé** selon la langue du projet. Le fichier peut être importé dans *GitHub Code Scanning*.
- **JSON** : rapport complet, identique à la réponse de l'API.

### 4.9 API REST

| Méthode | Route | Description |
|---|---|---|
| GET | `/api/health` | État et version |
| GET / PUT | `/api/settings` | Lire / modifier les paramètres du projet (validation, persistance) |
| GET | `/api/i18n/{fr\|en}` | Catalogue de traduction |
| POST | `/api/scan` | `{project, files:[{name, content}], save}` → rapport complet |
| GET | `/api/scans` | Historique (résumés) |
| GET / DELETE | `/api/scans/{id}` | Rapport complet / suppression |
| GET | `/api/scans/{id}/sbom` | SBOM CycloneDX |
| GET | `/api/scans/{id}/sarif?lang=` | SARIF localisé |

La documentation OpenAPI interactive est générée automatiquement sur `/docs`.

### 4.10 Tableau de bord

Application monopage en TypeScript strict, sans framework :

- **Analyser** : glisser-déposer ou sélection de fichiers, collage de contenu, nom de projet ;
- **Synthèse** : jauge SVG de l'indice de risque avec la note A–F, compteurs (dépendances, paquets vulnérables, vulnérabilités, typosquats, paquets malveillants), état de la barrière CI, répartitions par niveau et par écosystème ;
- **Constats** : tableau trié par score, avec recherche, filtres par niveau et par écosystème, et option « uniquement les paquets à risque ». Une ligne dépliée affiche les justifications, le PURL, les avis (lien OSV, CVSS, versions corrigées, alias, date, références) ;
- **Exports** : JSON, SBOM, SARIF ;
- **Historique** : liste des analyses enregistrées, réouverture, suppression ;
- **Tendances** : sélection d'un projet, indice actuel et note, évolution depuis l'analyse précédente (amélioration ou dégradation), courbe SVG de l'indice de risque et du nombre de vulnérabilités, tableau des analyses avec répartition par niveau ;
- **Paramètres** : langue, seuil CI, mode hors ligne, dépendances de dev, typosquatting, cache, URL OSV, pondérations, moteur de base de données actif.

Le filtrage ne régénère que le tableau, et non toute la page, pour préserver le focus de saisie.

### 4.11 Persistance (MySQL)

#### Schéma

```mermaid
erDiagram
  scans ||--o{ scan_findings : contient
  scans {
    varchar32 id PK
    varchar200 project "indexé"
    datetime created_at "indexé, UTC"
    float risk_index
    char1 grade
    int dependencies
    int vulnerable
    int vulnerabilities
    int typosquats
    int malicious
    int critical
    int high
    int medium
    int low
    varchar10 gate_threshold
    bool gate_passed
    varchar10 osv_status
    longtext summary "JSON"
    longtext data "rapport complet JSON"
  }
  scan_findings {
    int id PK
    varchar32 scan_id FK
    varchar10 ecosystem
    varchar300 name "indexé"
    varchar100 version
    varchar500 purl
    bool direct
    bool dev
    float risk_score
    varchar10 risk_level "indexé"
    int vulnerabilities
    float max_cvss
    varchar100 fix_version
    varchar300 typosquat_target
    bool malicious
  }
  osv_cache {
    char64 cache_key PK "sha256"
    varchar500 label "q:… ou v:…"
    longtext value "JSON"
    datetime fetched_at "indexé"
  }
```

Choix de conception :

- **Modèle hybride relationnel/document** : les indicateurs utiles aux requêtes et aux tendances sont stockés en **colonnes** typées et indexées. Le rapport complet est conservé en JSON (`LONGTEXT`), ce qui permet de rouvrir une analyse à l'identique sans multiplier les tables. `scan_findings` dénormalise une ligne par dépendance, pour que les requêtes transverses (« quels projets utilisent cette version de django ? ») restent de simples `SELECT`.
- **Encodage** `utf8mb4` / `utf8mb4_unicode_ci`, moteur InnoDB : les noms de paquets et les résumés d'avis peuvent contenir n'importe quel caractère Unicode.
- **Vues** créées au démarrage (`CREATE OR REPLACE VIEW`) pour l'exploration dans MySQL Workbench :
  - `v_project_trends` : évolution du risque par projet ;
  - `v_latest_risky_packages` : paquets à risque de la dernière analyse de chaque projet.

  Des requêtes prêtes à l'emploi sont fournies dans `docker/mysql/workbench-queries.sql` : tendances, paquets partagés entre projets, malveillants et typosquats, delta de risque (fonctions de fenêtrage `LAG`/`ROW_NUMBER`), occupation du cache.
- **Portabilité** : un même schéma SQLAlchemy Core sert MySQL et SQLite (`LONGTEXT` est une variante propre au dialecte MySQL) ; toutes les requêtes sont paramétrées.
- **Configuration** : `SUPPLY_SHIELD_DATABASE_URL`, ou les variables `SUPPLY_SHIELD_DB_HOST/_PORT/_NAME/_USER/_PASSWORD`. L'URL est alors construite par `URL.create`, qui échappe correctement les caractères spéciaux des mots de passe. Sans configuration, Supply-Shield utilise SQLite (`~/.supply-shield/history.db`).
- **Robustesse** : `pool_pre_ping` et `pool_recycle` évitent les connexions mortes. Au démarrage, le serveur réessaie la connexion pendant environ une minute, car le conteneur MySQL peut être prêt après l'application. L'enregistrement d'une analyse est **transactionnel** : un rapport n'existe jamais sans ses constats.
- **Précision temporelle** : `DATETIME` MySQL est arrondi à la seconde, ce qui suffit pour un TTL de cache exprimé en heures.

#### Nouvelles routes de l'API

| Méthode | Route | Description |
|---|---|---|
| GET | `/api/projects` | Projets connus : nombre d'analyses, dernière analyse, indice et note actuels |
| GET | `/api/trends?project=` | Série chronologique des analyses d'un projet |
| GET | `/api/scans?project=` | Historique filtré par projet |
| GET | `/api/health` | Inclut désormais le moteur de base actif (`mysql` / `sqlite`) |

La commande `supply-shield cache-purge [--all]` supprime les entrées de cache expirées, ou toutes les entrées avec `--all`.

### 4.12 Analyse des serveurs, des images de conteneur et du réseau

Les dépendances d'une application ne sont qu'une partie de ce qui tourne sur un serveur. Trois modes complètent l'analyse ; ils produisent des rapports du même format (score, note, barrière CI, SARIF, historique, tendances), distingués par un champ `kind` (`dependencies`, `host`, `image`, `network`).

#### Paquets du système d'exploitation

| Distribution (`/etc/os-release`) | Écosystème OSV | Base lue |
|---|---|---|
| Debian, Ubuntu | `Debian:12`, `Ubuntu:22.04` | `/var/lib/dpkg/status`, `status.d/*` (images *distroless*) |
| Alpine, Wolfi, Chainguard | `Alpine:v3.18`, `Wolfi`, `Chainguard` | `/lib/apk/db/installed` |
| Rocky Linux, AlmaLinux, RHEL, openSUSE/SLES, Azure Linux | `Rocky Linux:9`, `AlmaLinux:9`, `Red Hat`, `openSUSE:Leap 15.5`… | `rpmdb.sqlite` (rpm ≥ 4.16) ; `rpm -qa` pour l'ancien format BerkeleyDB |

Ces correspondances ont été **vérifiées contre l'API OSV** avant implémentation. Oracle Linux n'y figure pas : un écosystème inconnu faisant rejeter *tout le lot* de requêtes (HTTP 400), le client OSV ne soumet plus que des écosystèmes connus, et les systèmes non couverts sont signalés (`os_unsupported`).

Points de conception :

- **Paquet source** : les avis Debian, Ubuntu et Alpine portent sur le paquet *source* (`openssl`, et non `libssl3` ou `libcrypto3`), avec sa version (`Source: glibc (2.36-9+deb12u3)` quand elle diffère du binaire). Pour rpm, le nom est tiré de `SOURCERPM` et la version est au format `epoch:version-release`.
- **Base rpm** : lecture directe de `rpmdb.sqlite` (en-têtes binaires rpm décodés : index, types `STRING`/`INT32`). La base étant en mode WAL, son en-tête est ramené au mode journal classique avant chargement en mémoire, ce qui est sûr puisque le fichier `-wal` d'une image est vide.
- **Appariement** : chaque base de paquets est associée à l'`os-release` de la même racine de système de fichiers (`image!/`, `host/`…) ; un fichier `status` ou `os-release` isolé est aussi reconnu par son contenu.
- **Ordre des versions** : les versions Debian (`1.0~rc1 < 1.0`, époque `1:`, révision) et rpm (`rpmvercmp`, `~`, `^`) ne se comparent pas comme des versions sémantiques. Les algorithmes de dpkg et de rpm sont réimplémentés (et appliqués aux versions apk) pour choisir la bonne version corrective.
- **Correctif propre à la version de la distribution** : un même avis OSV couvre plusieurs versions (`Debian:12`, `Debian:13`, `Debian:14`…). Seul le bloc de la version analysée dit si, et dans quelle version, *elle* est corrigée. Une première version du code mélangeait les blocs et recommandait pour Debian 13 un correctif qui n'existait que dans Debian 14 (§9.6).
- **Triage de la distribution** : Debian (`urgency`) et Ubuntu (priorité) qualifient certains avis de sans impact pratique sur leur paquet (`unimportant`, `negligible`). Ces avis sont comptés au plus CVSS 3,9 (justification `reason.distro_minor`), ce qui évite de noyer les vrais problèmes.

#### `host-scan` : la machine elle-même

Exécuté sur le serveur (ou avec `--root` sur un disque monté ou un instantané), il collecte `os-release`, la base de paquets système, les paquets Python installés (`*.dist-info/METADATA` des `site-packages`/`dist-packages`) et les paquets Node globaux (`node_modules/**/package.json`). `--path` ajoute des dossiers d'application. Les paquets installés sont transmis au pipeline sous la forme d'un **inventaire** générique (`installed-packages.json` : liste de PURL), format aussi utilisable par d'autres outils. La collecte est en **lecture seule** ; la seule commande exécutée est la requête `rpm -qa`, et seulement pour l'ancien format de base rpm. Avec `--push URL`, les fichiers collectés sont envoyés au serveur Supply-Shield, qui les analyse et les enregistre dans l'historique.

#### `image` : images de conteneur

`supply-shield image nginx:alpine` exporte l'image (`docker save`) ; une archive `.tar` existante (format Docker ou OCI, y compris index multi-architecture) peut aussi être fournie, ou déposée dans le tableau de bord. Les couches sont **rejouées dans l'ordre** en flux (sans extraction sur disque) en respectant les *whiteouts* (`.wh.<nom>` supprime un fichier, `.wh..wh..opq` vide un dossier). Un paquet désinstallé dans une couche ultérieure n'est donc pas signalé. Seuls les fichiers utiles sont conservés : bases de paquets système, métadonnées de paquets installés (Python, Node, Ruby `*.gemspec`), JAR/WAR, lockfiles de l'application.

#### `net-scan` : services exposés

Pour des hôtes **dont on est propriétaire ou que l'on est autorisé à tester**, l'outil procède par connexion TCP à une liste de ports (43 ports de services courants par défaut, ou `--ports`), lecture de la bannière, poignée de main TLS et quelques requêtes **en lecture seule** : `HEAD`/`GET` HTTP, `PING` Redis, `stats` memcached, `GET /version` pour l'API Docker. Aucune authentification, force brute ni exploitation n'est tentée. Chaque port ouvert devient un constat de l'écosystème `Network` :

| Catégorie | Exemples (identifiant, CVSS) |
|---|---|
| Accès sans authentification | Redis (`SS-NET-REDIS-NOAUTH`, 9,8), API Docker (`SS-NET-DOCKER-API`, 10), Elasticsearch, memcached (7,5) |
| Services exposés | Telnet, services r* (8,1), VNC (7,5), SMB, RDP, bases de données (6,5), FTP (5,3) |
| Chiffrement | HTTP sans TLS ni redirection (3,7) ; TLS : certificat expiré (7,4), non approuvé ou nom d'hôte incorrect (5,9), expiration sous 30 jours (3,1), TLS 1.0/1.1 acceptés (5,3) |
| Versions annoncées | OpenSSH 8.5p1–9.7p1 (CVE-2024-6387 « regreSSHion »), OpenSSH < 7.7 (CVE-2018-15473), Apache 2.4.49/2.4.50 (CVE-2021-41773/42013), nginx < 1.20.1 (CVE-2021-23017), vsftpd 2.3.4 (CVE-2011-2523), ProFTPD 1.3.5 (CVE-2015-3306), Exim 4.87–4.91 (CVE-2019-10149) ; version annoncée dans l'en-tête `Server` (2,0) |

Garde-fous : une cible qui n'est pas la machine locale exige `--authorized` ; 256 adresses au maximum (CIDR) ; délai de connexion borné. Sur l'interface de bouclage, les constats de simple exposition sont ramenés à « faible », puisque le service n'est joignable que depuis la machine. Une bannière portant un suffixe de distribution (`OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`) signale que le correctif a pu être **rétroporté** sans changement de version : le constat le précise et renvoie à `host-scan`. Les services réseau ne sont pas exportés comme composants dans le SBOM. Les rapports sont enregistrés via `POST /api/scans/import` (`--push`).

---

## 5. Internationalisation et paramètres du projet

### 5.1 Exigence

L'utilisateur doit pouvoir **basculer entre le français et l'anglais dans les paramètres du projet**, et ce choix doit s'appliquer de façon cohérente à toutes les interfaces.

### 5.2 Conception

```mermaid
flowchart LR
  FR[(locales/fr.json)] --- EN[(locales/en.json)]
  FR & EN -->|i18n.py| CLI[CLI : rapport console]
  FR & EN -->|i18n.py| SARIF[SARIF : messages]
  FR & EN -->|import Vite au build| UI[Tableau de bord]
  CFG[(supply-shield.json<br/>language: fr / en)] --> CLI
  CFG --> SARIF
  CFG <-->|GET / PUT /api/settings| UI
```

1. **Source unique de vérité** : deux catalogues JSON clé → texte (environ 130 clés), dans `backend/supply_shield/locales/`. Le tableau de bord les importe directement au build. Aucune duplication n'est donc possible.
2. **Le moteur ne produit jamais de phrases** : il émet des codes (`reason.transitive`, `level.high`…) accompagnés de paramètres, et chaque interface traduit au moment de l'affichage. Un rapport enregistré en français peut ainsi être relu en anglais.
3. **Interpolation homogène** `{param}` : `str.format` en Python et une expression régulière en TypeScript.
4. **Repli** : clé absente → anglais → la clé elle-même ; langue non prise en charge → français (langue par défaut).
5. **Persistance** : le paramètre `language` fait partie de `supply-shield.json`. Les boutons `FR | EN` de l'en-tête et la page *Paramètres* appellent `PUT /api/settings`, et la CLI relit le même fichier.
6. **Priorité de résolution** : option `--lang` > variable `SUPPLY_SHIELD_LANG` (pratique en CI) > fichier > défaut.
7. **Intégrité vérifiée par les tests** : un test garantit que les deux catalogues ont exactement les mêmes clés et les mêmes paramètres `{…}` pour chaque clé.

Les textes issus d'OSV (résumés d'avis) restent dans leur langue d'origine, l'anglais. Ils ne sont pas traduits automatiquement, pour ne pas altérer une information de sécurité.

### 5.3 Ajouter une langue

Il suffit de créer `locales/xx.json` avec les mêmes clés, puis d'ajouter `"xx"` à `SUPPORTED_LANGUAGES` (`i18n.py`) et à `LANGUAGES`/`CATALOGS` (`dashboard/src/i18n.ts`). Le test de parité signale toute clé manquante.

---

## 6. Sécurité de la plateforme

Un outil de sécurité traite par nature des **données hostiles**. Mesures mises en œuvre :

| Menace | Contre-mesure |
|---|---|
| XSS via un nom de paquet ou un résumé d'avis malveillant | Échappement systématique (`esc()`) de toute donnée insérée dans le DOM ; liens de référence limités aux schémas `http`/`https` ; `rel="noopener noreferrer"` |
| XXE / entités XML dans un `pom.xml` | `xml.etree.ElementTree` n'étend pas les entités externes (Python ≥ 3.7.1) |
| Lecture de fichiers arbitraires sur le serveur | L'API n'accepte que des **contenus** de fichiers, jamais des chemins |
| Déni de service | 2 000 fichiers et 150 millions de caractères au maximum par requête API ; 20 Mo par fichier texte, 1 Mo par fichier source, 200 Mo par archive côté CLI ; limites d'archives (§4.2.3) ; dossiers `node_modules`, `.git`, `vendor`… ignorés sur disque, dans les archives et dans le navigateur |
| Archives malveillantes (zip bomb, zip-slip) | Extraction uniquement en mémoire, jamais sur disque ; budget global de membres et d'octets, lecture plafonnée, profondeur d'imbrication limitée ; membres chiffrés refusés |
| Code source hostile | Les fichiers source sont **analysés, jamais exécutés** : `ast.parse` (Python) ne fait que construire l'arbre syntaxique ; JS et Go sont lus par expressions régulières |
| Usage abusif du contrôle réseau | `net-scan` exige `--authorized` pour toute cible autre que la machine locale, plafonne à 256 adresses et ne fait que des connexions, des lectures de bannière et des requêtes en lecture seule (pas d'authentification, de force brute ni d'exploitation). Le tableau de bord n'expose **pas** de déclenchement de balayage réseau, ce qui évite qu'une page web serve de relais |
| Collecte sur un serveur de production | `host-scan` ne fait que lire des fichiers ; la seule commande lancée est `rpm -qa` (requête), et seulement pour l'ancien format de base rpm |
| Exposition réseau | Serveur lié à `127.0.0.1` par défaut ; en Docker, les ports de l'application, de MySQL et d'Adminer ne sont publiés que sur `127.0.0.1` |
| Injection SQL | Requêtes paramétrées (SQLAlchemy Core), pour MySQL comme pour SQLite |
| Secrets | Paramètres de connexion dans `.env`, exclu de Git et de l'image Docker (`.dockerignore`). Sur ce poste de développement, le compte `root` sans mot de passe du MySQL local est utilisé, comme dans MySQL Workbench ; le serveur n'écoute que localement. En production : compte dédié limité au schéma `supply_shield` et mot de passe fort (`DB_USER` / `DB_PASSWORD`) |
| Compromission du conteneur | Image `python:3.13-slim` minimale, exécution sous un utilisateur **non-root** (UID 10001), sans outils de build (l'étape Node est jetée) |
| Chaîne d'approvisionnement de l'outil lui-même | Moteur d'analyse sans dépendance tierce ; dépendances figées (`requirements.txt`, `package-lock.json` avec `npm ci`) ; tableau de bord sans dépendance d'exécution. Supply-Shield s'analyse lui-même en CI (note A, §9.4). |

L'API ne comporte pas d'authentification : elle est conçue pour un usage local ou derrière un proxy authentifiant (§10).

---

## 7. Implémentation

### 7.1 Arborescence

```
backend/
  supply_shield/
    models.py        entités, PURL
    config.py        paramètres du projet (supply-shield.json)
    i18n.py          catalogues et traduction
    locales/         fr.json, en.json  (partagés avec le tableau de bord)
    parsers/         __init__.py (registre FORMATS, appariement, fusion, fichiers ignorés), detect.py (contenu),
                     archive.py, sbom.py, source.py, ospkg.py (dpkg, apk, rpm, inventaire), npm.py, pypi.py,
                     maven.py, gradle.py, go.py, ecosystems.py
    osdist.py        distributions → écosystèmes OSV, ordre des versions dpkg / rpm
    host.py          host-scan (lecture seule)
    image.py         images de conteneur (docker save / OCI, whiteouts)
    netscan.py       contrôle des services réseau exposés
    osv.py           client OSV, cache, conversion des avis
    cvss.py          CVSS v2 / v3.x / v4 (approché)
    typosquat.py     heuristiques et listes de référence
    risk.py          scores, recommandation de version, indice, note
    scanner.py       orchestration, déduplication, barrière CI
    exporters.py     CycloneDX, SARIF
    storage.py       persistance SQLAlchemy (MySQL / SQLite) : historique, constats, tendances, cache OSV
    api.py           FastAPI + service des fichiers statiques
    cli.py           commandes scan / config / serve / cache-purge
  tests/             119 tests pytest (113 sur SQLite + 6 propres à MySQL)
  requirements.txt   dépendances d'exécution figées ; requirements-dev.txt : + pytest, httpx
dashboard/
  src/ main.ts  i18n.ts  api.ts  types.ts  style.css
docker/mysql/        workbench-queries.sql
Dockerfile           image multi-étapes
docker-compose.yml   app + MySQL 8.4 + Adminer
.env.example         modèle des secrets (.env non versionné)
examples/            manifestes vulnérables de démonstration (8 écosystèmes)
.github/workflows/   supply-shield.yml
supply-shield.json   paramètres du projet
```

### 7.2 Technologies

| Composant | Version testée |
|---|---|
| Python | 3.14 en local, 3.13 dans l'image Docker (compatible ≥ 3.11 pour `tomllib`) |
| FastAPI / Uvicorn / Pydantic | 0.165 / 0.55 / 2.14 |
| SQLAlchemy / PyMySQL | 2.1 / 1.2 |
| MySQL / Adminer | 8.4 LTS / dernière |
| Node.js / TypeScript / Vite | 24 en local, 22 dans l'image / 7.0 / 8.4 |
| Docker / Compose | 29.8 / 5.5 |

### 7.3 Conteneurisation

**Image (`Dockerfile`, multi-étapes)**

1. `node:22-alpine` : `npm ci` puis `npm run build` du tableau de bord. Les catalogues FR/EN du backend sont copiés au préalable, puisque le tableau de bord les importe.
2. `python:3.13-slim` : installation des dépendances figées, copie du paquet `supply_shield` et du `dist/` construit. Seul cet étage est conservé, sans Node ni sources TypeScript.
3. Utilisateur non-root `shield` ; volume `/data` pour `supply-shield.json` (langue, seuil, pondérations), initialisé avec les paramètres du projet ; `HEALTHCHECK` sur `/api/health`.
4. `ENTRYPOINT python -m supply_shield` : la même image sert de serveur (`serve`, par défaut) et de scanner ponctuel (`docker run … scan /workspace`).

**Orchestration (`docker-compose.yml`)**

| Service | Image | Rôle | Port hôte |
|---|---|---|---|
| `app` | `supply-shield:latest` | API et tableau de bord ; se connecte au MySQL défini dans `.env` (par défaut celui de l'hôte, `host.docker.internal:3307`, `root`) et réessaie environ une minute au démarrage | `127.0.0.1:8000` |
| `adminer` | `adminer` | Interface web d'administration MySQL, serveur prérempli depuis `.env` | `127.0.0.1:8081` |
| `db` (profil `bundled-db`, optionnel) | `mysql:8.4` | MySQL intégré pour les postes sans serveur : `utf8mb4`, volume `mysql-data`, *healthcheck* `mysqladmin ping` ; `app` l'attend seulement s'il est activé (`depends_on … required: false`) | `127.0.0.1:3306` |

```powershell
Copy-Item .env.example .env      # DB_HOST / DB_PORT / DB_USER / DB_PASSWORD (défaut : localhost:3307, root, sans mot de passe)
docker compose up -d --build
# sans MySQL sur le poste : docker compose --profile bundled-db up -d --build  (et DB_HOST=db, DB_PORT=3306 dans .env)
```

Le passage du MySQL intégré au serveur de l'hôte a été effectué par **migration** des données (11 analyses, 226 constats, 854 entrées de cache, recomptées table par table), puis vérifié de bout en bout : une analyse lancée depuis le tableau de bord apparaît bien dans la base `supply_shield` du port 3307.

Le premier démarrage du MySQL intégré initialise le répertoire de données et peut prendre plusieurs minutes sur un poste Windows. La fenêtre du *healthcheck* (`start_period` 120 s, 60 essais) en tient compte.

---

## 8. Tests et validation

### 8.1 Stratégie

- **Tests unitaires et d'intégration** (`pytest`) **sans réseau** : un faux client OSV (`FakeOSV`) fournit des avis déterministes. 113 tests s'exécutent sur SQLite ; si `SUPPLY_SHIELD_TEST_DATABASE_URL` est défini, les tests de persistance sont **rejoués sur MySQL** (119 tests). Chaque test MySQL nettoie ses propres données. Les contrôles réseau sont testés contre de **faux services locaux** (bannière SSH, Redis sans authentification, Apache 2.4.49, serveur TLS au certificat auto-signé expiré généré à la volée) : aucun test ne sort de la machine.
- **Test de bout en bout** réel contre `api.osv.dev` sur les exemples, via la CLI puis via la pile Docker (application et MySQL).
- **Validation du tableau de bord** dans un navigateur piloté (Playwright) : téléversement de 4 manifestes, analyse, dépliage d'un constat, bascule FR → EN, enregistrement des paramètres, historique, tendances.
- **Validation SQL** : le fichier `workbench-queries.sql` est exécuté tel quel dans le conteneur MySQL.

### 8.2 Couverture fonctionnelle

| Domaine | Cas testés |
|---|---|
| Parseurs | lockfile npm v1 et v3 (directe/hissée/transitive/dev), plages `package.json`, `requirements.txt` (normalisation, extras, marqueurs, continuations, `--hash`, `-r`, URL), `poetry.lock`, `Pipfile.lock`, `pom.xml` (propriétés, `dependencyManagement`, portée, propriété non résolue), `go.mod` (indirect, stdlib, `+incompatible`), priorité lockfile > manifeste, fichier invalide, BOM |
| Nouveaux formats | `yarn.lock` v1 et Berry (directes via `package.json`, workspace exclu), `pnpm-lock.yaml` v5/v6/v9 (pairs, importers, dev), Gradle (variables, notation map, `test*`, `1.+`) + `gradle.lockfile` + catalogue, `go.sum` (transitifs, version max), `pyproject.toml` (PEP 621, Poetry, groupes, `path` exclu), `uv.lock` ; `Cargo.lock`/`Cargo.toml`, `composer.lock`, `Gemfile.lock` (plateformes) / `Gemfile` (groupes), `packages.lock.json`, `.csproj` (propriétés, `[x]`, projet de test), `Directory.Packages.props`, `packages.config` ; manifeste seul → `lockfile_needed` |
| SBOM | PURL (encodage `%40`, scope non encodé, qualificatifs), CycloneDX (graphe racine, `optional` = dev, composants `deb` comptés), SPDX (relations, racine exclue) |
| Détection par le contenu | 4 fichiers renommés reconnus (requirements, lockfile npm, POM, go.sum) ; 3 fichiers non reconnus avec motif (`notes.txt`, `config.json`, PNG binaire) |
| Archives | zip de projet contenant un `.war` contenant un `.jar` (pom.properties), `node_modules` ignoré dans l'archive, wheel, `.tar.gz` ; profondeur > 3, budget d'octets dépassé, archive corrompue, archive vide |
| Code source | Python (stdlib, correspondances import→distribution, Google Cloud, relatifs, module local), JS/TS (builtins, `node:`, relatifs, alias `@/`, sous-chemins, scopes, commentaires), Go (stdlib, réduction au module, module propre exclu) ; déclaration > déduction, plage écartée face à une version exacte, désactivation ; score nul sauf typosquat |
| Systèmes et serveurs | ordre dpkg (6 cas) et rpm (6 cas), écosystèmes OSV (dont Oracle → non couvert), dpkg (paquet source, version source, désinstallé, continuation), apk (origine), `rpmdb.sqlite` synthétique en mode WAL (époque, SRPM, `gpg-pubkey`), BerkeleyDB signalée, os-release manquant ou non couvert, fichiers renommés, PURL `deb`/`rpm` (upstream, epoch, distro), inventaire ; correctif et triage lus dans le bloc de la version analysée (Debian 13 vs 14, préfixe Ubuntu `:LTS`), recommandation selon l'ordre Debian, écosystèmes inconnus jamais envoyés à OSV ; image `docker save` synthétique à deux couches (*whiteout*, lien symbolique os-release, paquets Python/Node installés, lockfile) ; `host-scan` sur une racine montée |
| Réseau | 5 faux services : CVE-2024-6387 (et variante rétroportée Ubuntu), Redis sans authentification non déclassé sur bouclage, Apache 2.4.49 (CVE + HTTP en clair + divulgation de version), TLS expiré et non approuvé ; ports, CIDR, plafond, autorisation (API et CLI), rapport (score, SBOM sans service, SARIF sans lien OSV), import API |
| CVSS | 5 vecteurs v3 de référence, v2, v4 (y compris impact uniquement subséquent), vecteur invalide, bandes de sévérité |
| Risque | facteurs transitive/dev/sans correctif, malveillant = 100, typosquat + non figée, paquet sain = 0, recommandation ignorant les branches antérieures, pré-versions, indice et notes |
| Typosquatting | 7 vrais positifs (4 techniques, 4 écosystèmes), 7 vrais négatifs (dont paquets scopés, même groupe/propriétaire, `pydantic-core`) |
| OSV | conversion (CVSS, filtrage des `affected`, libellé de sévérité, `MAL-`), fusion des alias |
| Plateforme | pipeline complet et barrière, mode hors ligne, exclusion du dev, CycloneDX, SARIF FR/EN, parité des catalogues (et détection d'accents corrompus), résolution de la langue (fichier/option/variable), CLI (config persistante, langue, codes de sortie 0/1/2, SBOM), `--exclude`, API (paramètres, i18n, analyse multi-écosystème, historique, projets, tendances, moteur de base, exports, suppression, entrées invalides) |
| Persistance (SQLite **et** MySQL) | aller-retour d'un rapport, lignes `scan_findings` (malveillant, version corrective), vue `v_latest_risky_packages`, ré-enregistrement idempotent, suppression ; projets et tendances (ordre chronologique, dernière analyse) ; cache OSV (TTL, écrasement, expiration) ; le client OSV ne refait aucun appel HTTP au second passage ; construction de l'URL MySQL avec échappement du mot de passe |

```
$ python -m pytest                                   # SQLite
113 passed, 1 skipped in 8.1s
$ SUPPLY_SHIELD_TEST_DATABASE_URL=mysql+pymysql://… python -m pytest
119 passed in 12.0s
```

---

## 9. Résultats expérimentaux

### 9.1 Analyse des exemples (OSV en direct)

Les quatre manifestes npm, PyPI, Maven et Go de `examples/` contiennent volontairement des versions vulnérables connues et deux typosquats (les exemples Rust, PHP, Ruby et .NET sont traités au §9.5).

| Indicateur | Valeur |
|---|---|
| Dépendances | 24 (19 directes) sur 4 écosystèmes |
| Paquets vulnérables | 21 |
| Enregistrements OSV bruts → vulnérabilités uniques après fusion des alias | 333 → 275 |
| Paquets malveillants | 1 (`axois`, MAL-2025-15245) |
| Typosquats suspectés | 2 (`axois` → `axios`, `colourama` → `colorama`) |
| Répartition | 6 critiques, 9 élevés, 6 moyens, 1 faible, 2 aucun |
| Indice / note | 100 / F, barrière (seuil « élevé ») : **échec**, 15 paquets |

Extrait du classement produit :

| Score | Paquet | Justification principale |
|---|---|---|
| 100 | npm `axois@0.0.1` | Paquet malveillant connu |
| 100 | Maven `log4j-core@2.14.1` | Log4Shell CVSS 10 → mettre à jour vers 2.25.4 |
| 100 | Maven `jackson-databind@2.9.8` | 60 vulnérabilités, CVSS 9.8 |
| 100 | PyPI `django@3.2.0` | 38 vulnérabilités, CVSS 9.8 |
| 83,3 | npm `minimist@1.2.5` | CVSS 9.8 mais **transitive** → 1.2.6 |
| 86,2 | Go `dgrijalva/jwt-go` | CVSS 7.5, **aucun correctif** (paquet abandonné) |
| 53,4 | PyPI `colourama` | Aucune CVE, **typosquat** de `colorama` + version figée |
| 26,4 | Maven `junit@4.12` | CVSS 5.5 mais dépendance de **test** |
| 0 | npm `jest`, Go `logrus` | Sains |

Lecture : le modèle remplit son rôle de hiérarchisation. `junit` (CVSS 5.5, test) passe derrière `minimist` (CVSS 9.8, transitive), qui passe lui-même derrière `log4j-core` (direct, CVSS 10). Le paquet `colourama`, invisible pour un scanner fondé uniquement sur les CVE, ressort au niveau « moyen ».

### 9.2 Performance

Mesures réelles via la pile Docker (application et MySQL), sur les 4 manifestes d'exemple :

| Analyse | Durée | Appels OSV |
|---|---|---|
| Première analyse, cache vide (24 dépendances, environ 400 avis téléchargés) | 42 s | 1 requête groupée + environ 400 détails, 8 en parallèle |
| Analyse suivante, cache chaud | **0,6 s** | aucun |

Le temps à froid est dominé par le téléchargement des avis. Le cache MySQL, partagé, le rend amorti pour tous les projets qui ont des dépendances en commun.

### 9.3 Suivi de l'évolution du risque

Scénario de remédiation enregistré dans MySQL et affiché dans la vue *Tendances* :

| Analyse | Action | Indice | Note | Vulnérabilités | Critiques |
|---|---|---|---|---|---|
| 1 | État initial | 100 | F | 275 | 6 |
| 2 | Mise à jour de django, requests, PyYAML, urllib3, flask, log4j, jackson, commons-collections | 100 | F | 146 | 1 |
| 3 | Suppression de la dépendance npm contenant le paquet malveillant `axois` | 82 | D | 128 | 0 |

L'indice reste à 100 tant que le paquet malveillant est présent (§4.6), puis il chute dès sa suppression. La vue affiche alors « ▼ −18 · en amélioration ». La requête 5 de `workbench-queries.sql` donne le même delta côté SQL.

### 9.4 Auto-analyse (dogfooding)

Supply-Shield analysé par lui-même (`scan . --exclude "examples/*"`) : **0 vulnérabilité, note A**. Deux corrections sont issues de cet exercice :

- la première exécution a révélé un **faux positif** de typosquatting (`pydantic-core` signalé comme affixe de `pydantic`) ; l'heuristique a été corrigée (§4.5) ;
- l'ajout de `pyproject.toml` a fait chuter la note à D : les bornes minimales (`PyMySQL>=1.1`, `cryptography>=42`) étaient vérifiées contre OSV alors que `requirements.txt` fige les versions réellement installées. La règle « une version exacte connue rend les plages redondantes » (§4.2.6) a rétabli la note A.

Avec l'analyse du code source activée, l'ensemble des fichiers Python et TypeScript du projet ne fait apparaître qu'**un** paquet déduit non déclaré : `pydantic`, importé directement par `api.py` mais seulement présent comme dépendance transitive de FastAPI. C'est exactement le signal attendu : une dépendance directe implicite. Chaque cas a reçu un test de non-régression.

### 9.5 Nouveaux écosystèmes et fichiers hétérogènes

**Écosystèmes Rust, PHP, Ruby et .NET** (`examples/rust`, `php`, `ruby`, `dotnet`, OSV en direct) : 11 dépendances, 9 vulnérables, 85 vulnérabilités. Exemples : `nokogiri 1.13.0` (31 avis, CVSS 9.5, correctif 1.19.5), `rack 2.2.3` (CVSS 10), `smallvec 1.6.0` (débordement de tampon, CVSS 9.8), `guzzlehttp/guzzle 7.4.0`, `Newtonsoft.Json 12.0.3`, et `System.Text.Encodings.Web 4.5.0` (transitive, RCE CVSS 9.8 → 83,3). Ce test a aussi révélé un faux positif (la gemme légitime `racc` prise pour un squat de `rack`), corrigé en enrichissant la liste de référence.

**Téléversement hétérogène** dans le tableau de bord (pile Docker) de six fichiers : une archive `legacy-project.zip` (Gemfile.lock et Cargo.lock dans des sous-dossiers, un README), un `jackson-databind-2.9.8.jar`, un `deps-frozen.txt` (requirements renommé), un `worker.py`, un `logo.png` et des notes `meeting-notes.txt`.

| Fichier | Résultat |
|---|---|
| `legacy-project.zip` | 2 lockfiles extraits et analysés (`legacy-project.zip!/legacy/Gemfile.lock`, `…/cli/Cargo.lock`) ; README ignoré silencieusement (contenu d'archive) |
| `jackson-databind-2.9.8.jar` | Identifié par `pom.properties` → 60 vulnérabilités, critique, correctif 2.18.11 |
| `deps-frozen.txt` | Reconnu par le contenu → `django 3.2.0`, critique |
| `worker.py` | `pyyaml` (déduit, score 0) et `reqeusts` (**typosquat** de `requests`, 52,8) ; `os` exclu |
| `logo.png` | Ignoré : « fichier binaire non pris en charge » |
| `meeting-notes.txt` | Ignoré : « format non reconnu (ni par le nom ni par le contenu) » |

La sélection d'un **dossier** entier (`dashboard/`) conserve l'arborescence, ce qui permet l'appariement lockfile/manifeste, et écarte d'emblée côté navigateur les 812 fichiers de `node_modules`.

### 9.6 Serveurs, images et réseau

**Images réelles** (OSV en direct) :

| Image | Système | Paquets | Résultat |
|---|---|---|---|
| `supply-shield:latest` (notre image) | Debian 13 | 61 paquets source + 20 paquets Python installés | 95 vulnérabilités, dont 26 jugées « unimportant » par Debian (plafonnées) ; aucune ne touche les paquets Python |
| `nginx:alpine` | Alpine 3.24 | 59 | 105 vulnérabilités ; correctifs Alpine identifiés (`curl` → `8.23.0-r0`, `openssl` → `3.5.9-r1`) |
| `rockylinux:9-minimal` | Rocky Linux 9 | 99 (base rpm SQLite) | 1 vulnérable : `curl 7.76.1-43.el9` → `7.76.1-44.el9_9.1` |
| `mysql:8.4` | Oracle Linux 9.8 | — | Base rpm lue, distribution signalée « non couverte par OSV » ; les 20 paquets Python de l'image sont analysés (6 vulnérables) |

**host-scan** exécuté dans un conteneur Debian : inventaire identique à celui de l'analyse de la même image (61 paquets source + 20 paquets Python), ce qui recoupe les deux chemins de collecte. Avec `--push`, le rapport apparaît dans l'historique du tableau de bord.

**net-scan 127.0.0.1** (cette machine, 5 s) : 8 services ouverts, dont MySQL identifié par sa poignée de main (`MySQL 8.4.11`), PostgreSQL, MongoDB, SMB, et trois services HTTP en clair. Tous sont classés « faible », car limités à l'interface de bouclage. Une cible extérieure sans `--authorized` est refusée avant toute connexion.

Ces essais ont mis au jour quatre défauts, corrigés et couverts par des tests :

1. **Correctif d'une autre version de la distribution** : `util-linux` sous Debian 13 se voyait recommander `2.42.4-1`, correctif propre à Debian 14. Les blocs `affected` sont désormais filtrés par écosystème.
2. **Base rpm en mode WAL** illisible en mémoire (« unable to open database file ») : en-tête ramené au mode journal classique.
3. **Réponse réseau perdue** : un service qui garde la connexion ouverte après avoir répondu (Redis) faisait expirer la lecture, et la réponse déjà reçue était jetée. Elle est maintenant conservée.
4. **Colonne `ecosystem` trop courte** (`VARCHAR(10)`) pour `Rocky Linux:9` ou `openSUSE:Leap 15.5` : migration automatique vers `VARCHAR(40)` au démarrage, vérifiée sur la base MySQL existante.

---

## 10. Limites et perspectives

| Limite actuelle | Piste d'amélioration |
|---|---|
| Les dépendances transitives Maven et pip ne sont connues que si elles figurent dans un lockfile | Résolution via `mvn dependency:tree`, `pip-compile`, ou lecture de `go.sum` / `gradle.lockfile` |
| Formats non pris en charge : `bun.lockb`, Pipfile, SBOM XML / SPDX tag-value, `.gem`, `.crate` ; imports Java, C#, PHP, Ruby | Nouveaux parseurs : l'architecture est extensible via le registre `FORMATS` |
| Les imports du code source ne donnent pas de version | Résoudre la version installée via un environnement (`site-packages`, `node_modules`) ou les métadonnées de build |
| Les binaires sans métadonnées (exécutables, JAR sans `pom.properties`) ne sont pas identifiés | Empreintes (SHA-1 → recherche Maven Central, deps.dev), analyse de binaires Go (`buildinfo`) |
| Oracle Linux, Windows et macOS : paquets système absents d'OSV | Sources complémentaires (OVAL Oracle, catalogue Microsoft MSRC), ou base NVD par CPE |
| Contrôle réseau limité aux règles fournies : TCP seulement (pas d'UDP : DNS, SNMP), pas de suites de chiffrement faibles détaillées, versions annoncées non vérifiables (rétroportages) | Sondes UDP, inventaire des suites TLS, corrélation automatique avec le `host-scan` de la même machine pour lever les doutes de rétroportage |
| Pas d'analyse de configuration du système (SSH `PermitRootLogin`, permissions, durcissement) | Contrôles de type CIS Benchmark lus par `host-scan` |
| Pas d'**analyse d'atteignabilité** (le code vulnérable est-il réellement appelé ?) | Graphe d'appels (par ex. `govulncheck`) comme facteur supplémentaire |
| La probabilité d'exploitation n'est pas prise en compte | Intégrer **EPSS** (FIRST) et le catalogue **CISA KEV** comme facteurs multiplicatifs |
| CVSS v4 approché | Implémenter la table officielle des macro-vecteurs |
| Listes de paquets populaires statiques | Les alimenter depuis les statistiques de téléchargement (npm, PyPI BigQuery, deps.dev) |
| Pas de signaux de santé des projets (mainteneurs, activité, signatures) | OpenSSF Scorecard, vérification Sigstore / provenance SLSA |
| API sans authentification | Jetons d'API, OIDC, rôles, mode multi-projets |
| Schéma créé au démarrage (`create_all`), sans migrations versionnées | Migrations **Alembic** pour faire évoluer le schéma MySQL sans perte de données |
| Rapport complet stocké en JSON dans `scans.data` | Colonne native `JSON` MySQL, ou normalisation complète des vulnérabilités pour des requêtes plus fines |
| Pas de notifications | Re-analyse planifiée de l'historique et alertes (courriel, webhook) lors de la publication d'une nouvelle CVE |

---

## 11. Conclusion

Supply-Shield répond à la problématique posée par une chaîne complète, de l'inventaire à la décision :

- **inventaire** de 8 écosystèmes (npm, PyPI, Maven/Gradle, Go, Rust, PHP, Ruby, .NET ; 29 formats), y compris dans les archives, les SBOM existants et les imports du code, avec reconnaissance par le contenu et justification de chaque fichier ignoré, et **SBOM CycloneDX** normalisé en sortie ;
- **détection** combinant une base de vulnérabilités à jour (OSV), les avis de paquets malveillants et des heuristiques de typosquatting qui fonctionnent hors ligne ;
- **évaluation** par un modèle de risque contextuel, paramétrable et surtout **explicable**, qui ramène des centaines d'alertes à une liste ordonnée d'actions (« mettre à jour X vers la version Y ») ;
- **intégration** dans le cycle de développement : barrière CI, SARIF pour GitHub Code Scanning, tableau de bord web ;
- **suivi** : historique et tendances par projet dans une base **MySQL**, explorable avec MySQL Workbench grâce aux vues et requêtes fournies ;
- **déploiement** : pile complète (application, base, administration) conteneurisée avec **Docker Compose**, démarrée en une commande ;
- **serveurs** : paquets système Linux (Debian, Ubuntu, Alpine, famille RHEL, SUSE…), analyse de l'hôte, des images de conteneur et des services réseau exposés, dans le même modèle de rapport ;
- **accessibilité** : interface entièrement bilingue français/anglais, réglable dans les paramètres du projet et cohérente entre le tableau de bord, la ligne de commande et les rapports.

L'architecture hybride Python/TypeScript, articulée autour de contrats JSON et de catalogues de traduction partagés, garde le moteur d'analyse sans dépendance tierce, testable hors ligne (119 tests, sur SQLite et MySQL) et extensible à de nouveaux écosystèmes et de nouveaux signaux de risque.

---

## Annexes

### A. Référence des paramètres (`supply-shield.json`)

| Clé | Type | Défaut | Description |
|---|---|---|---|
| `language` | `fr` \| `en` | `fr` | Langue du tableau de bord, de la CLI et du SARIF |
| `fail_on` | niveau | `high` | Seuil de la barrière CI (`none` = désactivée) |
| `offline` | bool | `false` | Ne pas interroger OSV |
| `include_dev` | bool | `true` | Inclure les dépendances dev/test |
| `typosquat_detection` | bool | `true` | Activer les heuristiques |
| `source_imports` | bool | `true` | Déduire des dépendances des imports `.py`, `.js`/`.ts`, `.go` |
| `cache_ttl_hours` | int | `24` | Durée du cache OSV (0 = désactivé) |
| `osv_url` | URL | `https://api.osv.dev` | Miroir OSV éventuel |
| `weights.transitive_factor` | float | `0.85` | Facteur dépendance transitive |
| `weights.dev_factor` | float | `0.6` | Facteur dev/test |
| `weights.no_fix_factor` | float | `1.15` | Facteur absence de correctif |
| `weights.unpinned_penalty` | float | `10` | Pénalité version non figée |
| `weights.typosquat_weight` | float | `60` | Points maximum du typosquatting |

### B. Référence de la CLI

```
supply-shield [--config-dir DIR] scan [PATH]
    [--lang fr|en] [--fail-on none|low|medium|high|critical]
    [--format table|json|sbom|sarif] [-o FICHIER]
    [--sbom FICHIER] [--sarif FICHIER] [--project NOM]
    [--exclude GLOB]... [--offline] [--no-dev] [--no-source] [--all] [--no-color] [--save]
supply-shield [--config-dir DIR] config [--set CLE=VALEUR]...
supply-shield [--config-dir DIR] serve [--host 127.0.0.1] [--port 8000]
supply-shield [--config-dir DIR] cache-purge [--all]
supply-shield host-scan [--root /] [--path DIR]... [--no-python] [--no-node] [options de sortie] [--push URL]
supply-shield image NOM|archive.tar [options de sortie] [--push URL]
supply-shield net-scan HÔTE|CIDR... [--ports 22,80,8000-8100] [--timeout 1.5] [--authorized] [options de sortie] [--push URL]
# options de sortie : --lang --fail-on --format --output --sbom --sarif --project --all --no-color --save
```

### C. Variables d'environnement

| Variable | Rôle |
|---|---|
| `SUPPLY_SHIELD_LANG` | Impose la langue (`fr` / `en`) |
| `SUPPLY_SHIELD_CONFIG` | Chemin du fichier de paramètres |
| `SUPPLY_SHIELD_DATABASE_URL` | URL SQLAlchemy complète (`mysql+pymysql://…` ou `sqlite:///…`) |
| `SUPPLY_SHIELD_DB_HOST` / `_PORT` / `_NAME` / `_USER` / `_PASSWORD` | Connexion MySQL par composants (utilisée par Docker Compose) |
| `SUPPLY_SHIELD_DB` | Chemin du fichier SQLite de repli |
| `SUPPLY_SHIELD_TEST_DATABASE_URL` | Active les variantes MySQL des tests |

### D. Connexion MySQL Workbench

La connexion MySQL Workbench qui pointe vers le serveur configuré dans `.env` suffit ; par défaut, *Local instance* : Hostname `localhost`, Port `3307`, Username `root`, mot de passe vide. Le schéma `supply_shield` (tables `scans`, `scan_findings`, `osv_cache` et vues `v_project_trends`, `v_latest_risky_packages`) y apparaît. Ouvrir ensuite `docker/mysql/workbench-queries.sql`.

### E. Glossaire

| Terme | Définition |
|---|---|
| SBOM | *Software Bill of Materials* : inventaire des composants d'un logiciel |
| PURL | *Package URL* : identifiant universel de paquet |
| CVE / GHSA / PYSEC | Identifiants d'avis de vulnérabilité (MITRE, GitHub, PyPA) |
| CVSS | *Common Vulnerability Scoring System* : sévérité de 0 à 10 |
| OSV | *Open Source Vulnerabilities* : format et base agrégée de Google/OpenSSF |
| SARIF | *Static Analysis Results Interchange Format* (OASIS) |
| Typosquatting | Publication d'un paquet au nom proche d'un paquet populaire pour piéger les utilisateurs |
| Dépendance transitive | Dépendance d'une dépendance |
| Barrière CI | Contrôle automatique qui fait échouer un pipeline au-delà d'un seuil de risque |













cd backend; .\.venv\Scripts\python -m supply_shield --config-dir .. serve   # http://127.0.0.1:8000
.\.venv\Scripts\python -m supply_shield scan ..\examples                    # CLI scan