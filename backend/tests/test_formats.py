import base64
import io
import json
import tarfile
import zipfile

import pytest

from supply_shield.parsers import parse_files
from supply_shield.parsers.sbom import parse_purl
from supply_shield.scanner import collect_files


def deps_of(files, **kw):
    res = parse_files(files, **kw)
    return {d.name: d for d in res.deps}, res


# ------------------------------------------------------------------ more lockfiles

YARN_V1 = '''# yarn lockfile v1


"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.10.4":
  version "7.12.13"
  dependencies:
    lodash "^4.17.0"

lodash@^4.17.0:
  version "4.17.15"
'''

YARN_BERRY = '''__metadata:
  version: 6

"demo@workspace:.":
  version: 0.0.0-use.local
  resolution: "demo@workspace:."

"lodash@npm:^4.17.0, lodash@npm:^4.17.10":
  version: 4.17.15
  resolution: "lodash@npm:4.17.15"
'''


def test_yarn_v1_and_berry_with_package_json_direct_flags():
    pkg = '{"dependencies": {"lodash": "^4.17.0"}}'
    deps, _ = deps_of({"a/yarn.lock": YARN_V1, "a/package.json": pkg})
    assert deps["lodash"].version == "4.17.15" and deps["lodash"].direct
    assert deps["@babel/code-frame"].version == "7.12.13" and not deps["@babel/code-frame"].direct
    deps, res = deps_of({"yarn.lock": YARN_BERRY})
    assert set(deps) == {"lodash"} and deps["lodash"].version == "4.17.15"


PNPM_V6 = """lockfileVersion: '6.0'

dependencies:
  express:
    specifier: ^4.17.0
    version: 4.17.1

devDependencies:
  jest:
    specifier: ^29.0.0
    version: 29.7.0

packages:

  /express@4.17.1:
    resolution: {integrity: sha512-x}
    dev: false

  /qs@6.7.0:
    resolution: {integrity: sha512-y}
    dev: false

  /jest@29.7.0(@types/node@20.0.0):
    resolution: {integrity: sha512-z}
    dev: true
"""

PNPM_V9 = """lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      '@scope/lib':
        specifier: ^1.0.0
        version: 1.2.0

packages:

  '@scope/lib@1.2.0':
    resolution: {integrity: sha512-x}

  ms@2.1.3:
    resolution: {integrity: sha512-y}

snapshots:

  ms@2.1.3: {}
"""

PNPM_V5 = """lockfileVersion: 5.4
specifiers:
  lodash: ^4.17.0
dependencies:
  lodash: 4.17.15
packages:
  /lodash/4.17.15:
    resolution: {integrity: sha512-x}
    dev: false
  /@types/node/20.0.0_react@18.0.0:
    dev: true
"""


def test_pnpm_lockfile_versions():
    deps, _ = deps_of({"pnpm-lock.yaml": PNPM_V6})
    assert deps["express"].direct and not deps["qs"].direct
    assert deps["jest"].version == "29.7.0" and deps["jest"].dev
    deps, _ = deps_of({"pnpm-lock.yaml": PNPM_V9})
    assert deps["@scope/lib"].version == "1.2.0" and deps["@scope/lib"].direct and not deps["ms"].direct
    deps, _ = deps_of({"pnpm-lock.yaml": PNPM_V5})
    assert deps["lodash"].version == "4.17.15" and deps["@types/node"].version == "20.0.0"


def test_gradle_build_lockfile_and_catalog():
    build = """
    ext { log4jVersion = '2.14.1' }
    dependencies {
        implementation "org.apache.logging.log4j:log4j-core:$log4jVersion"
        implementation group: 'com.google.guava', name: 'guava', version: '30.0-jre'
        testImplementation("junit:junit:4.12")
        api 'org.slf4j:slf4j-api:1.+'
    }"""
    deps, _ = deps_of({"build.gradle": build})
    assert deps["org.apache.logging.log4j:log4j-core"].version == "2.14.1"
    assert deps["com.google.guava:guava"].version == "30.0-jre"
    assert deps["junit:junit"].dev
    assert not deps["org.slf4j:slf4j-api"].pinned
    lock = ("# This is a Gradle generated file for dependency locking.\n"
            "org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath,runtimeClasspath\n"
            "org.apache.logging.log4j:log4j-api:2.14.1=compileClasspath,runtimeClasspath\nempty=\n")
    deps, res = deps_of({"m/build.gradle": build, "m/gradle.lockfile": lock})
    assert deps["org.apache.logging.log4j:log4j-core"].direct
    assert not deps["org.apache.logging.log4j:log4j-api"].direct
    assert {"file": "m/build.gradle", "reason": "superseded", "by": "gradle.lockfile"} in res.skipped
    catalog = '[versions]\njackson = "2.9.8"\n[libraries]\n' \
              'jackson = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }\n' \
              'gson = "com.google.code.gson:gson:2.8.0"\n'
    deps, _ = deps_of({"gradle/libs.versions.toml": catalog})
    assert deps["com.fasterxml.jackson.core:jackson-databind"].version == "2.9.8"
    assert deps["com.google.code.gson:gson"].version == "2.8.0"


def test_go_sum_adds_transitive_modules():
    mod = "module example.com/app\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.6.0\n"
    gosum = ("github.com/gin-gonic/gin v1.6.0 h1:aaa=\ngithub.com/gin-gonic/gin v1.6.0/go.mod h1:bbb=\n"
             "golang.org/x/net v0.6.0 h1:ccc=\ngolang.org/x/net v0.7.0 h1:ddd=\n"
             "golang.org/x/sys v0.1.0/go.mod h1:eee=\n")
    deps, _ = deps_of({"go.mod": mod, "go.sum": gosum})
    assert deps["github.com/gin-gonic/gin"].direct
    assert deps["golang.org/x/net"].version == "0.7.0" and not deps["golang.org/x/net"].direct
    assert "golang.org/x/sys" not in deps  # only referenced through go.mod hashes


def test_pyproject_pep621_poetry_and_uv_lock():
    pyproject = """
[project]
name = "app"
dependencies = ["requests==2.19.0", "Django>=3.2"]
[project.optional-dependencies]
test = ["pytest==8.0.0"]
[tool.poetry.dependencies]
python = "^3.11"
PyYAML = "5.3"
flask = {version = "^1.0", optional = true}
local = {path = "../local"}
"""
    deps, _ = deps_of({"pyproject.toml": pyproject})
    assert deps["requests"].version == "2.19.0" and deps["requests"].pinned
    assert deps["django"].version == "3.2" and not deps["django"].pinned
    assert deps["pytest"].dev
    assert deps["pyyaml"].version == "5.3" and deps["pyyaml"].pinned
    assert deps["flask"].version == "1.0" and "python" not in deps and "local" not in deps
    uv = """version = 1
requires-python = ">=3.11"
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
[[package]]
name = "requests"
version = "2.19.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "urllib3"
version = "1.26.4"
source = { registry = "https://pypi.org/simple" }
"""
    deps, _ = deps_of({"uv.lock": uv, "pyproject.toml": pyproject})
    assert "app" not in deps
    assert deps["requests"].direct and not deps["urllib3"].direct


# ------------------------------------------------------------------ new ecosystems

def test_cargo_composer_gems_nuget():
    cargo_lock = """version = 3
[[package]]
name = "demo"
version = "0.1.0"
dependencies = ["time", "smallvec 1.6.0"]
[[package]]
name = "time"
version = "0.1.43"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "smallvec"
version = "1.6.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "libc"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
    cargo_toml = '[package]\nname = "demo"\n[dependencies]\ntime = "0.1"\n[dev-dependencies]\nsmallvec = "1"\n'
    deps, res = deps_of({"r/Cargo.lock": cargo_lock, "r/Cargo.toml": cargo_toml})
    assert deps["time"].ecosystem == "crates.io" and deps["time"].direct and not deps["libc"].direct
    assert deps["smallvec"].dev and "demo" not in deps
    assert deps["time"].purl == "pkg:cargo/time@0.1.43"

    composer_lock = json.dumps({"content-hash": "x", "packages": [{"name": "guzzlehttp/guzzle", "version": "7.4.0"}],
                                "packages-dev": [{"name": "phpunit/phpunit", "version": "v9.5.0"}]})
    deps, _ = deps_of({"composer.lock": composer_lock})
    assert deps["guzzlehttp/guzzle"].ecosystem == "Packagist" and deps["phpunit/phpunit"].version == "9.5.0"
    assert deps["phpunit/phpunit"].dev

    gemfile_lock = """GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.13.0-x86_64-linux)
      racc (~> 1.4)
    racc (1.6.0)
    rspec (3.10.0)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  nokogiri
  rspec

BUNDLED WITH
   2.3.26
"""
    gemfile = "source 'https://rubygems.org'\ngem 'nokogiri'\ngroup :development, :test do\n  gem 'rspec'\nend\n"
    deps, _ = deps_of({"Gemfile.lock": gemfile_lock, "Gemfile": gemfile})
    assert deps["nokogiri"].version == "1.13.0" and deps["nokogiri"].direct
    assert not deps["racc"].direct and deps["rspec"].dev

    lock = json.dumps({"version": 1, "dependencies": {"net6.0": {
        "Newtonsoft.Json": {"type": "Direct", "requested": "[12.0.3, )", "resolved": "12.0.3"},
        "System.Memory": {"type": "Transitive", "resolved": "4.5.0"}, "Lib": {"type": "Project"}}}})
    deps, _ = deps_of({"packages.lock.json": lock})
    assert deps["Newtonsoft.Json"].direct and not deps["System.Memory"].direct and "Lib" not in deps


def test_msbuild_properties_test_projects_and_central_versions():
    csproj = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><JsonVersion>12.0.3</JsonVersion></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="$(JsonVersion)" />
    <PackageReference Include="Serilog"><Version>[2.10.0]</Version></PackageReference>
    <PackageReference Include="Polly" />
  </ItemGroup>
</Project>"""
    props = '<Project><ItemGroup><PackageVersion Include="Polly" Version="7.2.0" /></ItemGroup></Project>'
    deps, _ = deps_of({"src/App.csproj": csproj, "Directory.Packages.props": props})
    assert deps["Newtonsoft.Json"].version == "12.0.3" and deps["Serilog"].version == "2.10.0"
    assert deps["Polly"].version == "7.2.0"  # the unversioned reference is merged into the central one
    test = '<Project><ItemGroup><PackageReference Include="xunit" Version="2.4.1" />' \
           '<PackageReference Include="Moq" Version="4.16.0" /></ItemGroup></Project>'
    deps, _ = deps_of({"tests/App.Tests.csproj": test})
    assert deps["Moq"].dev
    deps, _ = deps_of({"packages.config": '<packages><package id="jQuery" version="1.8.0" /></packages>'})
    assert deps["jQuery"].version == "1.8.0"


def test_manifest_without_lockfile_is_reported():
    _, res = deps_of({"composer.json": '{"require": {"php": ">=8", "laravel/framework": "^9.0"}}'})
    assert res.skipped == [{"file": "composer.json", "reason": "lockfile_needed", "lock": "composer.lock"}]


# ------------------------------------------------------------------ SBOM import

def test_purl_parsing():
    assert parse_purl("pkg:npm/%40babel/core@7.0.0") == ("npm", "@babel", "core", "7.0.0")
    assert parse_purl("pkg:npm/@babel/core") == ("npm", "@babel", "core", None)
    assert parse_purl("pkg:maven/org.apache/log4j-core@2.14.1?type=jar") == ("maven", "org.apache", "log4j-core",
                                                                             "2.14.1")
    assert parse_purl("not-a-purl") is None


def test_cyclonedx_and_spdx_import():
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "metadata": {"component": {"bom-ref": "root", "name": "app"}},
           "components": [
               {"bom-ref": "a", "purl": "pkg:npm/lodash@4.17.15", "name": "lodash"},
               {"bom-ref": "b", "purl": "pkg:golang/golang.org/x/net@v0.7.0", "name": "net"},
               {"bom-ref": "c", "purl": "pkg:pypi/PyYAML@5.3", "name": "PyYAML", "scope": "optional"},
               {"bom-ref": "d", "purl": "pkg:deb/debian/openssl@1.1.1", "name": "openssl"}],
           "dependencies": [{"ref": "root", "dependsOn": ["a"]}]}
    deps, res = deps_of({"inventory.json": json.dumps(bom)})  # recognized by content, not by name
    assert deps["lodash"].direct and not deps["golang.org/x/net"].direct
    assert deps["golang.org/x/net"].version == "0.7.0" and deps["pyyaml"].dev
    assert {"file": "inventory.json", "reason": "sbom_partial", "count": 1} in res.skipped
    spdx = {"spdxVersion": "SPDX-2.3", "documentDescribes": ["SPDXRef-app"],
            "packages": [{"SPDXID": "SPDXRef-app", "name": "app"},
                         {"SPDXID": "SPDXRef-l", "externalRefs": [
                             {"referenceType": "purl", "referenceLocator": "pkg:maven/log4j/log4j@1.2.17"}]},
                         {"SPDXID": "SPDXRef-t", "externalRefs": [
                             {"referenceType": "purl", "referenceLocator": "pkg:gem/rails@6.0.0"}]}],
            "relationships": [{"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON",
                               "relatedSpdxElement": "SPDXRef-l"}]}
    deps, _ = deps_of({"x.spdx.json": json.dumps(spdx)})
    assert deps["log4j:log4j"].direct and not deps["rails"].direct and "app" not in deps


# ------------------------------------------------------------------ content detection

@pytest.mark.parametrize("name,content,expected", [
    ("deps.txt", "django==3.2.0\nrequests>=2.0\n", "django"),
    ("lock.json", '{"lockfileVersion": 3, "packages": {"node_modules/ms": {"version": "2.0.0"}}}', "ms"),
    ("my-pom.xml", "<project><modelVersion>4.0.0</modelVersion><dependencies><dependency><groupId>g</groupId>"
                   "<artifactId>a</artifactId><version>1.0</version></dependency></dependencies></project>", "g:a"),
    ("modules.lock", "golang.org/x/net v0.7.0 h1:abc=\n", "golang.org/x/net"),
])
def test_renamed_files_are_recognized_by_content(name, content, expected):
    deps, res = deps_of({name: content})
    assert expected in deps and res.parsed == [name]


@pytest.mark.parametrize("name,content,reason", [
    ("notes.txt", "Remember to buy milk\nand eggs\n", "unsupported"),
    ("config.json", '{"theme": "dark"}', "unsupported"),
    ("photo.png", b"\x89PNG\r\n\x1a\n\x00\xff\xfe", "binary"),
])
def test_unrecognized_files_are_listed_with_a_reason(name, content, reason):
    _, res = deps_of({name: content})
    assert res.deps == [] and res.skipped == [{"file": name, "reason": reason}]


# ------------------------------------------------------------------ archives

def _zip(members: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for k, v in members.items():
            zf.writestr(k, v)
    return buf.getvalue()


def test_zip_jar_wheel_and_tarball():
    lib = _zip({"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties":
                "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"})
    war = _zip({"WEB-INF/lib/log4j-core-2.14.1.jar": lib, "index.html": "<html/>"})
    project = _zip({"app/requirements.txt": "django==3.2.0\n", "app/node_modules/x/package.json": "{}",
                    "app/build.war": war})
    deps, res = deps_of({"project.zip": project})
    assert deps["django"].source == "project.zip!/app/requirements.txt"
    assert deps["org.apache.logging.log4j:log4j-core"].version == "2.14.1"
    assert res.skipped == [] and res.errors == []

    wheel = _zip({"demo-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: PyYAML\nVersion: 5.3\n\nbody"})
    deps, _ = deps_of({"PyYAML-5.3-py3-none-any.whl": wheel})
    assert deps["pyyaml"].version == "5.3"

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b"github.com/gin-gonic/gin v1.6.0 h1:x=\n"
        info = tarfile.TarInfo("src/go.sum")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    deps, _ = deps_of({"src.tar.gz": buf.getvalue()})
    assert deps["github.com/gin-gonic/gin"].version == "1.6.0"


def test_archive_limits_and_errors(monkeypatch):
    from supply_shield.parsers import archive
    nested = _zip({"requirements.txt": "django==3.2.0\n"})
    for _ in range(4):  # deeper than MAX_DEPTH
        nested = _zip({"inner.zip": nested})
    _, res = deps_of({"deep.zip": nested})
    assert any(s["reason"] == "archive_limit" for s in res.skipped)
    monkeypatch.setattr(archive, "MAX_TOTAL_BYTES", 10)
    _, res = deps_of({"big.zip": _zip({"requirements.txt": "django==3.2.0\n" * 10})})
    assert res.skipped == [{"file": "big.zip", "reason": "archive_limit"}]
    _, res = deps_of({"broken.jar": b"PK\x03\x04garbage"})
    assert res.errors and "invalid archive" in res.errors[0]["error"]
    _, res = deps_of({"empty.zip": _zip({"readme.md": "hi"})})
    assert res.skipped == [{"file": "empty.zip", "reason": "archive_empty"}]


# ------------------------------------------------------------------ source imports

def test_python_imports():
    code = ("import os, sys\nimport yaml\nfrom PIL import Image\nfrom google.cloud import storage\n"
            "import google.cloud.bigquery\nimport reqeusts\nfrom . import local\nfrom mypkg.models import X\n"
            "import sklearn.linear_model\n")
    deps, _ = deps_of({"mypkg/app.py": code, "mypkg/__init__.py": ""})
    assert set(deps) == {"pyyaml", "pillow", "google-cloud-bigquery", "reqeusts", "scikit-learn"}
    assert all(d.inferred and d.version is None for d in deps.values())


def test_js_and_go_imports():
    js = ("import React from 'react'\nimport { x } from './local'\nimport fs from 'node:fs'\nimport path from 'path'\n"
          "const b = require('@babel/core/lib/x')\nimport('lodash/fp')\n// import gone from 'commented'\n"
          "import type { T } from '@/alias'\nexport * from 'zod'\n")
    deps, _ = deps_of({"src/index.ts": js})
    assert set(deps) == {"react", "@babel/core", "lodash", "zod"}
    go_src = ('package main\nimport (\n  "fmt"\n  gin "github.com/gin-gonic/gin/binding"\n'
              '  "golang.org/x/net/html"\n  "gopkg.in/yaml.v2"\n  "example.com/app/internal/db"\n)\n')
    mod = "module example.com/app\n\ngo 1.21\n"
    deps, _ = deps_of({"main.go": go_src, "go.mod": mod})
    assert set(deps) == {"github.com/gin-gonic/gin", "golang.org/x/net", "gopkg.in/yaml.v2", "stdlib"}
    assert deps["stdlib"].inferred is False


def test_declared_dependencies_win_over_imports_and_source_can_be_disabled():
    files = {"requirements.txt": "PyYAML==5.3\n", "app.py": "import yaml\nimport requests\n",
             "pyproject.toml": '[project]\ndependencies = ["PyYAML>=5.0", "flask>=1.0"]\n'}
    deps, _ = deps_of(files)
    assert deps["pyyaml"].version == "5.3" and not deps["pyyaml"].inferred  # the ">=5.0" floor is dropped
    assert deps["flask"].version == "1.0" and not deps["flask"].pinned     # only known as a range: kept
    assert deps["requests"].inferred
    deps, res = deps_of(files, source_imports=False)
    assert set(deps) == {"pyyaml", "flask"} and {"file": "app.py", "reason": "source_disabled"} in res.skipped


def test_inferred_package_scoring(settings):
    from supply_shield.scanner import scan_files
    settings.offline = True
    scan = scan_files({"tests/test_app.py": "import reqeusts\nimport flask\n"}, settings)
    by = {f["dependency"]["name"]: f for f in scan["findings"]}
    assert by["flask"]["risk_score"] == 0 and by["flask"]["reasons"][0]["code"] == "reason.inferred"
    assert by["reqeusts"]["typosquat"]["target"] == "requests" and by["reqeusts"]["dependency"]["dev"]
    assert scan["summary"]["inferred"] == 2


# ------------------------------------------------------------------ directory walk and API

def test_collect_files_sniffs_generic_extensions(tmp_path):
    (tmp_path / "deps.txt").write_text("django==3.2.0\n", encoding="utf-8")
    (tmp_path / "settings.json").write_text('{"a": 1}', encoding="utf-8")
    (tmp_path / "lib.jar").write_bytes(_zip({"META-INF/maven/g/a/pom.properties": "groupId=g\nartifactId=a\nversion=1"}))
    (tmp_path / "app.py").write_text("import yaml\n", encoding="utf-8")
    files = collect_files(tmp_path)
    assert set(files) == {"deps.txt", "lib.jar", "app.py"} and isinstance(files["lib.jar"], bytes)
    assert "app.py" not in collect_files(tmp_path, include_source=False)


def test_api_accepts_base64_archives(client):
    payload = base64.b64encode(_zip({"requirements.txt": "django==3.2.0\n"})).decode()
    r = client.post("/api/scan", json={"files": [{"name": "p.zip", "content": payload, "encoding": "base64"},
                                                  {"name": "notes.md", "content": "hello"}]})
    assert r.status_code == 200
    assert r.json()["skipped_files"] == [{"file": "notes.md", "reason": "unsupported"}]
    bad = client.post("/api/scan", json={"files": [{"name": "p.zip", "content": "@@@", "encoding": "base64"}]})
    assert bad.status_code == 422
