from conftest import load_example

from supply_shield.parsers import parse_files
from supply_shield.parsers.go import parse_go_mod
from supply_shield.parsers.maven import parse_pom
from supply_shield.parsers.npm import parse_package_json, parse_package_lock
from supply_shield.parsers.pypi import parse_pipfile_lock, parse_poetry_lock, parse_requirements


def by_name(deps):
    return {d.name: d for d in deps}


def test_package_lock_v3_direct_transitive_and_dev():
    deps = by_name(parse_package_lock(load_example("npm", "package-lock.json")))
    assert deps["lodash"].version == "4.17.15" and deps["lodash"].direct
    assert not deps["qs"].direct, "hoisted but not declared in root -> transitive"
    assert not deps["minimist"].direct
    assert deps["jest"].dev


def test_package_lock_v1_nested():
    content = '{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}'
    deps = by_name(parse_package_lock(content))
    assert deps["a"].direct and not deps["b"].direct


def test_package_json_ranges_are_unpinned():
    deps = by_name(parse_package_json('{"dependencies":{"a":"^1.2.3","b":"1.0.0","c":"latest"}}'))
    assert (deps["a"].version, deps["a"].pinned) == ("1.2.3", False)
    assert deps["b"].pinned
    assert deps["c"].version is None


def test_requirements_normalization_markers_and_continuations():
    content = "\n".join([
        "# comment",
        "Django==3.2.0  # inline",
        "requests[socks]==2.19.0 ; python_version > '3'",
        "Flask_Login>=0.5,<1",
        "certifi==2024.2.2 \\",
        "    --hash=sha256:abc",
        "-r other.txt",
        "git+https://github.com/x/y.git",
    ])
    deps = by_name(parse_requirements(content))
    assert deps["django"].version == "3.2.0"
    assert deps["requests"].version == "2.19.0"
    assert deps["flask-login"].version == "0.5" and not deps["flask-login"].pinned
    assert deps["certifi"].version == "2024.2.2"
    assert len(deps) == 4


def test_poetry_and_pipfile_locks():
    poetry = '[[package]]\nname = "PyYAML"\nversion = "5.3"\ngroups = ["main"]\n' \
             '[[package]]\nname = "pytest"\nversion = "8.0.0"\ngroups = ["dev"]\n'
    deps = by_name(parse_poetry_lock(poetry))
    assert deps["pyyaml"].version == "5.3" and not deps["pyyaml"].dev
    assert deps["pytest"].dev
    pip = by_name(parse_pipfile_lock('{"default":{"Django":{"version":"==3.2"}},"develop":{"black":{"version":"==22.1.0"}}}'))
    assert pip["django"].version == "3.2" and pip["black"].dev


def test_pom_properties_management_and_scope():
    deps = by_name(parse_pom(load_example("maven", "pom.xml")))
    assert deps["org.apache.logging.log4j:log4j-core"].version == "2.14.1"
    assert deps["commons-collections:commons-collections"].version == "3.2.1"
    assert deps["junit:junit"].dev


def test_pom_unresolved_property_is_unpinned():
    pom = ("<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
           "<version>${missing}</version></dependency></dependencies></project>")
    (dep,) = parse_pom(pom)
    assert dep.version is None and not dep.pinned


def test_go_mod_indirect_and_stdlib():
    deps = by_name(parse_go_mod(load_example("go", "go.mod")))
    assert deps["github.com/gin-gonic/gin"].version == "1.6.0" and deps["github.com/gin-gonic/gin"].direct
    assert not deps["golang.org/x/net"].direct
    assert deps["stdlib"].version == "1.20.0"
    assert deps["github.com/dgrijalva/jwt-go"].version == "3.2.0+incompatible"


def test_parse_files_prefers_lockfile_and_reports_errors():
    files = {
        "app/package.json": '{"dependencies":{"lodash":"^4.0.0"}}',
        "app/package-lock.json": load_example("npm", "package-lock.json"),
        "svc/pom.xml": "<project><broken",
        "README.md": "ignored",
    }
    deps, parsed, errors, skipped = parse_files(files)
    assert "app/package.json" not in parsed and "app/package-lock.json" in parsed
    assert any(d.name == "lodash" and d.version == "4.17.15" for d in deps)
    assert errors and errors[0]["file"] == "svc/pom.xml"
    assert {"file": "app/package.json", "reason": "superseded", "by": "package-lock.json"} in skipped
    assert {"file": "README.md", "reason": "unsupported"} in skipped


def test_bom_is_ignored():
    deps, parsed, _, _ = parse_files({"requirements.txt": "\ufeffdjango==3.2.0\n"})
    assert deps[0].name == "django"
