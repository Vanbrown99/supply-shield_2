import pytest

from conftest import CRIT

from supply_shield import typosquat
from supply_shield.config import RiskWeights
from supply_shield.cvss import cvss2_score, cvss3_score, cvss4_approx_score, severity_from_score
from supply_shield.models import Dependency, Finding, Vulnerability
from supply_shield.osv import to_vulnerability
from supply_shield.risk import grade_for, level_for, project_index, recommended_version, score_finding
from supply_shield.scanner import dedupe


@pytest.mark.parametrize("vector,expected", [
    (CRIT, 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
    ("CVSS:3.0/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss3_reference_scores(vector, expected):
    assert cvss3_score(vector) == expected


def test_cvss2_and_v4_approximation():
    assert cvss2_score("AV:N/AC:L/Au:N/C:P/I:P/A:P") == 7.5
    assert 9.0 <= cvss4_approx_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") <= 10
    # impact only on subsequent systems must not collapse to 0
    assert cvss4_approx_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N") > 0
    assert cvss3_score("garbage") is None


def test_severity_bands():
    assert [severity_from_score(s) for s in (9.0, 7.0, 4.0, 0.1, 0, None)] == \
        ["critical", "high", "medium", "low", "none", "none"]


def finding(direct=True, dev=False, pinned=True, vulns=(), typo=None, version="1.0.0"):
    return Finding(Dependency("pkg", version, "npm", direct=direct, dev=dev, pinned=pinned),
                   vulnerabilities=list(vulns), typosquat=typo)


def vuln(score=9.8, fixed=("2.0.0",), malicious=False, vid="V-1"):
    return Vulnerability(vid, cvss_score=score, fixed_versions=list(fixed), malicious=malicious)


def test_score_direct_critical_vs_exposure_factors():
    w = RiskWeights()
    assert score_finding(finding(vulns=[vuln()]), w).risk_level == "critical"
    transitive = score_finding(finding(direct=False, vulns=[vuln()]), w)
    assert transitive.risk_score == pytest.approx(83.3) and transitive.risk_level == "high"
    dev = score_finding(finding(dev=True, vulns=[vuln()]), w)
    assert dev.risk_level == "medium"
    nofix = score_finding(finding(vulns=[vuln(score=7.0, fixed=())]), w)
    assert nofix.risk_score == pytest.approx(80.5)
    assert {r.code for r in nofix.reasons} == {"reason.vulns", "reason.no_fix"}


def test_malicious_is_always_100():
    f = score_finding(finding(dev=True, direct=False, vulns=[vuln(malicious=True, vid="MAL-1")]), RiskWeights())
    assert (f.risk_score, f.risk_level, f.reasons[0].code) == (100.0, "critical", "reason.malicious")


def test_typosquat_and_unpinned_without_vulns():
    f = score_finding(finding(pinned=False, typo={"target": "react", "technique": "edit_distance",
                                                  "similarity": 0.8}), RiskWeights())
    assert f.risk_score == pytest.approx(58.0)
    assert [r.code for r in f.reasons] == ["reason.typosquat", "reason.unpinned"]


def test_clean_package_scores_zero():
    f = score_finding(finding(), RiskWeights())
    assert (f.risk_score, f.risk_level, f.reasons) == (0.0, "none", [])


def test_recommended_version_ignores_backport_branches():
    f = finding(version="1.2.5", vulns=[vuln(fixed=("0.2.4", "1.2.6")), vuln(fixed=("1.2.8",), vid="V-2")])
    assert recommended_version(f) == "1.2.8"
    assert recommended_version(finding(vulns=[vuln(fixed=("1.0.0-rc1", "1.0.0"))], version="0.9")) == "1.0.0-rc1"


def test_project_index_and_grade():
    fs = [finding(), finding()]
    fs[0].risk_score = 100
    assert project_index(fs) == 85.0
    assert project_index([finding()]) == 0.0
    assert [grade_for(x) for x in (0, 20, 50, 80, 95)] == list("ABCDF")
    assert level_for(0) == "none"


@pytest.mark.parametrize("name,eco,target", [
    ("reqeusts", "PyPI", "requests"),
    ("colourama", "PyPI", "colorama"),
    ("l0dash", "npm", "lodash"),
    ("expres", "npm", "express"),
    ("python-requests", "PyPI", "requests"),
    ("github.com/evil/gin", "Go", "github.com/gin-gonic/gin"),
    ("com.evil:log4j-core", "Maven", "org.apache.logging.log4j:log4j-core"),
    ("serde_jsonn", "crates.io", "serde_json"),
    ("guzzlehtp/guzzle", "Packagist", "guzzlehttp/guzzle"),
    ("nokogirl", "RubyGems", "nokogiri"),
    ("Newtonsoft.Jsom", "NuGet", "Newtonsoft.Json"),
])
def test_typosquat_detected(name, eco, target):
    hit = typosquat.check(name, eco)
    assert hit and hit["target"] == target


@pytest.mark.parametrize("name,eco", [
    ("requests", "PyPI"), ("lodash", "npm"), ("@babel/core", "npm"), ("left-pad", "npm"),
    ("pydantic-core", "PyPI"), ("racc", "RubyGems"), ("serde-json", "crates.io"),
    ("Newtonsoft.Json", "NuGet"), ("symfony/process", "Packagist"),
    ("github.com/gin-gonic/contrib", "Go"), ("org.apache.logging.log4j:log4j-slf4j-impl", "Maven"),
])
def test_typosquat_no_false_positive(name, eco):
    assert typosquat.check(name, eco) is None


def test_osv_record_conversion_and_alias_dedupe():
    dep = Dependency("lodash", "4.17.15", "npm")
    a = to_vulnerability({"id": "GHSA-1", "aliases": ["CVE-1"], "severity": [{"type": "CVSS_V3", "score": CRIT}],
                          "affected": [{"package": {"name": "lodash"},
                                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]},
                                       {"package": {"name": "other"},
                                        "ranges": [{"events": [{"fixed": "9.9.9"}]}]}]}, dep)
    assert (a.cvss_score, a.severity, a.fixed_versions) == (9.8, "critical", ["4.17.21"])
    b = to_vulnerability({"id": "CVE-1", "database_specific": {"severity": "MODERATE"}}, dep)
    assert b.severity == "medium"
    merged = dedupe([b, a])
    assert len(merged) == 1 and merged[0].id == "GHSA-1"
    assert to_vulnerability({"id": "MAL-1"}, dep).malicious
