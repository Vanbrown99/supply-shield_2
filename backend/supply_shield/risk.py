"""Multi-factor, explainable risk scoring.

Package score (0-100):
    base      = 10 * max CVSS among the package's vulnerabilities
    + accumulation bonus: 2 points per extra vulnerability (capped at 10)
    x exposure factors: transitive dependency, dev/test-only scope, no fix available
    + typosquatting signal: similarity * typosquat_weight
    + unpinned version penalty
    = 100 for any known malicious package (OSV "MAL-" advisories)

Project risk index = 0.7 * max(package score) + 0.3 * mean(top 5 package scores),
forced to 100 when any known malicious package is present.
"""

from __future__ import annotations

import re

from .config import RiskWeights
from .models import Finding, Reason

THRESHOLDS = (("critical", 90), ("high", 70), ("medium", 40), ("low", 0.01))
MINOR_CVSS_CAP = 3.9  # advisories the distribution rates "unimportant"/"negligible" count as low at most


def level_for(score: float) -> str:
    for level, minimum in THRESHOLDS:
        if score >= minimum:
            return level
    return "none"


_VERSION = re.compile(r"^v?(\d+(?:\.\d+)*)(.*)$")


def version_key(v: str) -> tuple:
    """Ordering key: numeric release parts, then pre-releases (1.0.0-rc1) before the release."""
    m = _VERSION.match(v.strip())
    if not m:
        return ((), 0, tuple((0, 0, p) for p in re.split(r"[.\-+_]", v)))
    nums = tuple(int(x) for x in m.group(1).split("."))
    nums += (0,) * max(0, 4 - len(nums))
    rest = m.group(2)
    is_release = not rest or rest.startswith("+")  # "+build" metadata is not a pre-release
    pre = tuple((1, int(p), "") if p.isdigit() else (0, 0, p)
                for p in re.split(r"[.\-_]", rest.lstrip(".-_")) if p) if not is_release else ()
    return (nums, 1 if is_release else 0, pre)


def recommended_version(finding: Finding) -> str | None:
    """Smallest version above the installed one that fixes every known vulnerability."""
    from .osdist import sort_key

    key = sort_key(finding.dependency.ecosystem)
    current = finding.dependency.version
    per_vuln = []
    for v in finding.vulnerabilities:
        if not v.fixed_versions:
            continue
        candidates = v.fixed_versions
        if current:
            newer = [x for x in candidates if key(x) > key(current)]
            candidates = newer or candidates
        per_vuln.append(min(candidates, key=key))
    if not per_vuln:
        return None
    return max(per_vuln, key=key)


def score_finding(f: Finding, w: RiskWeights) -> Finding:
    reasons: list[Reason] = []
    dep = f.dependency
    malicious = [v for v in f.vulnerabilities if v.malicious]
    score = 0.0

    if malicious:
        f.risk_score, f.risk_level = 100.0, "critical"
        f.reasons = [Reason("reason.malicious", {"id": malicious[0].id})]
        return f

    network = dep.ecosystem == "Network"
    if f.vulnerabilities:
        def effective(v) -> float:
            base = v.cvss_score if v.cvss_score is not None else 5.0
            return min(base, MINOR_CVSS_CAP) if v.distro_urgency == "unimportant" else base

        top = max(f.vulnerabilities, key=effective)
        max_cvss = effective(top)
        score = 10 * max_cvss + min(10.0, 2.0 * (len(f.vulnerabilities) - 1))
        reasons.append(Reason("reason.net_issues" if network else "reason.vulns",
                              {"count": len(f.vulnerabilities), "max_cvss": round(max_cvss, 1), "id": top.id}))
        minor = sum(v.distro_urgency == "unimportant" for v in f.vulnerabilities)
        if minor:
            reasons.append(Reason("reason.distro_minor", {"count": minor, "cap": MINOR_CVSS_CAP}))
        if not dep.direct:
            score *= w.transitive_factor
            reasons.append(Reason("reason.transitive", {"factor": w.transitive_factor}))
        if dep.dev:
            score *= w.dev_factor
            reasons.append(Reason("reason.dev", {"factor": w.dev_factor}))
        fix = recommended_version(f)
        if fix:
            reasons.append(Reason("reason.fix_available", {"version": fix}))
        elif not network:  # network issues are mostly configuration: "no fix" does not apply
            score *= w.no_fix_factor
            reasons.append(Reason("reason.no_fix", {"factor": w.no_fix_factor}))

    if f.typosquat:
        bonus = f.typosquat["similarity"] * w.typosquat_weight
        score += bonus
        reasons.append(Reason("reason.typosquat", {**f.typosquat, "points": round(bonus, 1)}))

    if not dep.pinned and not dep.inferred:
        score += w.unpinned_penalty
        reasons.append(Reason("reason.unpinned", {"points": w.unpinned_penalty}))

    if dep.inferred:
        # Imports carry no version: OSV cannot be queried, only name-based signals apply.
        reasons.append(Reason("reason.inferred", {}))

    f.risk_score = round(max(0.0, min(100.0, score)), 1)
    f.risk_level = level_for(f.risk_score)
    f.reasons = reasons
    return f


def project_index(findings: list[Finding]) -> float:
    if any(v.malicious for f in findings for v in f.vulnerabilities):
        return 100.0  # a single known-malicious package compromises the whole project
    scores = sorted((f.risk_score for f in findings), reverse=True)
    if not scores or scores[0] == 0:
        return 0.0
    top = scores[:5]
    return round(0.7 * scores[0] + 0.3 * sum(top) / len(top), 1)


def grade_for(index: float) -> str:
    if index < 10:
        return "A"
    if index < 40:
        return "B"
    if index < 70:
        return "C"
    if index < 90:
        return "D"
    return "F"
