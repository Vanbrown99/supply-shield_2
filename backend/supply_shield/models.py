from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

# Names as used by OSV.dev.
ECOSYSTEMS = ("npm", "PyPI", "Maven", "Go", "crates.io", "Packagist", "RubyGems", "NuGet")


def normalize_name(ecosystem: str, name: str) -> str:
    """Comparison key for package names (PEP 503 for PyPI, case-insensitive elsewhere)."""
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()

LEVELS = ("none", "low", "medium", "high", "critical")


def level_rank(level: str) -> int:
    return LEVELS.index(level) if level in LEVELS else 0


@dataclass
class Reason:
    """A localizable explanation: clients translate `code` using `params`."""

    code: str
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class Dependency:
    name: str
    version: str | None
    ecosystem: str
    direct: bool = True
    dev: bool = False
    source: str = ""
    pinned: bool = True
    inferred: bool = False  # detected from source-code imports: name only, version unknown

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.name}@{self.version or '*'}"

    @property
    def purl(self) -> str:
        return make_purl(self.ecosystem, self.name, self.version)


@dataclass
class Vulnerability:
    id: str
    summary: str = ""
    aliases: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None
    severity: str = "none"
    fixed_versions: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    published: str | None = None
    malicious: bool = False
    # For Supply-Shield's own findings (network checks) `summary` is a translation key.
    summary_params: dict[str, Any] = field(default_factory=dict)
    # Triage by the distribution's security team ("unimportant" = no practical impact on its build).
    distro_urgency: str | None = None


@dataclass
class Finding:
    dependency: Dependency
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    typosquat: dict[str, Any] | None = None
    risk_score: float = 0.0
    risk_level: str = "none"
    reasons: list[Reason] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["dependency"]["purl"] = self.dependency.purl
        return d


def make_purl(ecosystem: str, name: str, version: str | None) -> str:
    v = f"@{version}" if version else ""
    if ecosystem == "npm":
        if name.startswith("@"):
            scope, _, pkg = name.partition("/")
            return f"pkg:npm/%40{scope[1:]}/{pkg}{v}"
        return f"pkg:npm/{name}{v}"
    if ecosystem == "PyPI":
        return f"pkg:pypi/{name.lower()}{v}"
    if ecosystem == "Maven":
        group, _, artifact = name.partition(":")
        return f"pkg:maven/{group}/{artifact}{v}"
    if ecosystem == "Go":
        return f"pkg:golang/{name}{('@v' + version) if version and name != 'stdlib' else v}"
    if ecosystem == "crates.io":
        return f"pkg:cargo/{name}{v}"
    if ecosystem == "Packagist":
        return f"pkg:composer/{name.lower()}{v}"
    if ecosystem == "RubyGems":
        return f"pkg:gem/{name}{v}"
    if ecosystem == "NuGet":
        return f"pkg:nuget/{name}{v}"
    from .osdist import family
    fam = family(ecosystem)
    if fam:
        distro = ecosystem.split(":", 1)[0].lower().replace(" ", "-")
        return f"pkg:{fam}/{distro}/{name}{v}"
    if ecosystem == "Network":
        return f"pkg:generic/network/{name.replace(' ', '%20').replace('/', '%2F')}{v}"
    return f"pkg:generic/{name}{v}"
