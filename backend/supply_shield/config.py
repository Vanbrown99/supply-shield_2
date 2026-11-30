"""Project settings, persisted in `supply-shield.json`.

Resolution order (highest first): explicit overrides (CLI flags / API), the environment
variable SUPPLY_SHIELD_LANG for the language, the settings file, built-in defaults.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

from .i18n import normalize_language
from .models import LEVELS

SETTINGS_FILE = "supply-shield.json"


@dataclass
class RiskWeights:
    transitive_factor: float = 0.85
    dev_factor: float = 0.6
    no_fix_factor: float = 1.15
    unpinned_penalty: float = 10.0
    typosquat_weight: float = 60.0


@dataclass
class Settings:
    language: str = "fr"
    fail_on: str = "high"
    offline: bool = False
    include_dev: bool = True
    typosquat_detection: bool = True
    source_imports: bool = True
    cache_ttl_hours: int = 24
    osv_url: str = "https://api.osv.dev"
    weights: RiskWeights = field(default_factory=RiskWeights)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Settings":
        s = cls()
        s.update(data)
        return s

    def update(self, data: dict[str, Any]) -> None:
        names = {f.name for f in fields(self)}
        for key, value in (data or {}).items():
            if key not in names or value is None:
                continue
            if key == "weights":
                wnames = {f.name for f in fields(RiskWeights)}
                for wk, wv in (value or {}).items():
                    if wk in wnames:
                        setattr(self.weights, wk, float(wv))
            else:
                setattr(self, key, value)
        self.validate()

    def validate(self) -> None:
        self.language = normalize_language(self.language)
        if self.fail_on not in LEVELS:
            raise ValueError(f"fail_on must be one of {LEVELS}")
        self.cache_ttl_hours = max(0, int(self.cache_ttl_hours))
        self.offline = bool(self.offline)
        self.include_dev = bool(self.include_dev)
        self.typosquat_detection = bool(self.typosquat_detection)
        self.source_imports = bool(self.source_imports)


def settings_path(base: str | Path | None = None) -> Path:
    env = os.environ.get("SUPPLY_SHIELD_CONFIG")
    if env:
        return Path(env)
    return Path(base or Path.cwd()) / SETTINGS_FILE


def load_settings(base: str | Path | None = None, **overrides: Any) -> Settings:
    path = settings_path(base)
    data: dict[str, Any] = {}
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
    env_lang = os.environ.get("SUPPLY_SHIELD_LANG")
    if env_lang:
        data["language"] = env_lang
    s = Settings.from_dict(data)
    s.update({k: v for k, v in overrides.items() if v is not None})
    return s


def save_settings(settings: Settings, base: str | Path | None = None) -> Path:
    path = settings_path(base)
    path.write_text(json.dumps(settings.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
