"""CVSS base score computation (v3.0/3.1 exact, v2 exact, v4 approximated through v3 equations)."""

from __future__ import annotations

import math

_V3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def _parse(vector: str) -> dict[str, str]:
    parts = vector.strip().split("/")
    return dict(p.split(":", 1) for p in parts if ":" in p and not p.startswith("CVSS"))


def cvss3_score(vector: str) -> float | None:
    try:
        m = _parse(vector)
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _V3["CIA"][m["C"]]) * (1 - _V3["CIA"][m["I"]]) * (1 - _V3["CIA"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _V3["AV"][m["AV"]] * _V3["AC"][m["AC"]] * pr * _V3["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if changed else 1) * (impact + expl), 10))


def cvss2_score(vector: str) -> float | None:
    try:
        m = _parse(vector)
        av = {"L": 0.395, "A": 0.646, "N": 1.0}[m["AV"]]
        ac = {"H": 0.35, "M": 0.61, "L": 0.71}[m["AC"]]
        au = {"M": 0.45, "S": 0.56, "N": 0.704}[m["Au"]]
        cia = {"N": 0.0, "P": 0.275, "C": 0.660}
        impact = 10.41 * (1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]]))
    except (KeyError, ValueError):
        return None
    expl = 20 * av * ac * au
    f = 0 if impact == 0 else 1.176
    return round(((0.6 * impact) + (0.4 * expl) - 1.5) * f, 1)


def cvss4_approx_score(vector: str) -> float | None:
    """Approximation: maps CVSS v4 base metrics onto the v3.1 equations.

    The official v4 algorithm relies on a 270-entry macro-vector lookup table; this
    approximation stays within about +/-1 point on typical vectors, which is enough for ranking.
    """
    try:
        m = _parse(vector)
        rank = {"N": 0, "L": 1, "H": 2}

        def worst(a: str, b: str) -> str:
            return a if rank[a] >= rank[b] else b

        subsequent = any(m.get(k, "N") != "N" for k in ("SC", "SI", "SA"))
        c, i, a = (worst(m[v], m.get(s, "N")) for v, s in (("VC", "SC"), ("VI", "SI"), ("VA", "SA")))
        ui = "N" if m["UI"] == "N" else "R"
        ac = "H" if m["AC"] == "H" or m.get("AT") == "P" else "L"
        v3 = (f"AV:{m['AV']}/AC:{ac}/PR:{m['PR']}/UI:{ui}/S:{'C' if subsequent else 'U'}"
              f"/C:{c}/I:{i}/A:{a}")
    except KeyError:
        return None
    return cvss3_score(v3)


def score_vector(vector: str) -> float | None:
    v = vector.strip()
    if v.startswith("CVSS:3"):
        return cvss3_score(v)
    if v.startswith("CVSS:4"):
        return cvss4_approx_score(v)
    if "Au:" in v:
        return cvss2_score(v)
    return None


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "none"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


LABEL_TO_SCORE = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 2.5}
