"""Vulnerability matching and risk calculation."""
from __future__ import annotations

from .versions import version_in_ranges

EXPLOITATION_MULTIPLIERS = {"none": 1.0, "poc": 1.4, "active": 2.0, "exploited": 2.0}


def risk_score(cvss: float, exploitation: str, criticality: float) -> float:
    return round(float(cvss) * EXPLOITATION_MULTIPLIERS[exploitation.lower()] * float(criticality), 2)


def risk_explanation(cvss: float, exploitation: str, criticality: float) -> dict:
    status = exploitation.lower()
    multiplier = EXPLOITATION_MULTIPLIERS[status]
    score = risk_score(cvss, status, criticality)
    return {
        "formula": "CVSS × exploitation multiplier × asset criticality",
        "cvss": float(cvss), "exploitation": status, "exploitation_multiplier": multiplier,
        "criticality": int(criticality), "calculation": f"{float(cvss)} × {multiplier} × {int(criticality)}",
        "risk": score,
    }


def match_vulnerabilities(
    programs: list[dict], advisories: list[dict], assets: list[dict]
) -> list[dict]:
    asset_map = {asset["id"]: asset for asset in assets}
    matches = []
    for program in programs:
        for advisory in advisories:
            if (
                program["name"] == advisory.get("product")
                or program["name"] in advisory.get("program_names", [])
            ) and (
                version_in_ranges(program["version"], advisory.get("ranges", []))
            ):
                details = risk_explanation(
                    advisory["cvss"], advisory["exploitation"],
                    asset_map[program["asset_id"]]["criticality"],
                )
                matches.append({
                    "program_id": program["id"],
                    "asset_id": program["asset_id"],
                    "hostname": asset_map[program["asset_id"]]["hostname"],
                    "product": program["name"],
                    "installed_version": program["version"],
                    "advisory_id": advisory["id"],
                    "fixed_version": advisory.get("fixed_version"),
                    "patch_hours": advisory.get("patch_hours", 1),
                    "cvss": advisory["cvss"], "exploitation": advisory["exploitation"],
                    "risk": details["risk"], "risk_explanation": details,
                })
    return matches
