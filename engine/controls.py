"""Compensating controls for vulnerabilities without a patch."""
from __future__ import annotations


def compensating_controls(vulnerabilities: list[dict], deferred: list[dict] | None = None) -> list[dict]:
    controls = []
    for finding in vulnerabilities:
        if finding.get("fixed_version") is None:
            reduction = 40
            controls.append({
                "program_id": finding["program_id"],
                "asset_id": finding.get("asset_id"),
                "advisory_id": finding["advisory_id"],
                "source": "no_patch",
                "controls": [
                    "restrict network access",
                    "enforce application allowlisting",
                    "increase endpoint monitoring",
                ],
                "reason": "no vendor patch available",
                "estimated_reduction_percent": reduction,
                "original_risk": finding.get("risk", 0),
                "residual_risk": round(float(finding.get("risk", 0)) * (1 - reduction / 100), 2),
            })
    for item in deferred or []:
        reduction = 25
        controls.append({
            "candidate_id": item["id"], "asset_id": item.get("asset_id"),
            "source": "deferred_patch", "reason": "patch deferred beyond current maintenance windows",
            "controls": ["restrict exposed services", "increase endpoint monitoring",
                         "prioritize next maintenance window"],
            "estimated_reduction_percent": reduction, "original_risk": item["risk"],
            "residual_risk": round(float(item["risk"]) * (1 - reduction / 100), 2),
        })
    return controls
