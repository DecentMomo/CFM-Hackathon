"""Weighted compliance scoring and remediation bands."""
from __future__ import annotations


def assess_compliance(assets: list[dict], checklist: list[dict] | None = None) -> dict:
    """Return weighted per-asset/overall scores and a matrix suitable for a heatmap."""
    if checklist is None:  # compatibility with the earlier flat checklist API
        checklist = assets
        assets = [{"id": "overall", "hostname": "overall",
                   "controls": {x["id"]: x.get("status", "fail") for x in checklist}}]
    weights = {item["id"]: float(item.get("weight", 1)) for item in checklist}
    total_weight = sum(weights.values())
    per_asset = []
    matrix_rows = []
    earned_total = 0.0
    for asset in assets:
        statuses = asset["controls"]
        earned = sum(weight for cid, weight in weights.items()
                     if statuses.get(cid, "fail").lower() == "pass")
        earned_total += earned
        per_asset.append({
            "asset_id": asset["id"], "hostname": asset["hostname"],
            "score": round(100 * earned / total_weight, 2) if total_weight else 100.0,
            "passed": sum(statuses.get(cid) == "pass" for cid in weights),
            "failed": sum(statuses.get(cid) != "pass" for cid in weights),
        })
        matrix_rows.append({
            "asset_id": asset["id"], "hostname": asset["hostname"],
            "values": [statuses.get(item["id"], "fail") for item in checklist],
        })
    denominator = total_weight * len(assets)
    overall = round(100 * earned_total / denominator, 2) if denominator else 100.0
    return {
        "score": overall, "overall_score": overall, "per_asset": per_asset,
        "earned_weight": earned_total, "total_weight": denominator,
        "matrix": {
            "controls": [{"id": x["id"], "title": x["title"], "weight": x.get("weight", 1)}
                         for x in checklist],
            "assets": matrix_rows,
        },
    }


def build_remediation(assets: list[dict], checklist: list[dict], vulnerabilities: list[dict],
                      decisions: list[dict]) -> list[dict]:
    controls = {item["id"]: item for item in checklist}
    actions = []
    for asset in assets:
        for control_id, status in asset["controls"].items():
            if status == "fail":
                control = controls[control_id]
                actions.append({
                    "id": f'{asset["id"]}:{control_id}', "asset_id": asset["id"],
                    "owner_role": control["owner_role"],
                    "action": f'Remediate failed control: {control["title"]}',
                    "due_in_days": control["remediation_days"],
                    "priority": "high" if control["weight"] >= 4 else "medium",
                    "source": "compliance",
                })
    for finding in vulnerabilities:
        actions.append({
            "id": f'{finding["program_id"]}:{finding["advisory_id"]}',
            "asset_id": finding["asset_id"], "owner_role": "Patch Manager",
            "action": (f'Upgrade {finding["product"]} to {finding["fixed_version"]}'
                       if finding["fixed_version"] else f'Apply compensating controls to {finding["product"]}'),
            "due_in_days": 30 if finding["exploitation"] in ("active", "exploited") else
                           60 if finding["exploitation"] == "poc" else 90,
            "priority": "critical" if finding["risk"] >= 50 else
                        "high" if finding["risk"] >= 25 else "medium",
            "source": "vulnerability",
        })
    for decision in decisions:
        if decision["decision"] == "deny":
            actions.append({
                "id": f'{decision["program_id"]}:policy', "asset_id": decision["asset_id"],
                "owner_role": "Application Control Owner",
                "action": f'Remove or approve denied application {decision["name"]}',
                "due_in_days": 30 if decision["risk_flags"] else 60,
                "priority": "high" if decision["risk_flags"] else "medium",
                "source": "application_control",
            })
    return sorted(actions, key=lambda x: (x["due_in_days"], x["id"]))


def audit_trend(current: dict, previous: dict | None) -> dict:
    if not previous:
        return {"available": False}
    current_metrics = {
        "compliance_score": current.get("compliance_score", current.get("score")),
        "vulnerability_count": current.get("vulnerability_count", 0),
        "denied_count": current.get("denied_count", 0),
        "total_risk": current.get("total_risk", 0),
    }
    metrics = {}
    for name, value in current_metrics.items():
        old = float(previous.get(name, 0))
        value = float(value)
        metrics[name] = {"previous": old, "current": value, "delta": round(value - old, 2)}
    delta = metrics["compliance_score"]["delta"]
    return {
        "available": True, "metrics": metrics,
        "previous_score": previous.get("compliance_score"), "current_score": current_metrics["compliance_score"],
        "delta": delta, "direction": "improved" if delta > 0 else "declined" if delta < 0 else "unchanged",
    }
