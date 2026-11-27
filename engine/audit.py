"""EndpointGuard audit orchestration."""
from __future__ import annotations

import json
from pathlib import Path

from .compliance import assess_compliance, audit_trend, build_remediation
from .controls import compensating_controls
from .policy import evaluate_inventory
from .scheduler import aggregate_patch_candidates, compare_schedules
from .vulns import match_vulnerabilities


def _load(root: Path, name: str):
    return json.loads((root / name).read_text(encoding="utf-8"))


def run_audit(data_dir: str | Path | None = None) -> dict:
    root = Path(data_dir) if data_dir else Path(__file__).resolve().parents[1] / "data"
    assets = _load(root, "assets.json")
    programs = _load(root, "inventory.json")
    advisories = _load(root, "vuln_feed.json")
    checklist_definitions = _load(root, "checklist.json")
    decisions = evaluate_inventory(programs, _load(root, "approved_list.json"))
    vulnerabilities = match_vulnerabilities(programs, advisories, assets)
    compliance = assess_compliance(assets, checklist_definitions)
    previous = _load(root, "previous_audit.json")
    candidates = aggregate_patch_candidates(vulnerabilities)
    schedules = compare_schedules(candidates, _load(root, "maintenance_windows.json"))
    denied_count = sum(x["decision"] == "deny" for x in decisions)
    total_risk = round(sum(float(x["risk"]) for x in vulnerabilities), 2)
    trend = audit_trend({
        "compliance_score": compliance["overall_score"],
        "vulnerability_count": len(vulnerabilities), "denied_count": denied_count,
        "total_risk": total_risk,
    }, previous)
    remediation = build_remediation(assets, checklist_definitions, vulnerabilities, decisions)
    return {
        "summary": {
            "asset_count": len(assets), "program_count": len(programs),
            "advisory_count": len(advisories), "vulnerability_count": len(vulnerabilities),
            "allowed_count": sum(x["decision"] == "allow" for x in decisions),
            "denied_count": denied_count, "total_risk": total_risk,
        },
        "assets": assets,
        "policy_decisions": decisions,
        "vulnerabilities": vulnerabilities,
        "patch_candidates": candidates,
        "schedule": schedules["optimal"],
        "greedy_schedule": schedules["greedy"],
        "schedule_improvement": schedules["improvement"],
        "compliance": compliance,
        "remediation": remediation,
        "compensating_controls": compensating_controls(
            vulnerabilities, schedules["optimal"]["deferred"]
        ),
        "trend": trend,
    }


def self_test(data_dir: str | Path | None = None) -> dict:
    root = Path(data_dir) if data_dir else Path(__file__).resolve().parents[1] / "data"
    result = run_audit(root)
    answer = _load(root, "answer_key.json")
    actual_decisions = {
        row["program_id"]: {"decision": row["decision"], "rule_id": row["rule_id"]}
        for row in result["policy_decisions"]
    }
    actual_matches = {pid: [] for pid in answer["vulnerability_matches"]}
    for row in result["vulnerabilities"]:
        actual_matches[row["program_id"]].append(row["advisory_id"])
    expected_schedule = answer["expected_optimal_schedule"]
    planted_schedule = compare_schedules(
        _load(root, "schedule_candidates.json"), expected_schedule["windows"]
    )
    decision_matches = sum(
        actual_decisions.get(pid) == expected for pid, expected in answer["decisions"].items()
    )
    vulnerability_matches = sum(
        sorted(actual_matches.get(pid, [])) == sorted(expected)
        for pid, expected in answer["vulnerability_matches"].items()
    )
    schedule_optimal = (
        set(planted_schedule["optimal"]["selected_ids"]) == set(expected_schedule["selected"])
        and planted_schedule["optimal"]["total_risk"] == expected_schedule["total_risk"]
        and planted_schedule["optimal"]["total_risk"] > planted_schedule["greedy"]["total_risk"]
    )
    exact_counts = {
        "assets": {"actual": result["summary"]["asset_count"], "expected": 8},
        "programs": {"actual": result["summary"]["program_count"], "expected": 60},
        "advisories": {"actual": result["summary"]["advisory_count"], "expected": 10},
        "controls": {"actual": len(_load(root, "checklist.json")), "expected": 15},
    }
    counts_ok = all(x["actual"] == x["expected"] for x in exact_counts.values())
    return {
        "passed": counts_ok and decision_matches == 60 and vulnerability_matches == 60
                  and schedule_optimal,
        "counts": exact_counts,
        "decisions": {"matched": decision_matches, "total": 60},
        "vulnerability_matches": {"matched": vulnerability_matches, "total": 60},
        "schedule": {"optimal": schedule_optimal,
                     "expected_selected": expected_schedule["selected"],
                     "actual_selected": planted_schedule["optimal"]["selected_ids"]},
    }
