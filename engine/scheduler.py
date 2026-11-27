"""Optimal and greedy maintenance-window patch scheduling."""
from __future__ import annotations


def _minutes(hours: float) -> int:
    return int(round(float(hours) * 60))


def aggregate_patch_candidates(vulnerabilities: list[dict]) -> list[dict]:
    grouped = {}
    for finding in vulnerabilities:
        if finding.get("fixed_version") is None:
            continue
        key = (finding["asset_id"], finding["product"], finding["fixed_version"])
        if key not in grouped:
            grouped[key] = {
                "id": f'{finding["asset_id"]}:{finding["product"]}:{finding["fixed_version"]}',
                "asset_id": finding["asset_id"], "hostname": finding.get("hostname"),
                "product": finding["product"], "fixed_version": finding["fixed_version"],
                "hours": finding["patch_hours"], "risk": 0.0, "advisory_ids": [],
            }
        grouped[key]["risk"] += float(finding["risk"])
        grouped[key]["advisory_ids"].append(finding["advisory_id"])
    for item in grouped.values():
        item["risk"] = round(item["risk"], 2)
    return sorted(grouped.values(), key=lambda x: x["id"])


def _result(candidates: list[dict], windows: list[dict], selected: list[dict],
            used: tuple[int, ...] | None = None) -> dict:
    selected_ids = {x["id"] for x in selected}
    total_available = round(sum(float(x["risk"]) for x in candidates), 2)
    total_risk = round(sum(float(x["risk"]) for x in selected), 2)
    by_window = {window["id"]: [] for window in windows}
    for item in selected:
        by_window[item["window_id"]].append(item)
    if used is None:
        used_hours = {
            wid: round(sum(float(x["hours"]) for x in rows), 2) for wid, rows in by_window.items()
        }
    else:
        used_hours = {window["id"]: used[i] / 60 for i, window in enumerate(windows)}
    return {
        "scheduled": by_window, "selected": selected,
        "selected_ids": [x["id"] for x in selected],
        "deferred": [x for x in candidates if x["id"] not in selected_ids],
        "total_risk": total_risk, "total_available_risk": total_available,
        "risk_covered_percent": round(100 * total_risk / total_available, 2) if total_available else 100.0,
        "used_hours": used_hours,
    }


def optimal_schedule(candidates: list[dict], windows: list[dict]) -> dict:
    """0/1 multidimensional knapsack; a patch can be placed in at most one window."""
    capacities = tuple(_minutes(w["hours"]) for w in windows)
    window_ids = [w["id"] for w in windows]
    states: dict[tuple[int, ...], tuple[float, list[dict]]] = {
        tuple(0 for _ in windows): (0.0, [])
    }
    for candidate in candidates:
        updated = dict(states)
        eligible = set(candidate.get("eligible_windows", window_ids))
        cost = _minutes(candidate["hours"])
        for used, (score, selected) in states.items():
            for index, window_id in enumerate(window_ids):
                if window_id not in eligible or used[index] + cost > capacities[index]:
                    continue
                next_used = list(used)
                next_used[index] += cost
                key = tuple(next_used)
                value = (score + float(candidate["risk"]),
                         selected + [{**candidate, "window_id": window_id}])
                prior = updated.get(key)
                if prior is None or value[0] > prior[0]:
                    updated[key] = value
        states = updated
    used, (score, selected) = max(
        states.items(), key=lambda item: (item[1][0], -sum(item[0]))
    )
    return _result(candidates, windows, selected, used)


def greedy_schedule(candidates: list[dict], windows: list[dict]) -> dict:
    """Baseline: highest risk reduced per hour, placed first-fit."""
    remaining = {w["id"]: _minutes(w["hours"]) for w in windows}
    selected = []
    for candidate in sorted(
        candidates, key=lambda x: (-float(x["risk"]) / float(x["hours"]), x["id"])
    ):
        eligible = candidate.get("eligible_windows", list(remaining))
        cost = _minutes(candidate["hours"])
        window_id = next((wid for wid in eligible if remaining.get(wid, -1) >= cost), None)
        if window_id is not None:
            remaining[window_id] -= cost
            selected.append({**candidate, "window_id": window_id})
    return _result(candidates, windows, selected)


def compare_schedules(candidates: list[dict], windows: list[dict]) -> dict:
    optimal, greedy = optimal_schedule(candidates, windows), greedy_schedule(candidates, windows)
    return {
        "optimal": optimal, "greedy": greedy,
        "improvement": round(optimal["total_risk"] - greedy["total_risk"], 2),
    }
