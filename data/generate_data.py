"""Generate deterministic, explicit EndpointGuard fixtures using only stdlib."""
from __future__ import annotations

import hashlib
import itertools
import json
import random
from pathlib import Path

SEED = 1803
ROOT = Path(__file__).resolve().parent


def _write(name: str, value: object) -> None:
    (ROOT / name).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _hash(program_id: str) -> str:
    return hashlib.sha256(f"endpointguard:{SEED}:{program_id}".encode()).hexdigest()


def _brute_force(candidates: list[dict], capacity: float) -> dict:
    """Independent exhaustive oracle for the planted one-window schedule."""
    feasible = []
    for size in range(len(candidates) + 1):
        for group in itertools.combinations(candidates, size):
            hours = sum(x["hours"] for x in group)
            if hours <= capacity:
                feasible.append((sum(x["risk"] for x in group), -hours, tuple(x["id"] for x in group)))
    risk, _, selected = max(feasible)
    return {"selected": list(selected), "total_risk": risk}


def generate() -> None:
    rng = random.Random(SEED)
    controls = [
        {"id": f"C{i:02d}", "title": title, "weight": weight, "owner_role": owner, "remediation_days": days}
        for i, (title, weight, owner, days) in enumerate([
            ("Automatic security updates", 5, "Patch Manager", 30),
            ("Endpoint protection enabled", 5, "Security Operations", 30),
            ("Host firewall enabled", 4, "Network Security", 30),
            ("Disk encryption enabled", 4, "Endpoint Engineering", 60),
            ("Screen lock policy", 2, "Endpoint Engineering", 60),
            ("Least privilege accounts", 5, "Identity Team", 30),
            ("Application allowlisting", 5, "Security Operations", 30),
            ("Secure boot enabled", 3, "Endpoint Engineering", 90),
            ("Audit logging enabled", 4, "Security Operations", 30),
            ("Backup agent healthy", 3, "Backup Operations", 60),
            ("Unsupported software absent", 4, "Application Owner", 30),
            ("Browser hardening applied", 3, "Endpoint Engineering", 60),
            ("USB restrictions applied", 2, "Security Operations", 90),
            ("Local admin reviewed", 4, "Identity Team", 30),
            ("Time synchronization healthy", 2, "Infrastructure", 60),
        ], 1)
    ]
    operating_systems = [
        ("Windows 11 Enterprise", "workstation"), ("Windows 11 Enterprise", "workstation"),
        ("Windows Server 2022", "server"), ("Ubuntu 24.04 LTS", "server"),
        ("Windows 10 Enterprise", "workstation"), ("macOS 15", "laptop"),
        ("Ubuntu 22.04 LTS", "server"), ("Windows Server 2019", "server"),
    ]
    assets = []
    for index, (os_name, asset_type) in enumerate(operating_systems, 1):
        statuses = {
            control["id"]: ("fail" if (index * 3 + int(control["id"][1:])) % 7 == 0 else "pass")
            for control in controls
        }
        assets.append({
            "id": f"A{index}", "hostname": f"eg-{asset_type[:3]}-{index:02d}",
            "name": f"eg-{asset_type[:3]}-{index:02d}", "os": os_name, "type": asset_type,
            "criticality": [5, 4, 5, 4, 3, 2, 4, 5][index - 1], "controls": statuses,
        })

    # First entries deliberately exercise policy and version edge cases.
    planted = [
        ("Acme Browser", "1.9.10", "Acme Software", r"C:\Program Files\Acme\browser.exe", ["ADV-001"]),
        ("Acme Browser", "1.10.0", "Acme Software", r"C:\Program Files\Acme\browser.exe", []),
        ("SecureAgent", "3.0.0-rc.1", "Trusted Tools", r"C:\Program Files\SecureAgent\agent.exe", ["ADV-002"]),
        ("SecureAgent", "3.0.0", "Trusted Tools", r"C:\Program Files\SecureAgent\agent.exe", []),
        ("LegacyDB Client", "4.9.9", "Northwind Systems", r"C:\Program Files\LegacyDB\client.exe", ["ADV-003"]),
        ("LegacyDB Client", "5.0.0", "Northwind Systems", r"C:\Program Files\LegacyDB\client.exe", []),
        ("MultiTool", "1.5.0", "Trusted Tools", r"C:\Program Files\MultiTool\tool.exe", ["ADV-004"]),
        ("MultiTool", "3.5.0", "Trusted Tools", r"C:\Program Files\MultiTool\tool.exe", ["ADV-004"]),
        ("MultiTool", "2.5.0", "Trusted Tools", r"C:\Program Files\MultiTool\tool.exe", []),
        ("OldViewer", "2.2.0", "ArchiveWare", r"C:\Temp\OldViewer\viewer.exe", ["ADV-005"]),
        ("Acme Browser", "1.8.4", "Acme Software", r"C:\Program Files\Acme\browser.exe", ["ADV-001"]),
        ("PDF Studio", "6.1", "Trusted Tools", r"C:\Users\Alex\Downloads\pdf.exe", ["ADV-006"]),
        ("ChatDesk", "4.0", "Trusted Tools", r"C:\Users\Alex\AppData\Local\chat.exe", ["ADV-007"]),
        ("Backup Console", "7.0", "Trusted Tools", r"C:\ProgramData\Backup\console.exe", ["ADV-008"]),
        ("Linux Sync", "1.0", "Trusted Tools", "/tmp/linux-sync", ["ADV-009"]),
        ("Remote Helper", "2.0", "Trusted Tools", r"C:\Users\Public\helper.exe", ["ADV-010"]),
        ("Acme Browser", "1.7.0", "Acme Software", r"C:\Program Files\Acme\browser.exe", ["ADV-001"]),
        ("Office Suite", "12.4", "Acme Software", r"C:\Program Files\OfficeSuite\office.exe", []),
        ("Metrics Collector", "5.2", "Trusted Tools", r"C:\Program Files\Metrics\collector.exe", []),
        ("Approved Portable", "2.1", "Trusted Tools", r"C:\Users\Public\Approved\portable.exe", []),
    ]
    catalog = [
        "Inventory Console", "Secure Shell Client", "Diagram Editor", "Log Explorer",
        "Database Workbench", "Code Review Client", "Video Conference", "Password Manager",
        "Network Monitor", "Archive Manager", "Certificate Utility", "Support Portal",
    ]
    while len(planted) < 60:
        i = len(planted)
        name = catalog[i % len(catalog)]
        signer = "Acme Software" if i % 2 == 0 else "Trusted Tools"
        planted.append((name, f"{2 + i % 8}.{i % 11}.{i % 4}", signer,
                        rf"C:\Program Files\{name.replace(' ', '')}\app.exe", []))

    block_ids, hash_allow_ids = {"P01", "P17", "P41"}, {"P02", "P20", "P40"}
    writable_ids = {"P10", "P12", "P13", "P14", "P15", "P16"}
    unsigned_ids, lookalike_ids = {"P22", "P34", "P46", "P58"}, {"P23", "P35", "P47", "P59"}
    programs, decisions, vulnerability_matches = [], {}, {}
    for index, (name, version, signer, path, expected_vulns) in enumerate(planted, 1):
        pid = f"P{index:02d}"
        if pid in unsigned_ids:
            signer = ""
        if pid in lookalike_ids:
            signer = "Acrne Software"
        program = {
            "id": pid, "asset_id": f"A{(index - 1) % 8 + 1}", "name": name,
            "path": path, "signer": signer, "publisher": signer, "version": version,
            "hash": _hash(pid), "sha256": _hash(pid), "signed": bool(signer),
        }
        programs.append(program)
        if pid in block_ids:
            rule = "POL-001-BLOCKLIST"
        elif pid in writable_ids:
            rule = "POL-002-WRITABLE-PATH"
        elif pid in hash_allow_ids:
            rule = "POL-003-HASH-ALLOW"
        elif signer in {"Acme Software", "Trusted Tools"}:
            rule = "POL-004-TRUSTED-PUBLISHER-PATH-VERSION"
        else:
            rule = "POL-005-DEFAULT-DENY"
        decisions[pid] = {"decision": "allow" if rule.startswith(("POL-003", "POL-004")) else "deny",
                          "rule_id": rule}
        vulnerability_matches[pid] = expected_vulns

    vuln_feed = [
        {"id": "ADV-001", "product": "Acme Browser", "ranges": [{"max": "1.10.0"}],
         "fixed_version": "1.10.0", "cvss": 9.8, "exploitation": "exploited", "patch_hours": 3},
        {"id": "ADV-002", "product": "SecureAgent", "ranges": [{"max": "3.0.0"}],
         "fixed_version": "3.0.0", "cvss": 8.8, "exploitation": "active", "patch_hours": 2},
        {"id": "ADV-003", "product": "LegacyDB Client", "ranges": [{"max": "5.0.0"}],
         "fixed_version": "5.0.0", "cvss": 7.5, "exploitation": "poc", "patch_hours": 4},
        {"id": "ADV-004", "product": "MultiTool",
         "ranges": [{"min": "1.0", "max": "2.0"}, {"min": "3.0", "max": "4.0"}],
         "fixed_version": "4.0.0", "cvss": 6.8, "exploitation": "poc", "patch_hours": 2},
        {"id": "ADV-005", "product": "OldViewer", "ranges": [{"max": "9.0"}],
         "fixed_version": None, "cvss": 9.0, "exploitation": "active", "patch_hours": 1},
        {"id": "ADV-006", "product": "PDF Studio", "ranges": [{"max": "7.0"}],
         "fixed_version": "7.0", "cvss": 7.0, "exploitation": "poc", "patch_hours": 2},
        {"id": "ADV-007", "product": "ChatDesk", "ranges": [{"max": "4.5"}],
         "fixed_version": "4.5", "cvss": 5.5, "exploitation": "none", "patch_hours": 1},
        {"id": "ADV-008", "product": "Backup Console", "ranges": [{"max": "8.0"}],
         "fixed_version": "8.0", "cvss": 8.2, "exploitation": "active", "patch_hours": 3},
        {"id": "ADV-009", "product": "Linux Sync", "ranges": [{"max": "1.1"}],
         "fixed_version": "1.1", "cvss": 6.0, "exploitation": "none", "patch_hours": 1},
        {"id": "ADV-010", "product": "Remote Helper", "ranges": [{"max": "2.5"}],
         "fixed_version": "2.5", "cvss": 9.1, "exploitation": "exploited", "patch_hours": 4},
    ]
    approved = {
        "blocked_hashes": [_hash(pid) for pid in sorted(block_ids)], "blocked_paths": [],
        "writable_path_markers": ["\\temp\\", "\\downloads\\", "\\appdata\\", "\\programdata\\",
                                  "/tmp/", "c:\\users\\public\\"],
        "hash_path_exceptions": [{"hash": _hash("P20"), "path": programs[19]["path"]}],
        "allowed_hashes": [_hash(pid) for pid in sorted(hash_allow_ids)],
        "trusted_publishers": ["Acme Software", "Trusted Tools"],
        "trusted_path_prefixes": ["C:\\Program Files\\", "/usr/local/"],
        "minimum_versions": {"Acme Software": "1.0.0", "Trusted Tools": "1.0.0"},
    }
    previous = {
        "date": "2026-10-27", "compliance_score": 78.0, "vulnerability_count": 13,
        "denied_count": 16, "total_risk": 610.0,
    }
    windows = [{"id": "sat-night", "hours": 5}, {"id": "sun-night", "hours": 3}]
    trap = [
        {"id": "RATIO-A", "asset_id": "A1", "product": "Trap A", "hours": 5, "risk": 11.0},
        {"id": "RATIO-B", "asset_id": "A1", "product": "Trap B", "hours": 4, "risk": 8.0},
        {"id": "RATIO-C", "asset_id": "A2", "product": "Trap C", "hours": 4, "risk": 8.0},
    ]
    oracle = _brute_force(trap, 8)
    ratio_order = sorted(trap, key=lambda x: (-x["risk"] / x["hours"], x["id"]))
    remaining, greedy_ids, greedy_risk = 8, [], 0.0
    for item in ratio_order:
        if item["hours"] <= remaining:
            remaining -= item["hours"]
            greedy_ids.append(item["id"])
            greedy_risk += item["risk"]
    answer_key = {
        "seed": SEED, "decisions": decisions, "vulnerability_matches": vulnerability_matches,
        "expected_optimal_schedule": {
            "windows": [{"id": "eight-hour-window", "hours": 8}],
            **oracle, "greedy_selected": greedy_ids, "greedy_risk": greedy_risk,
            "method": "independent exhaustive subset enumeration",
        },
    }
    rng.shuffle(controls)
    for name, value in [
        ("assets.json", assets), ("inventory.json", programs), ("programs.json", programs),
        ("approved_list.json", approved), ("policy.json", approved),
        ("vuln_feed.json", vuln_feed), ("advisories.json", vuln_feed),
        ("checklist.json", controls), ("maintenance_windows.json", windows),
        ("schedule_candidates.json", trap), ("previous_audit.json", previous),
        ("answer_key.json", answer_key),
    ]:
        _write(name, value)


if __name__ == "__main__":
    generate()
