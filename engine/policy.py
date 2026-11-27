"""Application-control policy with explicit, stable precedence."""
from __future__ import annotations

from difflib import SequenceMatcher

from .versions import compare_versions


def _norm(value: str) -> str:
    return value.replace("/", "\\").lower()


RULES = {
    "POL-001-BLOCKLIST": "explicit blocklist",
    "POL-002-WRITABLE-PATH": "writable path without hash+path exception",
    "POL-003-HASH-ALLOW": "approved cryptographic hash",
    "POL-004-TRUSTED-PUBLISHER-PATH-VERSION": "trusted publisher, path, and minimum version",
    "POL-005-DEFAULT-DENY": "default deny",
}


def _writable(path: str, policy: dict) -> bool:
    normalized = _norm(path)
    builtins = ("\\temp\\", "\\downloads\\", "\\appdata\\", "\\programdata\\",
                "\\tmp\\", "c:\\users\\public\\")
    configured = tuple(_norm(x) for x in policy.get("writable_path_markers",
                                                    policy.get("writable_path_prefixes", [])))
    return any(marker in normalized for marker in builtins + configured)


def _flags(program: dict, policy: dict) -> list[str]:
    signer = program.get("signer", program.get("publisher", ""))
    flags = []
    if not signer or not program.get("signed", bool(signer)):
        flags.append("unsigned")
    trusted = policy.get("trusted_publishers", [])
    if signer and signer.lower() not in {x.lower() for x in trusted} and any(
        SequenceMatcher(None, signer.lower(), item.lower()).ratio() >= 0.75 for item in trusted
    ):
        flags.append("lookalike_publisher")
    if _writable(program["path"], policy):
        flags.append("writable_path")
    return flags


def evaluate_program(program: dict, policy: dict) -> dict:
    digest = program.get("hash", program.get("sha256", "")).lower()
    path = _norm(program["path"])
    signer = program.get("signer", program.get("publisher", ""))
    chain = []
    if digest in {x.lower() for x in policy.get("blocked_hashes", [])} or path in {
        _norm(x) for x in policy.get("blocked_paths", [])
    }:
        chain.append({"rule_id": "POL-001-BLOCKLIST", "outcome": "matched"})
        return _result(program, "deny", "POL-001-BLOCKLIST", chain, policy)
    chain.append({"rule_id": "POL-001-BLOCKLIST", "outcome": "not_matched"})

    writable = _writable(path, policy)
    exception = any(
        digest == item.get("hash", item.get("sha256", "")).lower() and path == _norm(item["path"])
        for item in policy.get("hash_path_exceptions", [])
    )
    if writable and not exception:
        chain.append({"rule_id": "POL-002-WRITABLE-PATH", "outcome": "matched"})
        return _result(program, "deny", "POL-002-WRITABLE-PATH", chain, policy)
    chain.append({"rule_id": "POL-002-WRITABLE-PATH",
                  "outcome": "exception" if writable and exception else "not_matched"})

    if digest in {x.lower() for x in policy.get("allowed_hashes", [])}:
        chain.append({"rule_id": "POL-003-HASH-ALLOW", "outcome": "matched"})
        return _result(program, "allow", "POL-003-HASH-ALLOW", chain, policy)
    chain.append({"rule_id": "POL-003-HASH-ALLOW", "outcome": "not_matched"})

    trusted_publisher = signer.lower() in {
        x.lower() for x in policy.get("trusted_publishers", [])
    }
    trusted_path = any(path.startswith(_norm(p)) for p in policy.get("trusted_path_prefixes", []))
    minimum = next(
        (v for k, v in policy.get("minimum_versions", {}).items()
         if k.lower() == signer.lower()),
        None,
    )
    if trusted_publisher and trusted_path and minimum is not None and compare_versions(program["version"], minimum) >= 0:
        chain.append({"rule_id": "POL-004-TRUSTED-PUBLISHER-PATH-VERSION", "outcome": "matched"})
        return _result(program, "allow", "POL-004-TRUSTED-PUBLISHER-PATH-VERSION", chain, policy)
    chain.append({
        "rule_id": "POL-004-TRUSTED-PUBLISHER-PATH-VERSION", "outcome": "not_matched",
        "details": {"trusted_publisher": trusted_publisher, "trusted_path": trusted_path,
                    "minimum_version": minimum},
    })
    chain.append({"rule_id": "POL-005-DEFAULT-DENY", "outcome": "matched"})
    return _result(program, "deny", "POL-005-DEFAULT-DENY", chain, policy)


def _result(program: dict, decision: str, rule_id: str, chain: list[dict], policy: dict) -> dict:
    signer = program.get("signer", program.get("publisher", ""))
    digest = program.get("hash", program.get("sha256", ""))
    return {
        "program_id": program["id"], "asset_id": program.get("asset_id"),
        "name": program.get("name"), "path": program.get("path"), "signer": signer,
        "publisher": signer, "version": program.get("version"), "hash": digest, "sha256": digest,
        "decision": decision, "rule_id": rule_id, "rule": rule_id,
        "reason": RULES[rule_id], "matched_rule": {"id": rule_id, "name": RULES[rule_id]},
        "risk_flags": _flags(program, policy), "reasoning_chain": chain,
    }


def evaluate_inventory(programs: list[dict], policy: dict) -> list[dict]:
    return [evaluate_program(program, policy) for program in programs]
