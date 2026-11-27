from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine.audit import run_audit, self_test
from engine.compliance import assess_compliance
from engine.controls import compensating_controls
from engine.policy import evaluate_program
from engine.scheduler import compare_schedules, greedy_schedule, optimal_schedule
from engine.versions import compare_versions, version_in_ranges
from engine.vulns import EXPLOITATION_MULTIPLIERS, risk_explanation, risk_score


class EndpointGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([sys.executable, str(ROOT / "data" / "generate_data.py")], check=True)
        cls.data = ROOT / "data"

    def load(self, name):
        return json.loads((self.data / name).read_text(encoding="utf-8"))

    def test_exact_deterministic_data_counts(self):
        before = (self.data / "answer_key.json").read_bytes()
        subprocess.run([sys.executable, str(self.data / "generate_data.py")], check=True)
        self.assertEqual(before, (self.data / "answer_key.json").read_bytes())
        self.assertEqual(8, len(self.load("assets.json")))
        self.assertEqual(60, len(self.load("inventory.json")))
        self.assertEqual(10, len(self.load("vuln_feed.json")))
        self.assertEqual(15, len(self.load("checklist.json")))
        for required in ("inventory.json", "approved_list.json", "vuln_feed.json"):
            self.assertTrue((self.data / required).exists())

    def test_assets_have_complete_compliance_shape(self):
        assets, checklist = self.load("assets.json"), self.load("checklist.json")
        control_ids = {x["id"] for x in checklist}
        for asset in assets:
            self.assertTrue({"hostname", "os", "type", "criticality", "controls"} <= asset.keys())
            self.assertIsInstance(asset["criticality"], int)
            self.assertIn(asset["criticality"], range(1, 6))
            self.assertEqual(control_ids, set(asset["controls"]))
            self.assertLessEqual(set(asset["controls"].values()), {"pass", "fail"})

    def test_version_numeric_prerelease_ranges_and_planted_cases(self):
        self.assertGreater(compare_versions("10.0", "2.99"), 0)
        self.assertLess(compare_versions("1.9.10", "1.10.0"), 0)
        self.assertLess(compare_versions("2.0-beta.2", "2.0-beta.10"), 0)
        self.assertLess(compare_versions("2.0-rc.1", "2.0"), 0)
        ranges = [{"max": "1.5", "include_max": True}, {"min": "3", "max": "4"}]
        self.assertTrue(version_in_ranges("1.5", ranges))
        self.assertTrue(version_in_ranges("3.2", ranges))
        self.assertFalse(version_in_ranges("2.0", ranges))

        expected = self.load("answer_key.json")["vulnerability_matches"]
        self.assertEqual(["ADV-001"], expected["P01"])  # one below
        self.assertEqual([], expected["P02"])  # exact fixed safe
        self.assertEqual(["ADV-002"], expected["P03"])  # release candidate
        self.assertEqual([], expected["P09"])  # outside both ranges
        self.assertEqual(["ADV-005"], expected["P10"])  # no patch
        self.assertEqual(["ADV-001"], expected["P11"])  # repeated product

    def test_policy_precedence_rich_result_and_risk_flags(self):
        p = {"id": "X", "asset_id": "A1", "name": "Tool", "hash": "bad",
             "path": "C:\\Temp\\x.exe", "signer": "Trusted", "signed": True, "version": "9"}
        policy = {
            "blocked_hashes": ["bad"],
            "hash_path_exceptions": [{"hash": "bad", "path": p["path"]}],
            "allowed_hashes": ["bad"], "trusted_publishers": ["Trusted"],
            "trusted_path_prefixes": ["C:\\"], "minimum_versions": {"Trusted": "1"},
        }
        self.assertEqual("POL-001-BLOCKLIST", evaluate_program(p, policy)["rule_id"])
        policy["blocked_hashes"] = []
        policy["hash_path_exceptions"] = []
        self.assertEqual("POL-002-WRITABLE-PATH", evaluate_program(p, policy)["rule_id"])
        policy["hash_path_exceptions"] = [{"hash": "bad", "path": p["path"]}]
        rich = evaluate_program(p, policy)
        self.assertEqual("POL-003-HASH-ALLOW", rich["rule_id"])
        self.assertTrue({"reason", "matched_rule", "risk_flags", "reasoning_chain",
                         "asset_id", "name", "path", "signer", "version", "hash"} <= rich.keys())
        policy["allowed_hashes"] = []
        self.assertEqual("POL-004-TRUSTED-PUBLISHER-PATH-VERSION",
                         evaluate_program(p, policy)["rule_id"])
        p["signer"], p["signed"] = "Trustcd", False
        denied = evaluate_program(p, policy)
        self.assertEqual("POL-005-DEFAULT-DENY", denied["rule_id"])
        self.assertIn("unsigned", denied["risk_flags"])
        self.assertIn("lookalike_publisher", denied["risk_flags"])

    def test_all_writable_paths_and_complete_oracles(self):
        result = run_audit(self.data)
        key = self.load("answer_key.json")
        decisions = {
            x["program_id"]: {"decision": x["decision"], "rule_id": x["rule_id"]}
            for x in result["policy_decisions"]
        }
        self.assertEqual(key["decisions"], decisions)
        for pid in ("P10", "P12", "P13", "P14", "P15", "P16"):
            self.assertEqual("POL-002-WRITABLE-PATH", decisions[pid]["rule_id"])
        matches = {pid: [] for pid in key["vulnerability_matches"]}
        for finding in result["vulnerabilities"]:
            matches[finding["program_id"]].append(finding["advisory_id"])
        self.assertEqual(key["vulnerability_matches"], matches)

    def test_risk_formula_canonical_multipliers_and_explanation(self):
        self.assertEqual({"none": 1.0, "poc": 1.4, "active": 2.0, "exploited": 2.0},
                         EXPLOITATION_MULTIPLIERS)
        self.assertEqual(98.0, risk_score(9.8, "active", 5))
        self.assertEqual(56.0, risk_score(8.0, "poc", 5))
        explanation = risk_explanation(8.0, "poc", 5)
        self.assertEqual("CVSS × exploitation multiplier × asset criticality",
                         explanation["formula"])
        self.assertEqual(1.4, explanation["exploitation_multiplier"])

    def test_ratio_greedy_trap_bruteforce_oracle_and_schedule_shape(self):
        key = self.load("answer_key.json")["expected_optimal_schedule"]
        candidates = self.load("schedule_candidates.json")
        comparison = compare_schedules(candidates, key["windows"])
        self.assertEqual(set(key["selected"]), set(comparison["optimal"]["selected_ids"]))
        self.assertEqual(key["total_risk"], comparison["optimal"]["total_risk"])
        self.assertEqual(key["greedy_selected"], comparison["greedy"]["selected_ids"])
        self.assertGreater(comparison["optimal"]["total_risk"], comparison["greedy"]["total_risk"])
        self.assertEqual("independent exhaustive subset enumeration", key["method"])
        for field in ("scheduled", "deferred", "total_risk", "total_available_risk",
                      "risk_covered_percent"):
            self.assertIn(field, comparison["optimal"])
        greedy = greedy_schedule(candidates, key["windows"])
        self.assertEqual(["RATIO-A"], greedy["selected_ids"])  # best ratio, but suboptimal
        multi = optimal_schedule(
            [{"id": "x", "hours": 2, "risk": 3, "eligible_windows": ["a"]},
             {"id": "y", "hours": 2, "risk": 4, "eligible_windows": ["b"]}],
            [{"id": "a", "hours": 2}, {"id": "b", "hours": 2}],
        )
        self.assertEqual({"x", "y"}, set(multi["selected_ids"]))

    def test_weighted_compliance_per_asset_and_matrix(self):
        assets, checklist = self.load("assets.json"), self.load("checklist.json")
        result = assess_compliance(assets, checklist)
        self.assertEqual(8, len(result["per_asset"]))
        self.assertEqual(8, len(result["matrix"]["assets"]))
        self.assertEqual(15, len(result["matrix"]["controls"]))
        first = assets[0]
        weights = {x["id"]: x["weight"] for x in checklist}
        expected = round(100 * sum(weights[c] for c, s in first["controls"].items() if s == "pass")
                         / sum(weights.values()), 2)
        self.assertEqual(expected, result["per_asset"][0]["score"])

    def test_audit_remediation_controls_trend_and_serialization(self):
        result = run_audit(self.data)
        json.dumps(result)
        self.assertEqual({"compliance", "vulnerability", "application_control"},
                         {x["source"] for x in result["remediation"]})
        required = {"owner_role", "action", "due_in_days", "priority", "source"}
        self.assertTrue(all(required <= x.keys() for x in result["remediation"]))
        sources = {x["source"] for x in result["compensating_controls"]}
        self.assertEqual({"no_patch", "deferred_patch"}, sources)
        self.assertTrue(all("estimated_reduction_percent" in x and "residual_risk" in x
                            for x in result["compensating_controls"]))
        self.assertEqual({"compliance_score", "vulnerability_count", "denied_count", "total_risk"},
                         set(result["trend"]["metrics"]))

    def test_self_test_reports_n_over_n_and_optimality(self):
        result = self_test(self.data)
        self.assertTrue(result["passed"])
        self.assertEqual({"matched": 60, "total": 60}, result["decisions"])
        self.assertEqual({"matched": 60, "total": 60}, result["vulnerability_matches"])
        self.assertTrue(result["schedule"]["optimal"])


if __name__ == "__main__":
    unittest.main()
