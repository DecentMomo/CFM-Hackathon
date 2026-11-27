"""Run EndpointGuard end-to-end with one command: python run.py."""
from __future__ import annotations

import argparse
import json
import sys
import unittest
import webbrowser
from pathlib import Path

from data.generate_data import generate
from engine.audit import run_audit, self_test
from engine.report import write_reports

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
REQUIRED_DATA = (
    "inventory.json", "approved_list.json", "vuln_feed.json", "checklist.json",
    "previous_audit.json", "maintenance_windows.json", "answer_key.json",
)


def _tests_pass() -> tuple[bool, int]:
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    return result.wasSuccessful(), result.testsRun


def main() -> int:
    parser = argparse.ArgumentParser(description="EndpointGuard endpoint compliance audit")
    parser.add_argument("--regen", action="store_true", help="regenerate deterministic sample data")
    parser.add_argument("--window", type=float, help="override the first maintenance window in hours")
    parser.add_argument("--no-open", action="store_true", help="do not open the HTML report")
    args = parser.parse_args()

    if args.regen or any(not (DATA / name).exists() for name in REQUIRED_DATA):
        generate()
        print("Generated deterministic sample data.")

    if args.window is not None:
        if args.window < 0:
            parser.error("--window must be zero or greater")
        path = DATA / "maintenance_windows.json"
        windows = json.loads(path.read_text(encoding="utf-8"))
        windows[0]["hours"] = args.window
        path.write_text(json.dumps(windows, indent=2) + "\n", encoding="utf-8")

    audit = run_audit(DATA)
    validation = self_test(DATA)
    tests_ok, tests_run = _tests_pass()
    paths = write_reports(audit, validation, ROOT / "output")

    summary = audit["summary"]
    schedule = audit["schedule"]
    print(
        "\nEndpointGuard audit complete\n"
        f"  Assets / programs: {summary['asset_count']} / {summary['program_count']}\n"
        f"  Allow / deny: {summary['allowed_count']} / {summary['denied_count']}\n"
        f"  Vulnerabilities / total risk: {summary['vulnerability_count']} / {summary['total_risk']}\n"
        f"  Compliance: {audit['compliance']['overall_score']}%\n"
        f"  Planned risk reduction: {schedule['total_risk']} ({schedule['risk_covered_percent']}%)\n"
        f"  Oracle self-test: {'PASS' if validation['passed'] else 'FAIL'}; "
        f"unit tests: {tests_run}/{tests_run if tests_ok else '?'} passed\n"
        f"  Report: {paths['html']}"
    )
    if not args.no_open:
        webbrowser.open(paths["html"].resolve().as_uri())
    return 0 if validation["passed"] and tests_ok else 1


if __name__ == "__main__":
    sys.exit(main())
