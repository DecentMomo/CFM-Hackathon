# EndpointGuard: Endpoint Compliance Auditor

Team 3 hackathon project: one lightweight, offline tool for application control,
vulnerability matching, patch optimization, compliance scoring, and remediation planning.

## Run

Requires Python 3.10+ and no third-party packages.

```powershell
python run.py
```

The command generates deterministic sample data when needed, audits it, runs all tests,
writes the reports, prints a summary, and opens `output/report.html`.

Useful options:

```powershell
python run.py --regen          # recreate all synthetic data
python run.py --window 6       # override the first maintenance window
python run.py --no-open        # do not launch the browser
python -m unittest -v tests.test_engine
```

## Architecture

```text
data/generate_data.py (seeded fixtures + independent answer key)
                 |
                 v
 inventory + approved list + advisories + checklist + prior audit
      |             |                |              |
      v             v                v              v
 policy.py      versions.py ---> vulns.py      compliance.py
                                      |              |
                                      v              |
                                scheduler.py          |
                                      |              |
                                      v              v
                                  controls.py ---> audit.py
                                                     |
                                                     v
                         report.html + Markdown + JSON + CSV
```

`engine/audit.py` returns one JSON-serializable result used by the CLI, dashboard,
and oracle self-test. The HTML embeds all data, CSS, JavaScript, SVG charts, and
exports, so it remains fully functional without a server or network connection.

## Application-control precedence

Rules stop at the first match:

1. `POL-001-BLOCKLIST`: a blocklisted hash is denied.
2. `POL-002-WRITABLE-PATH`: execution from Temp, Downloads, AppData, ProgramData,
   `/tmp`, or `C:\Users\Public` is denied unless the exact hash and path are excepted.
3. `POL-003-HASH-ALLOW`: an approved hash is allowed.
4. `POL-004-TRUSTED-PUBLISHER-PATH-VERSION`: trusted publisher, trusted path, and
   minimum version are all required.
5. `POL-005-DEFAULT-DENY`: everything else is denied.

Every result includes the rule ID, plain-English reason, matched rule, risk flags,
and the complete evaluated rule chain.

## Vulnerability and scheduling model

Versions are parsed into numeric segments with pre-release ordering; they are never
compared as strings. Each advisory can contain multiple affected ranges.

```text
risk = CVSS × exploitation multiplier × asset criticality
```

Multipliers are 2.0 for exploited/active exploitation, 1.4 for public proof of
concept, and 1.0 otherwise. Criticality is an integer from 1 to 5.

Patch selection uses exact 0/1 dynamic programming over all maintenance windows.
Each patch is indivisible and can be assigned at most once. The report compares the
result with a risk-per-hour greedy baseline. The independent answer key uses brute
force on a small planted case where greedy is provably worse.

## Test data and assumptions

- Fixed seed; 8 mixed server/workstation assets, 60 programs, 10 advisories, and
  15 weighted controls.
- SHA-256 values are synthetic identifiers, not hashes of executable files.
- Patch duration includes validation/reboot time and is expressed in quarter-hour
  compatible values.
- Product normalization is deliberately conservative to avoid matching unrelated
  software.
- A fixed version is outside its advisory's affected range.
- Controls estimate residual-risk reduction; they do not claim to remove the flaw.
- Maintenance windows are independent capacities; dependency and reboot-group
  constraints are outside this two-hour prototype.

## Three-minute demo

**0:00–0:25 — One-command story**

Run `python run.py`. Point out that data generation, audit, tests, exports, and the
offline dashboard all complete without installing anything.

**0:25–1:05 — Core target 1: correct application decisions**

Open Application Control, filter to Deny, and select a row. Walk through the drawer's
precedence chain. Show the blocklisted trusted binary, writable-folder execution,
look-alike signer, unsigned trusted-path program, and the exact hash+path exception.
Then show Self-Test: **60/60 decisions correct**.

**1:05–1:40 — Core target 2: correct vulnerability matches**

Open Vulnerabilities. Explain numeric version handling with `1.9.10 < 1.10.0`,
pre-release handling, multiple ranges, and the no-fix advisory. Read the displayed
risk formula and compare the same product on different-criticality assets. Show
Self-Test: **60/60 program match sets correct**.

**1:40–2:20 — Core target 3: optimal patch plan**

Open Patch Plan. Explain that 0/1 knapsack maximizes total risk within the window,
not simply the largest score or best ratio. Move the what-if slider to recompute the
plan instantly. Show scheduled/deferred work and the oracle result:
**schedule optimal: yes**; the planted case beats greedy.

**2:20–3:00 — Integrated value and stretch goals**

Show the 15-control heatmap and weighted score, then the 30/60/90 roadmap. Finish
with compensating controls for unpatchable/deferred findings, the previous/current
trend chart, exports, dark mode, and the comparison strip: EndpointGuard unifies
enforcement decisions, vulnerability discovery, compliance audit, and patch planning.

## Outputs

- `output/report.html` — interactive, self-contained dashboard
- `output/audit_report.md` — printable audit narrative
- `output/audit_results.json` — complete machine-readable result
- `output/findings.csv` — vulnerability findings export
