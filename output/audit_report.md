# EndpointGuard Audit Report

## Executive summary

- Assets assessed: **8**
- Applications evaluated: **60**
- Vulnerabilities: **13**
- Total risk: **774.68**
- Compliance: **85.68%**

## Application-control policy

| Decision | Count |
|---|---:|
| Allow | 41 |
| Deny | 19 |

Policy precedence: explicit blocklist → writable-path guard → approved hash → trusted publisher/path/minimum version → default deny.

## Vulnerabilities

| Asset | Product | Advisory | CVSS | Exploitation | Risk | Fix |
|---|---|---|---:|---|---:|---|
| eg-wor-01 | Acme Browser | ADV-001 | 9.8 | exploited | 98.0 | 1.10.0 |
| eg-ser-03 | SecureAgent | ADV-002 | 8.8 | active | 88.0 | 3.0.0 |
| eg-wor-05 | LegacyDB Client | ADV-003 | 7.5 | poc | 31.5 | 5.0.0 |
| eg-ser-07 | MultiTool | ADV-004 | 6.8 | poc | 38.08 | 4.0.0 |
| eg-ser-08 | MultiTool | ADV-004 | 6.8 | poc | 47.6 | 4.0.0 |
| eg-wor-02 | OldViewer | ADV-005 | 9.0 | active | 72.0 | No vendor patch |
| eg-ser-03 | Acme Browser | ADV-001 | 9.8 | exploited | 98.0 | 1.10.0 |
| eg-ser-04 | PDF Studio | ADV-006 | 7.0 | poc | 39.2 | 7.0 |
| eg-wor-05 | ChatDesk | ADV-007 | 5.5 | none | 16.5 | 4.5 |
| eg-lap-06 | Backup Console | ADV-008 | 8.2 | active | 32.8 | 8.0 |
| eg-ser-07 | Linux Sync | ADV-009 | 6.0 | none | 24.0 | 1.1 |
| eg-ser-08 | Remote Helper | ADV-010 | 9.1 | exploited | 91.0 | 2.5 |
| eg-wor-01 | Acme Browser | ADV-001 | 9.8 | exploited | 98.0 | 1.10.0 |

Risk formula: `CVSS × exploitation multiplier × asset criticality`.

## Patch schedule

- Risk covered: **382.0 / 702.68 (54.36%)**
- Optimal gain over ratio-greedy: **0.0 risk points**

| Window | Used hours | Scheduled patches |
|---|---:|---:|
| sat-night | 5.0 | 2 |
| sun-night | 3.0 | 1 |

Deferred patches: **8**.

## Compliance

| Asset | Score | Passed | Failed |
|---|---:|---:|---:|
| eg-wor-01 | 85.45% | 13 | 2 |
| eg-wor-02 | 81.82% | 12 | 3 |
| eg-ser-03 | 90.91% | 13 | 2 |
| eg-ser-04 | 83.64% | 13 | 2 |
| eg-wor-05 | 87.27% | 13 | 2 |
| eg-lap-06 | 87.27% | 13 | 2 |
| eg-ser-07 | 83.64% | 13 | 2 |
| eg-ser-08 | 85.45% | 13 | 2 |

## 30 / 60 / 90-day remediation

### 30 days

- **A1 · Application Owner:** Remediate failed control: Unsupported software absent
- **A2 · Patch Manager:** Remediate failed control: Automatic security updates
- **A4 · Security Operations:** Remediate failed control: Endpoint protection enabled
- **A4 · Security Operations:** Remediate failed control: Audit logging enabled
- **A5 · Identity Team:** Remediate failed control: Least privilege accounts
- **A6 · Network Security:** Remediate failed control: Host firewall enabled
- **A7 · Security Operations:** Remediate failed control: Application allowlisting
- **A7 · Identity Team:** Remediate failed control: Local admin reviewed
- **A8 · Application Owner:** Remediate failed control: Unsupported software absent
- **A1 · Patch Manager:** Upgrade Acme Browser to 1.10.0
- **A3 · Patch Manager:** Upgrade SecureAgent to 3.0.0
- **A2 · Patch Manager:** Apply compensating controls to OldViewer
- **A2 · Application Control Owner:** Remove or approve denied application OldViewer
- **A3 · Patch Manager:** Upgrade Acme Browser to 1.10.0
- **A4 · Application Control Owner:** Remove or approve denied application PDF Studio
- **A5 · Application Control Owner:** Remove or approve denied application ChatDesk
- **A6 · Patch Manager:** Upgrade Backup Console to 8.0
- **A6 · Application Control Owner:** Remove or approve denied application Backup Console
- **A7 · Application Control Owner:** Remove or approve denied application Linux Sync
- **A8 · Patch Manager:** Upgrade Remote Helper to 2.5
- **A8 · Application Control Owner:** Remove or approve denied application Remote Helper
- **A1 · Patch Manager:** Upgrade Acme Browser to 1.10.0
- **A6 · Application Control Owner:** Remove or approve denied application Archive Manager
- **A7 · Application Control Owner:** Remove or approve denied application Certificate Utility
- **A2 · Application Control Owner:** Remove or approve denied application Archive Manager
- **A3 · Application Control Owner:** Remove or approve denied application Certificate Utility
- **A6 · Application Control Owner:** Remove or approve denied application Archive Manager
- **A7 · Application Control Owner:** Remove or approve denied application Certificate Utility
- **A2 · Application Control Owner:** Remove or approve denied application Archive Manager
- **A3 · Application Control Owner:** Remove or approve denied application Certificate Utility

### 60 days

- **A1 · Endpoint Engineering:** Remediate failed control: Disk encryption enabled
- **A2 · Infrastructure:** Remediate failed control: Time synchronization healthy
- **A3 · Endpoint Engineering:** Remediate failed control: Screen lock policy
- **A3 · Endpoint Engineering:** Remediate failed control: Browser hardening applied
- **A6 · Backup Operations:** Remediate failed control: Backup agent healthy
- **A8 · Endpoint Engineering:** Remediate failed control: Disk encryption enabled
- **A1 · Application Control Owner:** Remove or approve denied application Acme Browser
- **A5 · Patch Manager:** Upgrade LegacyDB Client to 5.0.0
- **A5 · Application Control Owner:** Remove or approve denied application LegacyDB Client
- **A6 · Application Control Owner:** Remove or approve denied application LegacyDB Client
- **A7 · Patch Manager:** Upgrade MultiTool to 4.0.0
- **A8 · Patch Manager:** Upgrade MultiTool to 4.0.0
- **A4 · Patch Manager:** Upgrade PDF Studio to 7.0
- **A1 · Application Control Owner:** Remove or approve denied application Acme Browser
- **A1 · Application Control Owner:** Remove or approve denied application Database Workbench

### 90 days

- **A2 · Endpoint Engineering:** Remediate failed control: Secure boot enabled
- **A5 · Security Operations:** Remediate failed control: USB restrictions applied
- **A5 · Patch Manager:** Upgrade ChatDesk to 4.5
- **A7 · Patch Manager:** Upgrade Linux Sync to 1.1

## Compensating controls

- **A2:** restrict network access, enforce application allowlisting, increase endpoint monitoring (40% estimated reduction)
- **A4:** restrict exposed services, increase endpoint monitoring, prioritize next maintenance window (25% estimated reduction)
- **A5:** restrict exposed services, increase endpoint monitoring, prioritize next maintenance window (25% estimated reduction)
- **A5:** restrict exposed services, increase endpoint monitoring, prioritize next maintenance window (25% estimated reduction)
- **A6:** restrict exposed services, increase endpoint monitoring, prioritize next maintenance window (25% estimated reduction)
- **A7:** restrict exposed services, increase endpoint monitoring, prioritize next maintenance window (25% estimated reduction)
- **A7:** restrict exposed services, increase endpoint monitoring, prioritize next maintenance window (25% estimated reduction)
- **A8:** restrict exposed services, increase endpoint monitoring, prioritize next maintenance window (25% estimated reduction)
- **A8:** restrict exposed services, increase endpoint monitoring, prioritize next maintenance window (25% estimated reduction)

## Trend

- Direction: **improved**
- Compliance change: **+7.68 points**
- Compliance Score: 78.0 → 85.68 (+7.68)
- Vulnerability Count: 13.0 → 13.0 (+0.0)
- Denied Count: 16.0 → 19.0 (+3.0)
- Total Risk: 610.0 → 774.68 (+164.68)

## Self-test

- Overall: **PASS**
- Policy decisions: **60/60**
- Vulnerability matches: **60/60**
- Optimal schedule: **yes**
